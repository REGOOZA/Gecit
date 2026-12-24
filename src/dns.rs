//! DNS mesajları ve yalnızca listedeki alan adlarına bakan yerel DNS sunucusu.
use crate::detect;
use crate::doh::Lookup;
use crate::domains::Route;
use crate::engine::Shared;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

pub const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const TYPE_SVCB: u16 = 64;
const TYPE_HTTPS: u16 = 65;
/// Geçit kapanınca uygulamalarda eski adres kalmasın diye kısa.
const TTL: u32 = 30;

pub fn build_query(host: &str, qtype: u16) -> Vec<u8> {
    let mut q = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for l in host.split('.') { q.push(l.len().min(63) as u8); q.extend(l.bytes().take(63)); }
    q.push(0);
    q.extend(qtype.to_be_bytes());
    q.extend([0, 1]);
    q
}

fn u16_at(m: &[u8], i: usize) -> Option<u16> { Some(u16::from_be_bytes([*m.get(i)?, *m.get(i + 1)?])) }

/// (alan adı, tür, soru bölümünün sonu)
pub fn parse_question(m: &[u8]) -> Option<(String, u16, usize)> {
    if m.get(2)? & 0x80 != 0 || u16_at(m, 4)? != 1 { return None; }
    let (mut p, mut name) = (12, String::new());
    loop {
        let l = *m.get(p)? as usize;
        p += 1;
        if l == 0 { break; }
        if l > 63 { return None; }
        if !name.is_empty() { name.push('.'); }
        name.push_str(std::str::from_utf8(m.get(p..p + l)?).ok()?);
        p += l;
    }
    Some((name.to_ascii_lowercase(), u16_at(m, p)?, p + 4)).filter(|q| q.2 <= m.len())
}

fn skip_name(m: &[u8], mut p: usize) -> Option<usize> {
    loop {
        let l = *m.get(p)? as usize;
        if l == 0 { return Some(p + 1); }
        if l >= 0xc0 { return Some(p + 2); }
        p += 1 + l;
    }
}

/// (rcode, A kayıtları, en küçük TTL)
pub fn parse_answer(m: &[u8]) -> Option<(u8, Vec<Ipv4Addr>, u32)> {
    let (rcode, qd, an) = (m.get(3)? & 15, u16_at(m, 4)?, u16_at(m, 6)?);
    let mut p = 12;
    for _ in 0..qd { p = skip_name(m, p)? + 4; }
    let (mut ips, mut ttl) = (vec![], u32::MAX);
    for _ in 0..an {
        p = skip_name(m, p)?;
        let (kind, len) = (u16_at(m, p)?, u16_at(m, p + 8)? as usize);
        ttl = ttl.min(u32::from_be_bytes(m.get(p + 4..p + 8)?.try_into().ok()?));
        let data = m.get(p + 10..p + 10 + len)?;
        if kind == TYPE_A && let Ok(a) = <[u8; 4]>::try_from(data) { ips.push(Ipv4Addr::from(a)); }
        p += 10 + len;
    }
    Some((rcode, ips, ttl))
}

pub fn respond(query: &[u8], qend: usize, rcode: u8, ip: Option<Ipv4Addr>) -> Vec<u8> {
    let mut r = query[..qend].to_vec();
    r[2] = 0x80 | (query[2] & 1);
    r[3] = 0x80 | rcode;
    r[4..12].copy_from_slice(&[0, 1, 0, ip.is_some() as u8, 0, 0, 0, 0]);
    if let Some(ip) = ip {
        r.extend([0xc0, 12, 0, 1, 0, 1]);
        r.extend(TTL.to_be_bytes());
        r.extend([0, 4]);
        r.extend(ip.octets());
    }
    r
}

fn gate(sh: &Shared, host: &str, qtype: u16, q: &[u8], qend: usize) -> Vec<u8> {
    match qtype {
        TYPE_A => match sh.resolver.lookup(host) {
            Lookup::Found(_) => respond(q, qend, 0, Some(sh.assign_ip(host))),
            Lookup::NoAddress => respond(q, qend, 0, None),
            Lookup::NotFound => respond(q, qend, 3, None),
            Lookup::Failed => { crate::tlog!("{host}: adres bulunamadı", "{host}: address not found"); respond(q, qend, 2, None) }
        },
        // IPv6 ve HTTP/3 ipuçları geçidin etrafından dolaşırdı; "yok" deyince uygulamalar A kaydına döner.
        TYPE_AAAA | TYPE_HTTPS | TYPE_SVCB => respond(q, qend, 0, None),
        _ => sh.resolver.raw_cached(q).unwrap_or_else(|| respond(q, qend, 2, None)),
    }
}

/// Windows'un normalde kullanacağı DNS.
fn system(sh: &Shared, q: &[u8]) -> Option<Vec<u8>> {
    sh.detector.system_dns().into_iter().take(3).find_map(|s| detect::udp_query(s, q, Duration::from_millis(1500)))
}

fn answer(sh: &Arc<Shared>, q: &[u8]) -> Option<Vec<u8>> {
    let (host, qtype, qend) = parse_question(q)?;
    let route = sh.matcher.read().unwrap().route(&host);
    Some(match route {
        Route::Gate => gate(sh, &host, qtype, q, qend),
        Route::Leave => system(sh, q).or_else(|| sh.resolver.raw_cached(q)).unwrap_or_else(|| respond(q, qend, 2, None)),
        Route::Detect if matches!(qtype, TYPE_A | TYPE_AAAA | TYPE_HTTPS | TYPE_SVCB) => {
            // İki soru aynı anda sorulur, toplam süre yavaş olanınki kadardır.
            let (tx, real) = std::sync::mpsc::channel();
            let (sh2, q2) = (sh.clone(), q.to_vec());
            crate::engine::spawn("dns-gercek", move || { let _ = tx.send(sh2.resolver.raw_cached(&q2)); });
            if sh.detector.is_blocked(&host, &sh.resolver) { gate(sh, &host, qtype, q, qend) }
            else {
                // Şifreli DNS susarsa engelsiz siteler onu beklemez, Windows'un kendi DNS'i kullanılır.
                real.recv_timeout(Duration::from_millis(1200)).ok().flatten()
                    .or_else(|| system(sh, q).filter(|r| !sh.detector.is_block_page(r)))
                    .or_else(|| real.recv_timeout(Duration::from_secs(8)).ok().flatten())
                    .unwrap_or_else(|| respond(q, qend, 2, None))
            }
        }
        Route::Detect => sh.resolver.raw_cached(q).or_else(|| system(sh, q)).unwrap_or_else(|| respond(q, qend, 2, None)),
    })
}

/// UDP'ye sığmayan cevapta istemciye TCP ile yeniden sormasını söyler.
fn fit_udp(q: &[u8], r: Vec<u8>) -> Vec<u8> {
    let edns = q.len() > 12 && u16_at(q, 10).unwrap_or(0) > 0;
    if r.len() <= if edns { 1232 } else { 512 } { return r; }
    let Some((_, _, end)) = parse_question(q) else { return r };
    let mut t = respond(q, end, 0, None);
    t[2] |= 2;
    t
}

pub fn serve(sh: Arc<Shared>, sock: UdpSocket) {
    let _ = sock.set_read_timeout(Some(Duration::from_millis(300)));
    let sock = Arc::new(sock);
    let mut buf = [0u8; 4096];
    while !sh.stop.load(Ordering::Relaxed) {
        let Ok((n, from)) = sock.recv_from(&mut buf) else { continue };
        let (q, sh) = (buf[..n].to_vec(), sh.clone());
        // Cevap bekleyen sorgu portu elinde tutmaz: hat koptuğunda kapatıp açınca port meşgul kalırdı.
        let out = Arc::downgrade(&sock);
        crate::engine::spawn("dns", move || if let Some(r) = answer(&sh, &q) && let Some(out) = out.upgrade() { let _ = out.send_to(&fit_udp(&q, r), from); });
    }
}

pub fn serve_tcp(sh: Arc<Shared>, l: TcpListener) {
    let _ = l.set_nonblocking(true);
    while !sh.stop.load(Ordering::Relaxed) {
        let Ok((mut c, _)) = l.accept() else { std::thread::sleep(Duration::from_millis(100)); continue };
        let sh = sh.clone();
        crate::engine::spawn("dns-tcp", move || {
            let _ = c.set_nonblocking(false);
            let _ = c.set_read_timeout(Some(Duration::from_secs(5)));
            let mut len = [0u8; 2];
            while c.read_exact(&mut len).is_ok() {
                let mut q = vec![0u8; u16::from_be_bytes(len) as usize];
                if c.read_exact(&mut q).is_err() { break; }
                let Some(r) = answer(&sh, &q) else { break };
                if c.write_all(&[&(r.len() as u16).to_be_bytes()[..], &r].concat()).is_err() { break; }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn round_trip() {
        let q = build_query("Tr.rbxcdn.com", TYPE_A);
        let (n, t, end) = parse_question(&q).unwrap();
        assert_eq!((n.as_str(), t, end), ("tr.rbxcdn.com", 1, q.len()));
        let ip = Ipv4Addr::new(192, 0, 2, 7);
        assert_eq!(parse_answer(&respond(&q, end, 0, Some(ip))), Some((0, vec![ip], TTL)));
        assert_eq!(parse_answer(&respond(&q, end, 3, None)).unwrap().0, 3);
    }
    #[test]
    fn truncated_input_never_panics() {
        let q = build_query("discord.com", TYPE_A);
        let r = respond(&q, q.len(), 0, Some(Ipv4Addr::LOCALHOST));
        for i in 0..r.len() { let _ = parse_answer(&r[..i]); let _ = parse_question(&q[..i.min(q.len())]); }
    }
}
