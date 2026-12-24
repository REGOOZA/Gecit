//! Bir sitenin engelli olup olmadığını anlar. crate::t!("Tüm bilgisayar", "Whole computer") modu ve Test sayfası kullanır.
//!
//! İki tür engel var. Bazı sitelerde operatörün DNS'i gerçek adres yerine uyarı sayfasını verir.
//! Bazılarında DNS doğrudur ama bağlantı site adı görülünce kesilir; bunu yalnızca denemek gösterir.
use crate::dns;
use crate::doh::{Lookup, Resolver};
use crate::domains;
use crate::proxy;
use crate::tls::{self, Kind, Strategy};
use crate::win;
use std::collections::HashMap;
use std::path::PathBuf;
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub fn udp_query(server: Ipv4Addr, msg: &[u8], timeout: Duration) -> Option<Vec<u8>> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.set_read_timeout(Some(timeout)).ok()?;
    s.connect((server, 53)).ok()?;
    s.send(msg).ok()?;
    let mut buf = [0u8; 4096];
    let n = s.recv(&mut buf).ok()?;
    (n >= 12 && buf[..2] == msg[..2]).then(|| buf[..n].to_vec())
}

fn ask(server: Ipv4Addr, host: &str, ms: u64) -> Option<Vec<Ipv4Addr>> {
    let r = udp_query(server, &dns::build_query(host, dns::TYPE_A), Duration::from_millis(ms))?;
    Some(dns::parse_answer(&r)?.1)
}

#[derive(Default)]
struct Network { current: Vec<Ipv4Addr>, isp: Vec<Ipv4Addr>, block_pages: Vec<Ipv4Addr>, checked: Option<Instant> }

#[derive(Default)]
pub struct Detector {
    net: Mutex<Network>,
    verdicts: Mutex<HashMap<String, (bool, Instant)>>,
    /// Şu anda denenen adlar; aynı sitenin eşzamanlı soruları tek sonucu bekler.
    /// Değer: doğrudan bağlantı kesildi, yani büyük olasılıkla engelli.
    pending: Mutex<HashMap<String, bool>>, done: Condvar,
    /// Bulunan engelli siteler sonraki açılış için burada durur. Engelsizler yazılmaz.
    file: OnceLock<PathBuf>,
}

/// İlk kez görülen sitede sonucun en çok beklendiği süre.
const HOLD: Duration = Duration::from_millis(350);
/// Kopma görüldüyse kesin sonuç bu süreye kadar beklenir; yoksa ilk açılış hata verirdi.
const HOLD_SUSPECT: Duration = Duration::from_millis(2500);

/// Sonucun kaydedileceği ad: sitenin kendisi engelliyse alt adları da engellidir.
fn scope(host: &str) -> &str { let site = domains::site(host); if host.strip_prefix("www.") == Some(site) { site } else { host } }


const BTK: Ipv4Addr = Ipv4Addr::new(195, 175, 254, 2);

impl Detector {
    /// Ağ değiştiyse operatörün uyarı sayfasının adresini yeniden öğrenir.
    pub fn calibrate(&self) {
        let (current, isp) = win::dns_servers();
        {
            let mut n = self.net.lock().unwrap();
            let same = n.isp == isp && n.checked.is_some_and(|t| t.elapsed() < Duration::from_secs(600));
            n.current = current;
            if same { return; }
            n.isp = isp.clone();
        }
        // Birbiriyle ilgisiz iki engelli site aynı adresi veriyorsa o, uyarı sayfasıdır.
        let pages = isp.first().and_then(|s| {
            let patient = |h| (0..2).find_map(|_| ask(*s, h, 1500));
            let (a, b) = (patient("discord.com")?, patient("www.roblox.com")?);
            Some(a.into_iter().filter(|ip| b.contains(ip)).collect::<Vec<_>>())
        }).unwrap_or_default();
        crate::tlog!("operatör DNS {isp:?}, uyarı sayfası {pages:?}", "ISP DNS {isp:?}, block page {pages:?}");
        let mut n = self.net.lock().unwrap();
        let pages_empty = pages.is_empty();
        n.block_pages = pages;
        // Cevap alınamadıysa bir sonraki turda yeniden dene.
        n.checked = (!pages_empty).then(Instant::now);
    }
    /// Başka bir ağa geçildi: engeller operatöre göre değişir. Engelli bulunanlar kalır, geçit onları her ağda açar.
    pub fn network_changed(&self) {
        self.verdicts.lock().unwrap().retain(|_, v| v.0);
        *self.net.lock().unwrap() = Network::default();
        self.calibrate();
    }
    pub fn is_block_page(&self, reply: &[u8]) -> bool {
        let net = self.net.lock().unwrap();
        dns::parse_answer(reply).is_some_and(|a| a.1.iter().any(|ip| *ip == BTK || net.block_pages.contains(ip)))
    }
    pub fn system_dns(&self) -> Vec<Ipv4Addr> { let n = self.net.lock().unwrap(); n.current.iter().chain(&n.isp).copied().collect() }

    /// Operatör DNS'inin cevabı: (engelli mi, adresler). Bu ağda DNS işareti yoksa ilki `None`.
    fn isp_answer(&self, host: &str) -> (Option<bool>, Vec<Ipv4Addr>) {
        let (Some(server), pages) = ({ let n = self.net.lock().unwrap(); (n.isp.first().copied(), n.block_pages.clone()) }) else { return (None, vec![]) };
        let Some(ips) = ask(server, host, 350) else { return (None, vec![]) };
        if ips.iter().any(|ip| pages.contains(ip) || *ip == BTK) { return (Some(true), vec![]); }
        ((!pages.is_empty()).then_some(false), ips)
    }

    /// Önceki açılışlarda bulunan engelli siteleri yükler.
    pub fn load(&self, file: PathBuf) {
        let until = Instant::now() + Duration::from_secs(86400);
        let text = std::fs::read_to_string(&file).unwrap_or_default();
        self.verdicts.lock().unwrap().extend(text.lines().map(str::trim).filter(|l| !l.is_empty()).take(2000).map(|l| (l.to_string(), (true, until))));
        let _ = self.file.set(file);
    }
    pub fn known(&self, host: &str) -> Option<bool> {
        let v = self.verdicts.lock().unwrap();
        let get = |h: &str| v.get(h).filter(|v| v.1 > Instant::now()).map(|v| v.0);
        if get(domains::site(host)) == Some(true) { return Some(true); }
        get(scope(host))
    }
    fn remember(&self, key: &str, blocked: bool, secs: u64) {
        {
            let mut v = self.verdicts.lock().unwrap();
            if v.len() > 5000 { v.retain(|_, x| x.0); }
            let old = v.insert(key.into(), (blocked, Instant::now() + Duration::from_secs(secs))).is_some_and(|o| o.0);
            if old == blocked { return; }
        }
        if blocked { crate::tlog!("{key}: engelli bulundu, geçide alındı", "{key}: found to be blocked, now going through Gate"); }
        if let Some(f) = self.file.get() { let _ = std::fs::write(f, self.found().join("\n")); }
    }
    pub fn found(&self) -> Vec<String> {
        let mut l: Vec<_> = self.verdicts.lock().unwrap().iter().filter(|(_, v)| v.0).map(|(h, _)| h.clone()).collect();
        l.sort();
        l
    }

    pub fn is_blocked(self: &Arc<Self>, host: &str, resolver: &Arc<Resolver>) -> bool {
        if let Some(b) = self.known(host) { return b; }
        let key = scope(host).to_string();
        // Site daha önce denendiyse yeni alt adları bekletmeden arka planda denenir.
        let hold = key == domains::site(host) || self.verdicts.lock().unwrap().get(domains::site(host)).is_none();
        let first = { let mut p = self.pending.lock().unwrap(); !p.contains_key(&key) && p.insert(key.clone(), false).is_none() };
        if first {
            let (me, resolver, host, key) = (self.clone(), resolver.clone(), host.to_string(), key.clone());
            let started = Instant::now();
            crate::engine::spawn("yokla", move || {
                let (says, mut ips) = me.isp_answer(&host);
                if says != Some(true) && ips.is_empty() && let Lookup::Found(v) = resolver.lookup(&host) { ips = v; }
                let blocked = says == Some(true) || ips.first().is_some_and(|ip| direct(*ip, &host) == Attempt::Cut && {
                    me.pending.lock().unwrap().insert(key.clone(), true);
                    me.done.notify_all();
                    // Site adı gizlenince açılıyorsa sorun sunucuda değil, engeldedir.
                    Strategy::DESYNC.iter().any(|s| attempt(*ip, &host, *s, Kind::Tls13) == Attempt::Open)
                });
                me.remember(&key, blocked, 86400);
                let site = domains::site(&host).to_string();
                if site != key { me.verdicts.lock().unwrap().entry(site).or_insert((false, Instant::now())); }
                me.pending.lock().unwrap().remove(&key);
                me.done.notify_all();
                // Cevap çoktan verildiyse Windows eski adresi unutsun.
                if blocked && (!hold || started.elapsed() > HOLD_SUSPECT) { win::refresh_dns(); }
            });
        }
        if hold {
            let start = Instant::now();
            let mut p = self.pending.lock().unwrap();
            while let Some(&suspect) = p.get(&key) {
                let Some(left) = (if suspect { HOLD_SUSPECT } else { HOLD }).checked_sub(start.elapsed()).filter(|d| !d.is_zero()) else { break };
                p = self.done.wait_timeout(p, left).unwrap().0;
            }
        }
        self.known(host) == Some(true)
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Attempt { Open, Cut, Unreachable }

/// Tek bir TLS denemesi. Sunucudan gelen her cevap, yolun açık olduğunu gösterir.
pub fn attempt(ip: Ipv4Addr, host: &str, s: Strategy, kind: Kind) -> Attempt {
    let Ok(mut c) = TcpStream::connect_timeout(&SocketAddr::from((ip, 443)), Duration::from_millis(2500)) else { return Attempt::Unreachable };
    let _ = c.set_nodelay(true);
    let _ = c.set_read_timeout(Some(Duration::from_secs(3)));
    let msg = tls::hello(host, kind);
    let at = tls::find_sni(&msg).map_or(0, |(p, n)| p + domains::split_offset(&n));
    let mut b = [0u8; 4096];
    match proxy::send_steps(&mut c, &tls::plan(s, &msg, at)).and_then(|_| c.read(&mut b)) {
        Ok(n) if n > 0 && (kind != Kind::Tls12 || proxy::finish_flight(&mut c, &mut b[..n].to_vec())) => Attempt::Open,
        _ => Attempt::Cut,
    }
}

/// Zayıf hatta kaybolan bir paket engel sanılmasın diye cevapsız kalan deneme tekrarlanır.
fn direct(ip: Ipv4Addr, host: &str) -> Attempt {
    let t = Instant::now();
    match attempt(ip, host, Strategy::Direct, Kind::Tls13) { Attempt::Cut if t.elapsed() > Duration::from_secs(2) => attempt(ip, host, Strategy::Direct, Kind::Tls13), a => a }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Report { pub host: String, pub dns: Option<bool>, pub direct: Option<Attempt>, pub gate: Option<Strategy>,
    /// Aynı yöntem TLS 1.2 kullanan eski tür uygulamalarda da sonuna kadar gidiyor mu?
    pub apps: bool }
impl Report { pub fn blocked(&self) -> bool { self.dns == Some(true) || (self.direct == Some(Attempt::Cut) && self.gate.is_some()) } }

/// Test sayfası: geçit kapalıyken de çalışır.
pub fn diagnose(host: &str) -> Report {
    let mut r = Report { host: host.into(), dns: None, direct: None, gate: None, apps: false };
    let d = Detector::default();
    d.calibrate();
    r.dns = d.isp_answer(host).0;
    let Ok(resolver) = Resolver::new(0) else { return r };
    let Lookup::Found(ips) = resolver.lookup(host) else { return r };
    r.direct = Some(direct(ips[0], host));
    if r.direct != Some(Attempt::Unreachable) { 
        // Hem tarayıcıların hem eski tür bağlantı kuran uygulamaların geçebildiği yöntem tercih edilir.
        let works = |s: &Strategy, k| attempt(ips[0], host, *s, k) == Attempt::Open;
        let open: Vec<_> = Strategy::DESYNC.into_iter().filter(|s| works(s, Kind::Tls13)).collect();
        let both = open.iter().find(|s| works(s, Kind::Tls12)).copied();
        r.apps = both.is_some();
        r.gate = both.or(open.first().copied());
    }
    r
}

/// TCP el sıkışma süresi: (ortanca, en yüksek) ms.
pub fn latency(host: Option<&str>) -> Option<(u32, u32)> {
    let ip = match host { None => Ipv4Addr::new(1, 1, 1, 1), Some(h) => match Resolver::new(0).ok()?.lookup(h) { Lookup::Found(v) => v[0], _ => return None } };
    let mut t: Vec<u32> = (0..7).filter_map(|_| {
        let s = Instant::now();
        TcpStream::connect_timeout(&SocketAddr::from((ip, 443)), Duration::from_secs(2)).ok()?;
        let ms = s.elapsed().as_millis() as u32;
        std::thread::sleep(Duration::from_millis(120));
        Some(ms)
    }).collect();
    t.sort();
    Some((*t.get(t.len() / 2)?, *t.last()?))
}

/// Uygulamaların izlediği yoldan (Windows DNS'i, sonra geçit) TLS 1.2 el sıkışması dener.
pub fn app_path_open(host: &str) -> bool {
    use std::io::Write;
    use std::net::ToSocketAddrs;
    let Some(to) = (host, 443).to_socket_addrs().ok().and_then(|mut a| a.find(|a| a.is_ipv4())) else { return false };
    let Ok(mut c) = TcpStream::connect_timeout(&to, Duration::from_secs(4)) else { return false };
    let _ = c.set_read_timeout(Some(Duration::from_secs(12)));
    c.write_all(&tls::hello(host, Kind::Tls12)).is_ok() && { let mut got = vec![]; proxy::finish_flight(&mut c, &mut got) && got.first() == Some(&tls::HANDSHAKE) }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn verdicts_cover_subdomains_and_survive_restart() {
        let file = std::env::temp_dir().join(format!("gecit-test-{}.txt", std::process::id()));
        let d = Detector::default();
        d.load(file.clone());
        d.remember(scope("www.engelli.com"), true, 60);
        d.remember("tek.barindirma.com", true, 60);
        d.remember("temiz.com", false, 60);
        assert_eq!(d.known("cdn.engelli.com"), Some(true));
        assert_eq!(d.known("baska.barindirma.com"), None);
        assert_eq!(d.known("www.temiz.com"), Some(false));
        let again = Detector::default();
        again.load(file.clone());
        let _ = std::fs::remove_file(file);
        assert_eq!(again.found(), ["engelli.com", "tek.barindirma.com"]);
    }
}
