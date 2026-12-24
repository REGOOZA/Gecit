//! Bir sitenin engelli olup olmadığını anlar. "Tüm bilgisayar" modu ve Test sayfası kullanır.
//!
//! Asıl işaret operatörün DNS'idir: engelli sitelerde gerçek adres yerine hep aynı uyarı
//! sayfasını verir. Bu soru şifreli DNS sorgusuyla aynı anda sorulduğu için bekletmez.
use crate::dns;
use crate::doh::{Lookup, Resolver};
use crate::domains;
use crate::proxy;
use crate::tls::{self, Strategy};
use crate::win;
use std::collections::HashMap;
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex};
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
pub struct Detector { net: Mutex<Network>, verdicts: Mutex<HashMap<String, (bool, Instant)>> }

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
        crate::log!("operatör DNS {isp:?}, uyarı sayfası {pages:?}");
        let mut n = self.net.lock().unwrap();
        let pages_empty = pages.is_empty();
        n.block_pages = pages;
        // Cevap alınamadıysa bir sonraki turda yeniden dene.
        n.checked = (!pages_empty).then(Instant::now);
    }
    pub fn system_dns(&self) -> Vec<Ipv4Addr> { let n = self.net.lock().unwrap(); n.current.iter().chain(&n.isp).copied().collect() }

    /// Operatör DNS'ine göre engelli mi? Bu ağda DNS işareti yoksa `None`.
    fn isp_says_blocked(&self, host: &str) -> Option<bool> {
        let (server, pages) = { let n = self.net.lock().unwrap(); (*n.isp.first()?, n.block_pages.clone()) };
        let ips = ask(server, host, 350)?;
        if ips.iter().any(|ip| pages.contains(ip) || *ip == BTK) { return Some(true); }
        (!pages.is_empty()).then_some(false)
    }

    pub fn known(&self, host: &str) -> Option<bool> { self.verdicts.lock().unwrap().get(host).filter(|v| v.1 > Instant::now()).map(|v| v.0) }
    pub fn remember(&self, host: &str, blocked: bool) { self.remember_for(host, blocked, if blocked { 86400 } else { 3600 }) }
    fn remember_for(&self, host: &str, blocked: bool, secs: u64) {
        let mut v = self.verdicts.lock().unwrap();
        if v.len() > 5000 { v.retain(|_, x| x.0); }
        if v.insert(host.into(), (blocked, Instant::now() + Duration::from_secs(secs))).is_none_or(|o| !o.0) && blocked {
            crate::log!("{host}: engelli bulundu, geçide alındı");
        }
    }
    pub fn found(&self) -> Vec<String> {
        let mut l: Vec<_> = self.verdicts.lock().unwrap().iter().filter(|(_, v)| v.0).map(|(h, _)| h.clone()).collect();
        l.sort();
        l
    }

    pub fn is_blocked(self: &Arc<Self>, host: &str, resolver: &Arc<Resolver>) -> bool {
        if let Some(b) = self.known(host) { return b; }
        if let Some(b) = self.isp_says_blocked(host) { self.remember(host, b); return b; }
        // İşaret yok: siteyi bekletmeden doğrudan bırak, arka planda gerçekten dene.
        self.remember_for(host, false, 60);
        let (me, resolver, host) = (self.clone(), resolver.clone(), host.to_string());
        crate::engine::spawn("yokla", move || {
            let Lookup::Found(ips) = resolver.lookup(&host) else { return };
            if direct(ips[0], &host) == Attempt::Cut && Strategy::DESYNC.iter().any(|s| attempt(ips[0], &host, *s) == Attempt::Open) {
                me.remember(&host, true);
                win::refresh_dns();
            }
        });
        false
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Attempt { Open, Cut, Unreachable }

/// Tek bir TLS denemesi. Sunucudan gelen her cevap, yolun açık olduğunu gösterir.
pub fn attempt(ip: Ipv4Addr, host: &str, s: Strategy) -> Attempt {
    let Ok(mut c) = TcpStream::connect_timeout(&SocketAddr::from((ip, 443)), Duration::from_millis(2500)) else { return Attempt::Unreachable };
    let _ = c.set_nodelay(true);
    let _ = c.set_read_timeout(Some(Duration::from_secs(3)));
    let msg = tls::hello(host);
    let at = tls::find_sni(&msg).map_or(0, |(p, n)| p + domains::split_offset(&n));
    let mut b = [0u8; 64];
    match proxy::send_steps(&mut c, &tls::plan(s, &msg, at)).and_then(|_| c.read(&mut b)) { Ok(n) if n > 0 => Attempt::Open, _ => Attempt::Cut }
}

/// Zayıf hatta tek bir kayıp engel sanılmasın diye olumsuz sonuç ikinci denemeyle doğrulanır.
fn direct(ip: Ipv4Addr, host: &str) -> Attempt {
    match attempt(ip, host, Strategy::Direct) { Attempt::Cut => attempt(ip, host, Strategy::Direct), a => a }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Report { pub host: String, pub dns: Option<bool>, pub direct: Option<Attempt>, pub gate: Option<Strategy> }
impl Report { pub fn blocked(&self) -> bool { self.dns == Some(true) || (self.direct == Some(Attempt::Cut) && self.gate.is_some()) } }

/// Test sayfası: geçit kapalıyken de çalışır.
pub fn diagnose(host: &str) -> Report {
    let mut r = Report { host: host.into(), dns: None, direct: None, gate: None };
    let d = Detector::default();
    d.calibrate();
    r.dns = d.isp_says_blocked(host);
    let Ok(resolver) = Resolver::new(0) else { return r };
    let Lookup::Found(ips) = resolver.lookup(host) else { return r };
    r.direct = Some(direct(ips[0], host));
    if r.direct != Some(Attempt::Unreachable) { r.gate = Strategy::DESYNC.into_iter().find(|s| attempt(ips[0], host, *s) == Attempt::Open); }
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
