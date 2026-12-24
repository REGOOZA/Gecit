//! Geçidin açılıp kapanması ve parçaların ortak durumu.
use crate::detect::Detector;
use crate::doh::Resolver;
use crate::domains::{self, Matcher, Route};
use crate::tls::{Kind, Strategy};
use crate::{dns, proxy, win};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Shutdown, TcpListener, TcpStream, UdpSocket};
use std::os::windows::io::AsRawSocket;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows::Win32::Networking::WinSock::{POLLRDNORM, SOCKET, WSAPOLLFD, WSAPoll};

pub const DNS_IP: Ipv4Addr = Ipv4Addr::new(127, 77, 0, 53);
/// Geliştirme kopyası kurulu geçitle çakışmasın.
pub const DEV_DNS_IP: Ipv4Addr = Ipv4Addr::new(127, 77, 0, 54);
const PORTS: [u16; 2] = [443, 80];
const ALT_PORTS: [u16; 5] = [2053, 2083, 2087, 2096, 8443];
const GENERAL_IPS: u8 = 100;
const ALT_IPS: u8 = 24;

pub fn spawn(name: &str, f: impl FnOnce() + Send + 'static) -> Option<JoinHandle<()>> {
    std::thread::Builder::new().name(name.into()).stack_size(256 * 1024).spawn(f).ok()
}

/// Her alan adına ayrı bir yerel adres verir. Ortak adres kullanılsaydı tarayıcılar farklı
/// CDN'lere giden HTTP/2 isteklerini tek bağlantıda birleştirir ve görseller yüklenmezdi.
struct Pool { general: Vec<Ipv4Addr>, alt: Vec<Ipv4Addr>, by_host: HashMap<String, (Ipv4Addr, Instant)> }

impl Pool {
    fn assign(&mut self, host: &str) -> Ipv4Addr {
        if let Some(e) = self.by_host.get_mut(host) { e.1 = Instant::now(); return e.0; }
        let ips = if domains::wants_alt_ports(host) { &self.alt } else { &self.general };
        let ip = ips.iter().copied().find(|ip| !self.by_host.values().any(|v| v.0 == *ip)).unwrap_or_else(|| {
            // Havuz doldu: en uzun süredir sorulmayan alan adının adresini devral.
            let (old, ip) = self.by_host.iter().filter(|(_, v)| ips.contains(&v.0)).min_by_key(|(_, v)| v.1).map(|(h, v)| (h.clone(), v.0)).unwrap();
            self.by_host.remove(&old);
            ip
        });
        self.by_host.insert(host.into(), (ip, Instant::now()));
        ip
    }
}

/// Etkinlik sayfasının bir satırı.
#[derive(Clone, PartialEq, Debug)]
pub struct Event { pub host: String, pub result: Result<Strategy, &'static str>, pub count: u32 }

pub struct Shared {
    /// En son bağlanan en başta. Yalnızca bellekte tutulur.
    events: Mutex<Vec<Event>>,
    pub matcher: RwLock<Matcher>,
    pub resolver: Arc<Resolver>,
    pub detector: Arc<Detector>,
    pub bytes: AtomicU64,
    pub stop: AtomicBool,
    /// Her ağ değişiminde artar; arayüz kontrolleri yeniler.
    pub net_changes: AtomicU64,
    /// Yerel adresler kayboldu, motor baştan kurulmalı.
    pub needs_restart: AtomicBool,
    offline: AtomicBool,
    system: bool,
    pool: Mutex<Pool>,
    learned: Mutex<HashMap<(String, Kind), Strategy>>,
    /// Cevap getirip sonra yarıda kesilen yöntemler; en sona bırakılır.
    broken: Mutex<HashSet<(String, Kind, Strategy)>>,
    best: Mutex<HashMap<Kind, Strategy>>,
    conns: Mutex<HashMap<u64, (TcpStream, TcpStream)>>,
    next_id: AtomicU64,
}

impl Shared {
    pub fn gated(&self, host: &str) -> bool {
        match self.matcher.read().unwrap().route(host) { Route::Gate => true, Route::Detect => self.detector.known(host) == Some(true), Route::Leave => false }
    }
    pub fn assign_ip(&self, host: &str) -> Ipv4Addr { self.pool.lock().unwrap().assign(host) }
    pub fn host_of(&self, ip: IpAddr) -> Option<String> {
        self.pool.lock().unwrap().by_host.iter().find(|(_, v)| IpAddr::V4(v.0) == ip).map(|(h, _)| h.clone())
    }
    /// Denenecek yöntemler ve ilkinin bu alan adında daha önce işe yarayıp yaramadığı.
    pub fn strategies(&self, host: &str, kind: Kind) -> (Vec<Strategy>, bool) {
        let learned = self.learned.lock().unwrap().get(&(host.to_string(), kind)).copied();
        let mut order: Vec<Strategy> = learned.into_iter().collect();
        if domains::direct_first(host) { order.push(Strategy::Direct); }
        order.extend(self.best.lock().unwrap().get(&kind));
        order.extend(Strategy::DESYNC);
        order.push(Strategy::Direct);
        let mut seen = Vec::new();
        order.retain(|s| !seen.contains(s) && { seen.push(*s); true });
        let broken = self.broken.lock().unwrap();
        order.sort_by_key(|s| broken.contains(&(host.to_string(), kind, *s)));
        (order, learned.is_some())
    }
    pub fn learn(&self, host: &str, kind: Kind, s: Strategy) {
        if self.learned.lock().unwrap().insert((host.into(), kind), s) != Some(s) { crate::tlog!("{host}: açıldı ({}, {kind:?})", "{host}: opened ({}, {kind:?})", s.name()); }
        if s != Strategy::Direct { self.best.lock().unwrap().insert(kind, s); }
    }
    /// Sunucudan cevap geldi ama bağlantı el sıkışma bitmeden kesildi.
    pub fn unlearn(&self, host: &str, kind: Kind, s: Strategy) {
        crate::tlog!("{host}: {} yarıda kesildi ({kind:?}), sıradaki yöntem denenecek", "{host}: {} was cut off ({kind:?}), the next method will be tried", s.name());
        let mut broken = self.broken.lock().unwrap();
        broken.insert((host.into(), kind, s));
        // Hepsi elendiyse sorun yöntemde değildir (zayıf hat olabilir): baştan başla.
        if broken.iter().filter(|b| b.0 == host && b.1 == kind).count() > Strategy::DESYNC.len() { broken.retain(|b| b.0 != host || b.1 != kind); }
        self.learned.lock().unwrap().remove(&(host.to_string(), kind));
        let mut best = self.best.lock().unwrap();
        if best.get(&kind) == Some(&s) { best.remove(&kind); }
    }
    /// İnternet hiç yanıt vermiyor; sorun geçitte değil, bağlantıda.
    pub fn line_down(&self) -> bool { self.offline.load(Ordering::Relaxed) || self.resolver.silent_for().is_some() }
    fn close_connections(&self) {
        for (a, b) in self.conns.lock().unwrap().values() { let _ = a.shutdown(Shutdown::Both); let _ = b.shutdown(Shutdown::Both); }
    }
    /// Uykudan uyanıldı ya da başka bir ağa geçildi: eski ağda öğrenilen her şey geçersizdir.
    fn network_changed(&self) {
        self.learned.lock().unwrap().clear();
        self.broken.lock().unwrap().clear();
        self.best.lock().unwrap().clear();
        self.resolver.reconnect(true);
        // Ölü bağlantılar kapanınca uygulamalar zaman aşımını beklemeden yeniden bağlanır.
        self.close_connections();
        self.detector.network_changed();
        if self.system { win::refresh_dns(); }
        self.net_changes.fetch_add(1, Ordering::SeqCst);
    }
    pub fn note(&self, host: &str, result: Result<Strategy, &'static str>) {
        let mut ev = self.events.lock().unwrap();
        let count = ev.iter().position(|e| e.host == host).map_or(0, |i| ev.remove(i).count) + 1;
        ev.insert(0, Event { host: host.into(), result, count });
        ev.truncate(200);
    }
    pub fn events(&self) -> Vec<Event> { self.events.lock().unwrap().clone() }
    pub fn register(&self, a: &TcpStream, b: &TcpStream) -> Option<u64> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.conns.lock().unwrap().insert(id, (a.try_clone().ok()?, b.try_clone().ok()?));
        if self.stop.load(Ordering::SeqCst) { self.unregister(id); return None; }
        Some(id)
    }
    pub fn unregister(&self, id: u64) { self.conns.lock().unwrap().remove(&id); }
    pub fn active(&self) -> usize { self.conns.lock().unwrap().len() }
}

pub struct Engine { pub shared: Arc<Shared>, threads: Vec<JoinHandle<()>>, addresses: Vec<Ipv4Addr>, system: bool }

fn bind_retry(ip: Ipv4Addr, port: u16) -> std::io::Result<TcpListener> {
    let end = Instant::now() + Duration::from_secs(3);
    loop {
        match TcpListener::bind((ip, port)) {
            // Yeni eklenen adres bir an kullanılamayabilir.
            Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable && Instant::now() < end => std::thread::sleep(Duration::from_millis(30)),
            r => return r,
        }
    }
}

/// Az önce kapanan geçidin portu bir an daha dolu görünebilir.
fn patient<T>(bind: impl Fn() -> std::io::Result<T>) -> std::io::Result<T> {
    let end = Instant::now() + Duration::from_secs(3);
    loop {
        match bind() {
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse && Instant::now() < end => std::thread::sleep(Duration::from_millis(50)),
            r => return r,
        }
    }
}

impl Engine {
    /// `system` kapalıyken Windows ayarlarına dokunmaz (geliştirme testi için).
    pub fn start(matcher: Matcher, provider: usize, system: bool) -> Result<Engine, String> {
        if system { win::remove_dns_rules(); }
        let count = GENERAL_IPS + ALT_IPS;
        let mut addresses = Vec::new();
        if system {
            // Belge adresleri (RFC 5737) gerçek internette kullanılmaz. 127.x yerine bunlar tercih edilir,
            // çünkü tarayıcılar genel bir siteden 127.x'e gömülü içerik yüklenmesini engeller.
            let list: Vec<Ipv4Addr> = (1..=count).map(|i| Ipv4Addr::new(192, 0, 2, i)).collect();
            match win::add_addresses(&list) {
                Ok(()) => addresses = list,
                Err(e) => { crate::tlog!("yerel adres eklenemedi ({e}), 127.77.1.x kullanılıyor", "couldn't add local addresses ({e}), using 127.77.1.x"); win::remove_addresses(&list); }
            }
        }
        let ips = if addresses.is_empty() { (1..=count).map(|i| Ipv4Addr::new(127, 77, 1, i)).collect() } else { addresses.clone() };
        let (general, alt) = ips.split_at(GENERAL_IPS as usize);
        let undo = |e: String| { win::remove_addresses(&addresses); e };

        let mut listeners = Vec::new();
        for ip in &ips {
            for port in PORTS.iter().chain(if alt.contains(ip) { &ALT_PORTS[..] } else { &[] }) {
                match bind_retry(*ip, *port).and_then(|l| l.set_nonblocking(true).map(|_| l)) {
                    Ok(l) => listeners.push(l),
                    Err(e) if *port == 443 => { crate::tlog!("443 portu açılamadı: {e}", "couldn't open port 443: {e}"); return Err(undo(crate::t!("443 numaralı port başka bir programda", "Port 443 is used by another program").into())) }
                    Err(e) => crate::tlog!("{ip}:{port} açılamadı: {e}", "couldn't open {ip}:{port}: {e}"),
                }
            }
        }
        let dns_ip = if system { DNS_IP } else { DEV_DNS_IP };
        let busy = |e: std::io::Error| { crate::tlog!("DNS portu açılamadı: {e}", "couldn't open the DNS port: {e}"); undo(crate::t!("DNS portu meşgul", "The DNS port is busy").into()) };
        let sock = patient(|| UdpSocket::bind((dns_ip, 53))).map_err(busy)?;
        let tcp = patient(|| TcpListener::bind((dns_ip, 53))).map_err(busy)?;
        let resolver = Resolver::new(provider).map_err(|e| undo(crate::tf!("DNS istemcisi açılamadı ({e})", "Couldn't start the DNS client ({e})")))?;
        let shared = Arc::new(Shared {
            matcher: RwLock::new(matcher.clone()), events: Mutex::default(), resolver: Arc::new(resolver), detector: Arc::default(), bytes: AtomicU64::new(0), stop: AtomicBool::new(false), net_changes: AtomicU64::new(0), needs_restart: AtomicBool::new(false), offline: AtomicBool::new(false), system,
            pool: Mutex::new(Pool { general: general.to_vec(), alt: alt.to_vec(), by_host: HashMap::new() }),
            learned: Mutex::default(), broken: Mutex::default(), best: Mutex::default(), conns: Mutex::default(), next_id: AtomicU64::new(0),
        });
        if system { shared.detector.load(win::data_dir().join("bulunan.txt")); }
        let (a, b, c, d) = (shared.clone(), shared.clone(), shared.clone(), shared.clone());
        let threads = [spawn("kabul", move || accept_loop(a, listeners)), spawn("dns", move || dns::serve(b, sock)), spawn("dns-tcp", move || dns::serve_tcp(c, tcp)), spawn("ag", move || watch_network(d))].into_iter().flatten().collect();
        let mut engine = Engine { shared, threads, addresses, system };
        if system && let Err(e) = win::set_dns_rules(&matcher.rule_names(), DNS_IP) {
            engine.stop();
            return Err(crate::tf!("DNS kuralı yazılamadı ({e})", "Couldn't write the DNS rule ({e})"));
        }
        crate::tlog!("geçit açık, {}", "gate is on, {}", if matcher.everything() { crate::t!("tüm bilgisayar", "whole computer").into() } else { crate::tf!("{} alan adı", "domains: {}", matcher.len()) });
        Ok(engine)
    }

    pub fn update(&self, m: Matcher) -> Result<(), String> {
        *self.shared.matcher.write().unwrap() = m.clone();
        if self.system { win::set_dns_rules(&m.rule_names(), DNS_IP).map_err(|e| crate::tf!("DNS kuralı yazılamadı ({e})", "Couldn't write the DNS rule ({e})"))?; }
        Ok(())
    }

    pub fn stop(&mut self) {
        if self.shared.stop.swap(true, Ordering::SeqCst) { return; }
        // Önce DNS kuralı kalkar: yeni bağlantılar kapanan geçide yönelmesin.
        if self.system { win::remove_dns_rules(); }
        self.shared.close_connections();
        for t in self.threads.drain(..) { let _ = t.join(); }
        if self.system { win::remove_dns_rules(); } // izleyici tam o sırada yeniden yazmış olabilir
        win::remove_addresses(&self.addresses);
        crate::tlog!("geçit kapandı", "gate is off");
    }
}
impl Drop for Engine { fn drop(&mut self) { self.stop(); } }

/// İnternete çıkılan yerel adres; bağlantı yoksa `None`. Paket göndermez.
fn outgoing_ip() -> Option<IpAddr> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("1.1.1.1:53").ok()?;
    s.local_addr().ok().map(|a| a.ip()).filter(|ip| !ip.is_unspecified() && !ip.is_loopback())
}

/// Bir önceki ve şimdiki ağa bakıp ne yapılacağını söyler.
#[derive(PartialEq, Debug)]
enum Change { None, Back, New }
type Net = (IpAddr, Vec<Ipv4Addr>);
fn compare(last: &Option<Net>, now: &Net, was_offline: bool, slept: bool) -> Change {
    match last {
        Some(l) if l != now || slept => Change::New,
        Some(_) if was_offline => Change::Back,
        _ => Change::None,
    }
}

/// Ağ değişimini, uykuyu ve başka programların sildiği ayarları izler.
fn watch_network(sh: Arc<Shared>) {
    let probe_ip = sh.pool.lock().unwrap().general[0];
    let now_net = || outgoing_ip().map(|ip| (ip, win::dns_servers().1));
    let mut last = now_net();
    let (mut offline, mut calibrated, mut tick) = (last.is_none(), Instant::now(), Instant::now());
    sh.detector.calibrate();
    while !sh.stop.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(250));
        let gap = tick.elapsed();
        if gap < Duration::from_secs(2) { continue; }
        tick = Instant::now();
        if sh.system {
            if !sh.matcher.read().unwrap().rule_names().is_empty() && !win::dns_rules_ok() && !sh.stop.load(Ordering::SeqCst) {
                crate::tlog!("DNS kuralı silinmiş, yeniden yazılıyor", "the DNS rule was removed, writing it again");
                let names = sh.matcher.read().unwrap().rule_names();
                if let Err(e) = win::set_dns_rules(&names, DNS_IP) { crate::tlog!("DNS kuralı yazılamadı: {}", "couldn't write the DNS rule: {}", e.message()); }
            }
            if UdpSocket::bind((probe_ip, 0)).is_err() && !sh.needs_restart.swap(true, Ordering::SeqCst) { crate::tlog!("yerel adresler silinmiş, geçit yeniden kurulacak", "local addresses were removed, gate will be set up again"); }
        }
        let Some(now) = now_net() else { if !offline { crate::tlog!("internet bağlantısı yok", "no internet connection"); } offline = true; sh.offline.store(true, Ordering::Relaxed); continue };
        sh.offline.store(false, Ordering::Relaxed);
        match compare(&last, &now, offline, gap > Duration::from_secs(10)) {
            Change::New => { crate::tlog!("ağ değişti ya da bilgisayar uyandı, bağlantılar yenileniyor", "the network changed or the computer woke up, renewing connections"); sh.network_changed(); calibrated = Instant::now(); }
            Change::Back => { crate::tlog!("internet geri geldi", "internet is back"); sh.resolver.reconnect(false); }
            Change::None => {}
        }
        if last.is_none() { sh.net_changes.fetch_add(1, Ordering::SeqCst); }
        (last, offline) = (Some(now), false);
        if calibrated.elapsed() > Duration::from_secs(15) { sh.detector.calibrate(); calibrated = Instant::now(); }
        tick = Instant::now(); // ölçümlerin kendi süresi uyku sayılmasın
    }
}

fn accept_loop(sh: Arc<Shared>, listeners: Vec<TcpListener>) {
    let mut fds: Vec<WSAPOLLFD> = listeners.iter().map(|l| WSAPOLLFD { fd: SOCKET(l.as_raw_socket() as usize), events: POLLRDNORM, revents: Default::default() }).collect();
    while !sh.stop.load(Ordering::Relaxed) {
        let n = unsafe { WSAPoll(fds.as_mut_ptr(), fds.len() as u32, 250) };
        if n < 0 { std::thread::sleep(Duration::from_millis(50)); }
        if n <= 0 { continue; }
        let mut any = false;
        for (l, _) in listeners.iter().zip(&fds).filter(|(_, fd)| fd.revents.0 != 0) {
            while let Ok((c, _)) = l.accept() {
                any = true;
                if c.set_nonblocking(false).is_err() { continue; }
                let sh = sh.clone();
                spawn("baglanti", move || proxy::handle(sh, c));
            }
        }
        // Hatalı bir dinleyici işlemciyi boşa döndürmesin.
        if !any { std::thread::sleep(Duration::from_millis(50)); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn network_changes_are_told_apart() {
        let net = |a: u8| (IpAddr::from([172, 20, 10, a]), vec![Ipv4Addr::new(172, 20, 10, 1)]);
        let old = Some(net(2));
        assert_eq!(compare(&old, &net(2), false, false), Change::None);
        assert_eq!(compare(&old, &net(2), true, false), Change::Back);
        assert_eq!(compare(&old, &net(2), false, true), Change::New);
        assert_eq!(compare(&old, &net(3), true, false), Change::New);
        assert_eq!(compare(&old, &(old.clone().unwrap().0, vec![]), false, false), Change::New);
        assert_eq!(compare(&None, &net(2), true, false), Change::None);
    }
    #[test]
    fn pool_gives_distinct_addresses_and_recycles_oldest() {
        let ip = |n| Ipv4Addr::new(192, 0, 2, n);
        let mut p = Pool { general: vec![ip(1), ip(2)], alt: vec![ip(9)], by_host: HashMap::new() };
        let a = p.assign("a.com");
        std::thread::sleep(Duration::from_millis(2));
        assert_ne!(a, p.assign("b.com"));
        assert_eq!(p.assign("x.discord.media"), ip(9));
        assert_eq!(p.assign("a.com"), a);
        std::thread::sleep(Duration::from_millis(2));
        assert_eq!(p.assign("c.com"), ip(2)); // b.com en eskiydi
        assert_eq!(p.by_host.len(), 3);
    }
}
