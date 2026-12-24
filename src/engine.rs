//! Geçidin açılıp kapanması ve parçaların ortak durumu.
use crate::detect::Detector;
use crate::doh::Resolver;
use crate::domains::{self, Matcher, Route};
use crate::tls::Strategy;
use crate::{dns, proxy, win};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Shutdown, TcpListener, TcpStream, UdpSocket};
use std::os::windows::io::AsRawSocket;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows::Win32::Networking::WinSock::{POLLRDNORM, SOCKET, WSAPOLLFD, WSAPoll};

pub const DNS_IP: Ipv4Addr = Ipv4Addr::new(127, 77, 0, 53);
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

pub struct Shared {
    pub matcher: RwLock<Matcher>,
    pub resolver: Arc<Resolver>,
    pub detector: Arc<Detector>,
    pub bytes: AtomicU64,
    pub stop: AtomicBool,
    pool: Mutex<Pool>,
    /// Düz HTTP ve TLS ayrı öğrenilir; birinde işe yarayan ötekinde yavaş olabilir.
    learned: Mutex<HashMap<(String, bool), Strategy>>,
    best: Mutex<Strategy>,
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
    pub fn strategies(&self, host: &str, tls: bool) -> (Vec<Strategy>, bool) {
        let learned = self.learned.lock().unwrap().get(&(host.to_string(), tls)).copied();
        let mut order: Vec<Strategy> = learned.into_iter().collect();
        if domains::direct_first(host) { order.push(Strategy::Direct); }
        order.push(*self.best.lock().unwrap());
        order.extend(Strategy::DESYNC);
        order.push(Strategy::Direct);
        let mut seen = Vec::new();
        order.retain(|s| !seen.contains(s) && { seen.push(*s); true });
        (order, learned.is_some())
    }
    pub fn learn(&self, host: &str, tls: bool, s: Strategy) {
        if self.learned.lock().unwrap().insert((host.into(), tls), s) != Some(s) { crate::log!("{host}: açıldı ({})", s.name()); }
        if tls && s != Strategy::Direct { *self.best.lock().unwrap() = s; }
    }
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
                Err(e) => { crate::log!("yerel adres eklenemedi ({e}), 127.77.1.x kullanılıyor"); win::remove_addresses(&list); }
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
                    Err(e) if *port == 443 => return Err(undo(format!("443 numaralı port başka bir programda ({e})"))),
                    Err(e) => crate::log!("{ip}:{port} açılamadı: {e}"),
                }
            }
        }
        let sock = UdpSocket::bind((DNS_IP, 53)).map_err(|e| undo(format!("DNS portu açılamadı ({e})")))?;
        let tcp = TcpListener::bind((DNS_IP, 53)).map_err(|e| undo(format!("DNS portu açılamadı ({e})")))?;
        let resolver = Resolver::new(provider).map_err(|e| undo(format!("DNS istemcisi açılamadı ({e})")))?;
        let shared = Arc::new(Shared {
            matcher: RwLock::new(matcher.clone()), resolver: Arc::new(resolver), detector: Arc::default(), bytes: AtomicU64::new(0), stop: AtomicBool::new(false),
            pool: Mutex::new(Pool { general: general.to_vec(), alt: alt.to_vec(), by_host: HashMap::new() }),
            learned: Mutex::default(), best: Mutex::new(Strategy::DESYNC[0]), conns: Mutex::default(), next_id: AtomicU64::new(0),
        });
        let (a, b, c, d) = (shared.clone(), shared.clone(), shared.clone(), shared.clone());
        let threads = [spawn("kabul", move || accept_loop(a, listeners)), spawn("dns", move || dns::serve(b, sock)), spawn("dns-tcp", move || dns::serve_tcp(c, tcp)), spawn("ag", move || watch_network(d))].into_iter().flatten().collect();
        let mut engine = Engine { shared, threads, addresses, system };
        if system && let Err(e) = win::set_dns_rules(&matcher.rule_names(), DNS_IP) {
            engine.stop();
            return Err(format!("DNS kuralı yazılamadı ({e})"));
        }
        crate::log!("geçit açık, {}", if matcher.everything() { "tüm bilgisayar".into() } else { format!("{} alan adı", matcher.len()) });
        Ok(engine)
    }

    pub fn update(&self, m: Matcher) -> Result<(), String> {
        *self.shared.matcher.write().unwrap() = m.clone();
        if self.system { win::set_dns_rules(&m.rule_names(), DNS_IP).map_err(|e| format!("DNS kuralı yazılamadı ({e})"))?; }
        Ok(())
    }

    pub fn stop(&mut self) {
        if self.shared.stop.swap(true, Ordering::SeqCst) { return; }
        // Önce DNS kuralı kalkar: yeni bağlantılar kapanan geçide yönelmesin.
        if self.system { win::remove_dns_rules(); }
        for (a, b) in self.shared.conns.lock().unwrap().values() { let _ = a.shutdown(Shutdown::Both); let _ = b.shutdown(Shutdown::Both); }
        for t in self.threads.drain(..) { let _ = t.join(); }
        win::remove_addresses(&self.addresses);
        crate::log!("geçit kapandı");
    }
}
impl Drop for Engine { fn drop(&mut self) { self.stop(); } }

/// Wi-Fi değişince operatör DNS bilgisi yenilenir.
fn watch_network(sh: Arc<Shared>) {
    sh.detector.calibrate();
    let mut last = Instant::now();
    while !sh.stop.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(250));
        if last.elapsed() > Duration::from_secs(15) { sh.detector.calibrate(); last = Instant::now(); }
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
