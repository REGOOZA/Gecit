//! Şifreli DNS (DNS over HTTPS), WinHTTP ile. Operatörün sahte DNS cevaplarını devre dışı bırakır.
use crate::dns;
use std::collections::HashMap;
use std::ffi::c_void;
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::{Arc, Mutex, RwLock};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use windows::Win32::Networking::WinHttp::*;
use windows::core::{HSTRING, PCWSTR, Result as WinResult, w};

struct Handle(*mut c_void);
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}
impl Drop for Handle { fn drop(&mut self) { unsafe { let _ = WinHttpCloseHandle(self.0); } } }
fn handle(p: *mut c_void) -> WinResult<Handle> {
    if p.is_null() { Err(windows::core::Error::from_thread()) } else { Ok(Handle(p)) }
}

pub struct Http { session: Handle }
impl Http {
    pub fn new(timeout_ms: i32) -> WinResult<Self> {
        unsafe {
            let session = handle(WinHttpOpen(w!("Mozilla/5.0"), WINHTTP_ACCESS_TYPE_NO_PROXY, PCWSTR::null(), PCWSTR::null(), 0))?;
            WinHttpSetTimeouts(session.0, timeout_ms, timeout_ms, timeout_ms, timeout_ms)?;
            // HTTP/2 (eski Windows'ta yoksa HTTP/1.1 ile devam)
            let _ = WinHttpSetOption(Some(session.0), WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL, Some(&1u32.to_ne_bytes()));
            Ok(Self { session })
        }
    }
    /// HTTPS GET; sertifika doğrulaması açıktır. (durum kodu, en fazla 64 KB gövde)
    pub fn get(&self, host: &str, path: &str, accept: Option<&str>) -> WinResult<(u32, Vec<u8>)> {
        unsafe {
            let conn = handle(WinHttpConnect(self.session.0, &HSTRING::from(host), 443, 0))?;
            let req = handle(WinHttpOpenRequest(conn.0, w!("GET"), &HSTRING::from(path), PCWSTR::null(), PCWSTR::null(), std::ptr::null(), WINHTTP_FLAG_SECURE))?;
            let headers: Option<Vec<u16>> = accept.map(|a| format!("Accept: {a}").encode_utf16().collect());
            WinHttpSendRequest(req.0, headers.as_deref(), None, 0, 0, 0)?;
            WinHttpReceiveResponse(req.0, std::ptr::null_mut())?;
            let (mut status, mut len) = (0u32, 4u32);
            WinHttpQueryHeaders(req.0, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, PCWSTR::null(),
                Some((&raw mut status).cast()), &mut len, std::ptr::null_mut())?;
            let mut body = Vec::new();
            let mut chunk = [0u8; 4096];
            while body.len() < 65536 {
                let mut n = 0u32;
                WinHttpReadData(req.0, chunk.as_mut_ptr().cast(), chunk.len() as u32, &mut n)?;
                if n == 0 { break; }
                body.extend_from_slice(&chunk[..n as usize]);
            }
            Ok((status, body))
        }
    }
}

fn b64url(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::new();
    for c in data.chunks(3) {
        let v = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..=c.len() { s.push(T[(v >> (18 - 6 * i)) as usize & 63] as char); }
    }
    s
}

#[derive(Clone, Debug, PartialEq)]
pub enum Lookup { Found(Vec<Ipv4Addr>), NoAddress, NotFound, Failed }

#[derive(Clone, Copy)]
pub struct Servers { pub doh: [&'static str; 4], pub plain: &'static str }
impl Default for Servers { fn default() -> Self { SERVERS } }
const SERVERS: Servers = Servers { doh: ["1.1.1.1", "8.8.8.8", "1.0.0.1", "8.8.4.4"], plain: PLAIN_FALLBACK };
/// Ayarlar sayfasındaki sıra: `SERVERS` içindeki ilk tercih.
pub const PROVIDERS: [&str; 2] = ["Cloudflare", "Google"];
/// DoH da kesilirse: standart dışı portta çalışan, araya girilmeyen DNS.
const PLAIN_FALLBACK: &str = "77.88.8.8:1253";

pub struct Resolver { last_ok: Mutex<Instant>, silent_since: Mutex<Option<Instant>>, renewed: Mutex<Option<Instant>>, servers: RwLock<Servers>, http: RwLock<Arc<Http>>, preferred: AtomicUsize, cache: Mutex<HashMap<String, (Instant, Lookup)>>, raw_cache: Mutex<HashMap<Vec<u8>, (Instant, Vec<u8>)>> }

impl Resolver {
    pub fn new(provider: usize) -> WinResult<Self> {
        Ok(Self { last_ok: Mutex::new(Instant::now()), silent_since: Mutex::default(), renewed: Mutex::default(), servers: RwLock::new(SERVERS), http: RwLock::new(Arc::new(Http::new(2500)?)), preferred: AtomicUsize::new(provider % PROVIDERS.len()), cache: Mutex::default(), raw_cache: Mutex::default() })
    }

    /// Ağ gidip gelince eski bağlantılar ölüdür; onları beklemek her soruyu saniyelerce geciktirirdi.
    pub fn reconnect(&self, forget: bool) {
        if let Ok(h) = Http::new(2500) { *self.http.write().unwrap() = Arc::new(h); }
        if forget { *self.silent_since.lock().unwrap() = None; self.cache.lock().unwrap().clear(); self.raw_cache.lock().unwrap().clear(); }
    }
    fn heard(&self) { *self.last_ok.lock().unwrap() = Instant::now(); *self.silent_since.lock().unwrap() = None; }
    fn unheard(&self) {
        let mut silent = self.silent_since.lock().unwrap();
        if silent.is_none() { *silent = Some(Instant::now()); crate::tlog!("DNS sunucuları cevap vermiyor", "DNS servers are not responding"); }
    }
    /// DNS sunucuları ne zamandır cevap vermiyor? Cevap geliyorsa `None`.
    pub fn silent_for(&self) -> Option<Duration> { self.silent_since.lock().unwrap().map(|t| t.elapsed()) }
    /// Zaman aşımı, eldeki bağlantının öldüğünü gösterebilir (ör. telefonun interneti gidip gelince);
    /// sıradaki soru yeni bağlantıyla sorulur.
    fn renew(&self) {
        let mut last = self.renewed.lock().unwrap();
        if last.is_some_and(|t| t.elapsed() < Duration::from_secs(3)) { return; }
        *last = Some(Instant::now());
        self.reconnect(false);
    }
    /// Kopuk hattı denemek için (examples/dayan.rs).
    pub fn set_servers(&self, s: Servers) { *self.servers.write().unwrap() = s; }
    pub fn prefer(&self, provider: usize) { self.preferred.store(provider % PROVIDERS.len(), Ordering::Relaxed); }

    /// Önbellekli ham sorgu; cevabın kimliği soruya uydurulur.
    pub fn raw_cached(&self, query: &[u8]) -> Option<Vec<u8>> {
        let key = query[2..].to_vec();
        let hit = self.raw_cache.lock().unwrap().get(&key).filter(|e| e.0 > Instant::now()).map(|e| e.1.clone());
        let mut m = match hit {
            Some(m) => m,
            None => {
                // Kimliksiz sormak DNS sunucusunun önbelleğini de kullanılır kılar.
                let m = self.raw(&[&[0, 0], &query[2..]].concat())?;
                let ttl = dns::parse_answer(&m).filter(|a| a.0 == 0 && a.2 != u32::MAX).map_or(20, |a| a.2.clamp(20, 300));
                let mut c = self.raw_cache.lock().unwrap();
                if c.len() > 3000 { c.clear(); }
                c.insert(key, (Instant::now() + Duration::from_secs(ttl as u64), m.clone()));
                m
            }
        };
        m[..2].copy_from_slice(&query[..2]);
        Some(m)
    }

    /// Ham DNS sorgusunu iletir.
    pub fn raw(&self, query: &[u8]) -> Option<Vec<u8>> {
        let path = format!("/dns-query?dns={}", b64url(query));
        let first = self.preferred.load(Ordering::Relaxed);
        let servers = *self.servers.read().unwrap();
        // Kopukluk sürerken her soru günlüğe yazılmaz.
        let asked = Instant::now();
        let quiet = self.silent_since.lock().unwrap().is_some();
        for i in 0..servers.doh.len() {
            let http = self.http.read().unwrap().clone();
            let idx = (first + i) % servers.doh.len();
            match http.get(servers.doh[idx], &path, Some("application/dns-message")) {
                Ok((200, body)) if body.len() >= 12 => { self.preferred.store(idx, Ordering::Relaxed); self.heard(); return Some(body); }
                Ok((code, _)) => crate::log!("DNS {}: HTTP {code}", servers.doh[idx]),
                Err(e) => { if !quiet { crate::log!("DNS {}: {:?}", servers.doh[idx], e.code()); } self.renew(); }
            }
            // İki ayrı sunucu sustu ve bu arada başka hiçbir soruya da cevap gelmedi.
            if i == 1 && *self.last_ok.lock().unwrap() < asked { self.unheard();
            }
        }
        let r = plain(servers.plain, query);
        if r.is_some() { self.heard(); } else { self.unheard(); }
        r
    }

    pub fn lookup(&self, host: &str) -> Lookup {
        let old = self.cache.lock().unwrap().get(host).cloned();
        if let Some((until, r)) = &old && *until > Instant::now() { return r.clone(); }
        let parsed = self.raw(&dns::build_query(host, dns::TYPE_A)).and_then(|m| dns::parse_answer(&m));
        let (result, ttl) = match parsed {
            Some((_, ips, ttl)) if ips.iter().any(is_public) => (Lookup::Found(ips.into_iter().filter(is_public).collect()), ttl.clamp(60, 3600)),
            Some((0, ips, _)) if ips.is_empty() => (Lookup::NoAddress, 60),
            Some((3, ..)) => (Lookup::NotFound, 60),
            // Cevap yoksa eldeki eski adres hiç yoktan iyidir.
            _ => return match old { Some((_, r @ Lookup::Found(_))) => r, _ => Lookup::Failed },
        };
        self.cache.lock().unwrap().insert(host.into(), (Instant::now() + Duration::from_secs(ttl as u64), result.clone()));
        result
    }
}

fn plain(server: &str, query: &[u8]) -> Option<Vec<u8>> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    s.connect(server).ok()?;
    s.send(query).ok()?;
    let mut buf = [0u8; 4096];
    let n = s.recv(&mut buf).ok()?;
    Some(buf[..n].to_vec())
}

/// Engelleme sayfası ve yerel adresler geçerli cevap sayılmaz.
fn is_public(ip: &Ipv4Addr) -> bool {
    !(ip.is_private() || ip.is_loopback() || ip.is_unspecified() || ip.is_link_local() || ip.is_documentation()
        || *ip == Ipv4Addr::new(195, 175, 254, 2))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn base64url() {
        for (i, o) in [("", ""), ("f", "Zg"), ("fo", "Zm8"), ("foo", "Zm9v"), ("foob", "Zm9vYg")] { assert_eq!(b64url(i.as_bytes()), o); }
        assert_eq!(b64url(&[0xfb, 0xff]), "-_8");
    }
    #[test]
    fn rejects_block_page() { assert!(!is_public(&"195.175.254.2".parse().unwrap())); assert!(is_public(&"162.159.128.233".parse().unwrap())); }
}
