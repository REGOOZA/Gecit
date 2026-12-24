//! Bağlantıyı karşılar, ClientHello'yu parçalayarak gerçek sunucuya iletir.
//! Sunucudan ilk bayt gelmeden kesilirse aynı ClientHello bir sonraki yöntemle yeniden denenir;
//! uygulama bunu görmez.
use crate::doh::Lookup;
use crate::domains;
use crate::engine::{Shared, spawn};
use crate::tls::{self, Kind, Step};
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::os::windows::io::AsRawSocket;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use windows::Win32::Networking::WinSock::{IPPROTO_TCP, MSG_OOB, SO_KEEPALIVE, SOCKET, SOL_SOCKET, TCP_KEEPIDLE, send, setsockopt};

const MAX_FIRST: usize = 32 * 1024;

fn raw(s: &TcpStream) -> SOCKET { SOCKET(s.as_raw_socket() as usize) }

fn tune(s: &TcpStream) {
    let _ = s.set_nodelay(true);
    unsafe {
        setsockopt(raw(s), SOL_SOCKET, SO_KEEPALIVE, Some(&1i32.to_ne_bytes()));
        setsockopt(raw(s), IPPROTO_TCP.0, TCP_KEEPIDLE, Some(&60i32.to_ne_bytes()));
    }
}

/// İstemcinin ilk mesajının tamamı (TLS kaydı ya da HTTP başlıkları).
fn read_first(c: &mut TcpStream) -> Vec<u8> {
    let _ = c.set_read_timeout(Some(Duration::from_secs(10)));
    let (mut buf, mut chunk) = (Vec::new(), [0u8; 8192]);
    while buf.len() < MAX_FIRST {
        let done = match buf.first() {
            None => false,
            Some(&tls::HANDSHAKE) => tls::record_len(&buf).is_some_and(|l| buf.len() >= l),
            Some(_) => buf.windows(4).any(|w| w == b"\r\n\r\n"),
        };
        if done { break; }
        match c.read(&mut chunk) { Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]), _ => break }
    }
    buf
}

pub fn send_steps(s: &mut TcpStream, steps: &[Step]) -> std::io::Result<()> {
    for step in steps {
        match step {
            Step::Send(d) => s.write_all(d)?,
            Step::SendShortTtl(d) => {
                let ttl = s.ttl().unwrap_or(128);
                s.set_ttl(1)?;
                let r = s.write_all(d);
                s.set_ttl(ttl)?;
                r?
            }
            Step::SendOob(d) => if unsafe { send(raw(s), d, MSG_OOB) } != d.len() as i32 { return Err(std::io::Error::last_os_error()); },
        }
    }
    Ok(())
}

fn connect(sh: &Shared, host: &str, port: u16) -> Option<TcpStream> {
    let Lookup::Found(ips) = sh.resolver.lookup(host) else { return None };
    ips.iter().take(4).find_map(|ip| TcpStream::connect_timeout(&SocketAddr::from((*ip, port)), Duration::from_millis(2500)).ok())
        .inspect(tune)
}

pub fn handle(sh: Arc<Shared>, mut client: TcpStream) {
    let Ok(local) = client.local_addr() else { return };
    tune(&client);
    let first = read_first(&mut client);
    if first.is_empty() { return; }
    let kind = tls::kind(&first);
    let is_tls = kind != Kind::Http;
    let named = if is_tls { tls::find_sni(&first) } else { tls::find_http_host(&first) }
        .filter(|(_, n)| sh.gated(n));
    let (host, at) = match named {
        Some((pos, n)) => { let o = domains::split_offset(&n); (n, pos + o) }
        None => match sh.host_of(local.ip()) { Some(h) => (h, 0), None => return },
    };
    // Aynı isteği ikinci kez göndermek yalnızca TLS ClientHello ve GET/HEAD için zararsızdır.
    let replayable = is_tls || first.starts_with(b"GET ") || first.starts_with(b"HEAD ");

    let (order, known) = sh.strategies(&host, kind);
    let mut reply = vec![0u8; 16 * 1024];
    let (mut last_alert, mut partial) = (None, None);
    for (i, &strategy) in order.iter().enumerate() {
        if sh.stop.load(Ordering::Relaxed) { return; }
        let Some(mut server) = connect(&sh, &host, local.port()) else { crate::tlog!("{host}: sunucuya bağlanılamadı", "{host}: couldn't connect to the server"); sh.note(&host, Err(crate::t!("Sunucu yanıtsız", "No response"))); return };
        let patient = (i == 0 && known) || i + 1 == order.len() || !replayable;
        let _ = server.set_read_timeout(Some(Duration::from_secs(if patient { 10 } else { 3 })));
        let got = send_steps(&mut server, &tls::plan(strategy, &first, at)).and_then(|_| server.read(&mut reply));
        let why = match got {
            Ok(n) if n > 0 && !(is_tls && reply[0] == tls::ALERT) => {
                let mut answer = reply[..n].to_vec();
                if kind == Kind::Tls12 && !finish_flight(&mut server, &mut answer) {
                    crate::tlog!("{host}: {} başarısız, sunucunun cevabı yarıda kesildi", "{host}: {} failed, the server's reply was cut off", strategy.name());
                    partial = Some(answer);
                    continue;
                }
                sh.learn(&host, kind, strategy);
                sh.note(&host, Ok(strategy));
                if client.write_all(&answer).is_ok() && relay(&sh, client, server) { sh.unlearn(&host, kind, strategy); sh.note(&host, Err(crate::t!("Yarıda kesildi", "Cut off"))); }
                return;
            }
            Ok(0) => crate::t!("bağlantı kapatıldı", "connection closed"),
            Ok(n) => { last_alert = Some(reply[..n].to_vec()); crate::t!("TLS uyarısı", "TLS alert") }
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => crate::t!("cevap yok", "no reply"),
            Err(_) => crate::t!("bağlantı kesildi (RST)", "connection reset (RST)"),
        };
        crate::tlog!("{host}: {} başarısız, {why}", "{host}: {} failed, {why}", strategy.name());
        if !replayable { break; }
    }
    sh.note(&host, Err(crate::t!("Açılamadı", "Couldn't open")));
    if let Some(a) = last_alert.or(partial) { let _ = client.write_all(&a); }
}

/// TLS 1.2'de sunucunun ilk cevabını sonuna kadar okur. İstemciye henüz bir şey verilmediği için
/// yarıda kesilirse başka yöntem denenebilir.
pub fn finish_flight(server: &mut TcpStream, got: &mut Vec<u8>) -> bool {
    let mut chunk = [0u8; 16 * 1024];
    while !tls::server_flight_done(got) && got.len() < 256 * 1024 {
        match server.read(&mut chunk) { Ok(n) if n > 0 => got.extend_from_slice(&chunk[..n]), _ => return false }
    }
    true
}

/// Aktarılan bayt sayısını ve bağlantının karşıdan sıfırlanıp sıfırlanmadığını verir.
fn pump(sh: &Shared, mut from: TcpStream, mut to: TcpStream) -> (u64, bool) {
    let mut buf = vec![0u8; 64 * 1024];
    let (mut total, mut reset) = (0, false);
    loop {
        match from.read(&mut buf) {
            Ok(0) => { let _ = to.shutdown(Shutdown::Write); return (total, false); }
            Ok(n) => { total += n as u64; sh.bytes.fetch_add(n as u64, Ordering::Relaxed); if to.write_all(&buf[..n]).is_err() { break } }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => { reset = e.kind() == ErrorKind::ConnectionReset; break }
        }
    }
    let _ = from.shutdown(Shutdown::Both);
    let _ = to.shutdown(Shutdown::Both);
    (total, reset)
}

/// `true`: sunucu tarafı daha veri akmadan sıfırlandı, yani yöntem yetmedi.
fn relay(sh: &Arc<Shared>, client: TcpStream, server: TcpStream) -> bool {
    let start = Instant::now();
    let _ = client.set_read_timeout(None);
    let _ = server.set_read_timeout(None);
    let (Ok(c2), Ok(s2)) = (client.try_clone(), server.try_clone()) else { return false };
    let Some(id) = sh.register(&client, &server) else { return false };
    let sh2 = sh.clone();
    let up = spawn("yukari", move || { pump(&sh2, c2, s2); });
    let (down, reset) = pump(sh, server, client);
    if let Some(t) = up { let _ = t.join(); }
    sh.unregister(id);
    reset && down < 512 && start.elapsed() < Duration::from_secs(5) && !sh.stop.load(Ordering::Relaxed)
}
