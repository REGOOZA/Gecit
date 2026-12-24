//! Bağlantıyı karşılar, ClientHello'yu parçalayarak gerçek sunucuya iletir.
//! Sunucudan ilk bayt gelmeden kesilirse aynı ClientHello bir sonraki yöntemle yeniden denenir;
//! uygulama bunu görmez.
use crate::doh::Lookup;
use crate::domains;
use crate::engine::{Shared, spawn};
use crate::tls::{self, Step};
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::os::windows::io::AsRawSocket;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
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
    let is_tls = first[0] == tls::HANDSHAKE;
    let named = if is_tls { tls::find_sni(&first) } else { tls::find_http_host(&first) }
        .filter(|(_, n)| sh.gated(n));
    let (host, at) = match named {
        Some((pos, n)) => { let o = domains::split_offset(&n); (n, pos + o) }
        None => match sh.host_of(local.ip()) { Some(h) => (h, 0), None => return },
    };
    // Aynı isteği ikinci kez göndermek yalnızca TLS ClientHello ve GET/HEAD için zararsızdır.
    let replayable = is_tls || first.starts_with(b"GET ") || first.starts_with(b"HEAD ");

    let (order, known) = sh.strategies(&host, is_tls);
    let mut reply = vec![0u8; 16 * 1024];
    let mut last_alert = None;
    for (i, &strategy) in order.iter().enumerate() {
        if sh.stop.load(Ordering::Relaxed) { return; }
        let Some(mut server) = connect(&sh, &host, local.port()) else { crate::log!("{host}: sunucuya bağlanılamadı"); return };
        let patient = (i == 0 && known) || i + 1 == order.len() || !replayable;
        let _ = server.set_read_timeout(Some(Duration::from_secs(if patient { 10 } else { 3 })));
        let got = send_steps(&mut server, &tls::plan(strategy, &first, at)).and_then(|_| server.read(&mut reply));
        let why = match got {
            Ok(n) if n > 0 && !(is_tls && reply[0] == tls::ALERT) => {
                sh.learn(&host, is_tls, strategy);
                if client.write_all(&reply[..n]).is_ok() { relay(&sh, client, server); }
                return;
            }
            Ok(0) => "bağlantı kapatıldı",
            Ok(n) => { last_alert = Some(reply[..n].to_vec()); "TLS uyarısı" }
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => "cevap yok",
            Err(_) => "bağlantı kesildi (RST)",
        };
        crate::log!("{host}: {} başarısız, {why}", strategy.name());
        if !replayable { return; }
    }
    if let Some(a) = last_alert { let _ = client.write_all(&a); }
}

fn pump(sh: &Shared, mut from: TcpStream, mut to: TcpStream) {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match from.read(&mut buf) {
            Ok(0) => { let _ = to.shutdown(Shutdown::Write); return; }
            Ok(n) => { sh.bytes.fetch_add(n as u64, Ordering::Relaxed); if to.write_all(&buf[..n]).is_err() { break } }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    let _ = from.shutdown(Shutdown::Both);
    let _ = to.shutdown(Shutdown::Both);
}

fn relay(sh: &Arc<Shared>, client: TcpStream, server: TcpStream) {
    let _ = client.set_read_timeout(None);
    let _ = server.set_read_timeout(None);
    let (Ok(c2), Ok(s2)) = (client.try_clone(), server.try_clone()) else { return };
    let Some(id) = sh.register(&client, &server) else { return };
    let sh2 = sh.clone();
    let up = spawn("yukari", move || pump(&sh2, c2, s2));
    pump(sh, server, client);
    if let Some(t) = up { let _ = t.join(); }
    sh.unregister(id);
}
