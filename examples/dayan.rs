//! Hat koptuğunda geçidin davranışını ölçer. Windows ayarlarına ve kurulu geçide dokunmaz.
use gecit::{config::Config, dns, doh::Servers, engine::{DEV_DNS_IP, Engine}};
use std::{io::Write, net::{TcpStream, UdpSocket}, time::{Duration, Instant}};

const OLU: Servers = Servers { doh: ["192.0.2.250", "192.0.2.251", "192.0.2.252", "192.0.2.253"], plain: "192.0.2.254:1253" };

fn ask(host: &str, wait: u64) -> String {
    let (s, t) = (UdpSocket::bind("127.0.0.1:0").unwrap(), Instant::now());
    s.set_read_timeout(Some(Duration::from_secs(wait))).unwrap();
    s.send_to(&dns::build_query(host, dns::TYPE_A), (DEV_DNS_IP, 53)).unwrap();
    let mut b = [0u8; 4096];
    let r = s.recv(&mut b).ok().and_then(|n| dns::parse_answer(&b[..n]));
    format!("{host}: {} {} ms", match r { Some((0, ips, _)) if !ips.is_empty() => "cevap geldi".into(), Some((c, ..)) => format!("adres yok (kod {c})"), None => "CEVAP YOK".into() }, t.elapsed().as_millis())
}
fn main() {
    gecit::log::init(None, std::env::args().any(|a| a == "gunluk"));
    let cfg = Config { everything: true, ..Default::default() };
    let mut e = Engine::start(cfg.matcher(), 0, false).expect("başlatılamadı");
    std::thread::sleep(Duration::from_millis(1500));
    println!("hat açık   {}", ask("www.wikipedia.org", 8));
    e.shared.resolver.set_servers(OLU);
    println!("şifreli DNS ölü   {}", ask("www.python.org", 20));
    let (t, id) = (Instant::now(), std::process::id());
    std::thread::spawn(move || ask(&format!("ilk-{id}.discord.com"), 20));
    while !e.shared.line_down() && t.elapsed() < Duration::from_secs(25) { std::thread::sleep(Duration::from_millis(50)); }
    println!("kopukluk uyarısı: {} ({} ms)", e.shared.line_down(), t.elapsed().as_millis());
    e.shared.resolver.set_servers(Servers::default());
    println!("hat geri geldi   {}   uyarı: {}", ask("www.nasa.gov", 8), e.shared.line_down());
    e.shared.resolver.set_servers(OLU);
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    for i in 0..40 { let _ = s.send_to(&dns::build_query(&format!("a{i}-{id}.discord.com"), dns::TYPE_A), (DEV_DNS_IP, 53)); }
    let _tcp: Vec<TcpStream> = (0..3).map(|i| {
        let q = dns::build_query(&format!("t{i}-{id}.discord.com"), dns::TYPE_A);
        let mut c = TcpStream::connect((DEV_DNS_IP, 53)).unwrap();
        c.write_all(&[&(q.len() as u16).to_be_bytes()[..], &q].concat()).unwrap();
        c
    }).collect();
    std::thread::sleep(Duration::from_secs(1));
    std::thread::sleep(Duration::from_secs(1));
    let t = Instant::now();
    e.stop();
    println!("kapandı {} ms", t.elapsed().as_millis());
    let (t, mut tries) = (Instant::now(), 0);
    let mut e = loop {
        tries += 1;
        match Engine::start(cfg.matcher(), 0, false) {
            Ok(e) => break e,
            Err(m) if tries == 1 => println!("İLK DENEME AÇILMADI: {m}"),
            Err(_) if t.elapsed() > Duration::from_secs(50) => return println!("50 SANİYEDE AÇILMADI"),
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
    };
    println!("yeniden açıldı {} ms, {tries}. deneme", t.elapsed().as_millis());
    println!("hat açık   {}   uyarı: {}", ask("www.debian.org", 8), e.shared.line_down());
    e.stop();
}
