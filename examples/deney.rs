//! Her bölme yöntemini ayrı bir yerel kapıda (9400+) sunar ve akışın nerede kesildiğini yazar.
//! deney alan.adi [saniye]   ·   Windows ayarlarına dokunmaz.
use gecit::{doh::{Lookup, Resolver}, domains, proxy, tls::{self, Strategy}};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::time::Instant;
fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let Lookup::Found(ips) = Resolver::new(0).unwrap().lookup(&a[0]) else { panic!("adres yok") };
    let ip = ips[0];
    println!("{} = {ip}", a[0]);
    for (i, s) in Strategy::DESYNC.into_iter().chain([Strategy::Direct]).enumerate() {
        let l = TcpListener::bind(("127.0.0.1", 9400 + i as u16)).unwrap();
        std::thread::spawn(move || for c in l.incoming().flatten() { std::thread::spawn(move || one(c, ip, s)); });
    }
    std::thread::sleep(std::time::Duration::from_secs(a.get(1).and_then(|s| s.parse().ok()).unwrap_or(30)));
}
fn one(mut c: TcpStream, ip: std::net::Ipv4Addr, s: Strategy) {
    let mut b = vec![0u8; 65536];
    let n = c.read(&mut b).unwrap_or(0);
    let first = b[..n].to_vec();
    let at = tls::find_sni(&first).map_or(0, |(p, h)| p + domains::split_offset(&h));
    let Ok(mut srv) = TcpStream::connect((ip, 443)) else { return };
    let _ = srv.set_nodelay(true);
    let t = Instant::now();
    let _ = proxy::send_steps(&mut srv, &tls::plan(s, &first, at));
    let (mut c2, mut s2) = (c.try_clone().unwrap(), srv.try_clone().unwrap());
    let up = std::thread::spawn(move || {
        let (mut b, mut log) = (vec![0u8; 65536], String::new());
        while let Ok(n) = c2.read(&mut b) { if n == 0 { break } log += &format!(" >{n}[{:02x}]", b[0]); if s2.write_all(&b[..n]).is_err() { break } }
        let _ = s2.shutdown(Shutdown::Write);
        log
    });
    let mut log = format!(" >{n}");
    let end = loop {
        match srv.read(&mut b) {
            Ok(0) => break "FIN".to_string(),
            Ok(n) => { log += &format!(" <{n}[{:02x}]@{}ms", b[0], t.elapsed().as_millis()); if c.write_all(&b[..n]).is_err() { break "istemci".into() } }
            Err(e) => break format!("{:?}", e.kind()),
        }
    };
    let _ = c.shutdown(Shutdown::Both);
    println!("{:<18}{log} son={end}@{}ms |{}", s.name(), t.elapsed().as_millis(), up.join().unwrap());
}
