//! Motoru Windows ayarlarına dokunmadan çalıştırır:
//! motor [saniye] [tum]      ·  motor test alan.adi ...
use gecit::{config::Config, detect, engine::Engine};
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|a| a == "test") {
        std::thread::scope(|s| for h in &args[1..] { s.spawn(move || { let r = detect::diagnose(h); println!("{:<22} engelli={:<5} {r:?}", h, r.blocked()) }); });
        return println!("hat gecikmesi {:?}", detect::latency(None));
    }
    gecit::log::init(None, true);
    let cfg = Config { everything: args.get(1).is_some_and(|a| a == "tum"), ..Default::default() };
    let mut e = Engine::start(cfg.matcher(), 0, false).expect("başlatılamadı");
    std::thread::sleep(std::time::Duration::from_secs(args.first().and_then(|s| s.parse().ok()).unwrap_or(60)));
    println!("bulunan engelliler: {:?}", e.shared.detector.found());
    e.stop();
}
