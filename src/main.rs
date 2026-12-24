#![windows_subsystem = "windows"]
use gecit::{install, log, ui, win};
use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError};
use windows::Win32::System::Threading::CreateMutexW;
use windows::core::w;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--bekci") => return if let Some(pid) = args.get(1).and_then(|p| p.parse().ok()) { ui::guard(pid) },
        Some("--kapat") => return ui::quit_existing(),
        // Adres tutulmuşsa geçit çalışıyordur, kuralına dokunulmaz.
        Some("--temizle") => return if std::net::UdpSocket::bind((gecit::engine::DNS_IP, 53)).is_ok() { win::cleanup() },
        Some("--kur") => { if let Err(e) = install::install() { eprintln!("{e}"); std::process::exit(1); } return }
        Some("--kaldir") => return install::uninstall(args.iter().any(|a| a == "--sessiz")),
        None if !install::is_installed_copy() => if !install::offer() { return },
        _ => {}
    }
    let _mutex = unsafe { CreateMutexW(None, true, w!(r"Local\GecitTekKopya")) };
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        // 7/24 görevi her dakika yoklar; pencere kendiliğinden öne gelmesin.
        if !args.iter().any(|a| a == "--tepsi") { ui::show_existing(); }
        return;
    }
    install::follow_language();
    log::init(Some(win::data_dir().join("gunluk.txt")), false);
    win::cleanup(); // önceki çalışma yarıda kesildiyse
    let guard = std::env::current_exe().and_then(|exe| std::process::Command::new(exe).args(["--bekci", &std::process::id().to_string()]).spawn());
    ui::run(true, args.iter().any(|a| a == "--tepsi"));
    if let Ok(mut g) = guard { let _ = g.kill(); }
}
