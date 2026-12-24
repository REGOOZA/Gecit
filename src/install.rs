//! Kurulum: Program Files'a kopyalama, Başlat menüsü kısayolu, "Yüklü uygulamalar" kaydı ve kaldırma.
use crate::{ui, win};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx, IPersistFile};
use windows::Win32::UI::Shell::{IShellLinkW, SHCNE_CREATE, SHCNF_PATHW, SHChangeNotify, ShellLink};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{HSTRING, Interface};

const NO_WINDOW: u32 = 0x0800_0000;

fn base(var: &str, default: &str) -> PathBuf { std::env::var_os(var).map_or_else(|| default.into(), PathBuf::from) }
fn dir() -> PathBuf { base("ProgramFiles", r"C:\Program Files").join("Gecit") }
fn exe() -> PathBuf { dir().join("Gecit.exe") }
const NAMES: [&str; 2] = ["Geçit", "Gate"];
fn shortcut(name: &str) -> PathBuf { base("ProgramData", r"C:\ProgramData").join(r"Microsoft\Windows\Start Menu\Programs").join(format!("{name}.lnk")) }

fn same(a: &Path, b: &Path) -> bool { matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b) }
pub fn is_installed_copy() -> bool { std::env::current_exe().is_ok_and(|e| same(&e, &exe())) }

fn ask(text: &str, buttons: MESSAGEBOX_STYLE) -> MESSAGEBOX_RESULT {
    unsafe { MessageBoxW(None, &HSTRING::from(text), &HSTRING::from(crate::t!("Geçit", "Gate")), buttons | MB_SETFOREGROUND) }
}

fn make_shortcut() -> windows::core::Result<()> {
    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
        link.SetPath(&HSTRING::from(exe().as_path()))?;
        link.SetWorkingDirectory(&HSTRING::from(dir().as_path()))?;
        link.SetDescription(&HSTRING::from(crate::t!("Gecit: Discord, Roblox ve engelli siteleri açar", "Gate: opens Discord, Roblox and other blocked sites")))?;
        let name = crate::t!("Geçit", "Gate");
        for old in NAMES.iter().filter(|n| **n != name) { let _ = std::fs::remove_file(shortcut(old)); }
        let path = HSTRING::from(shortcut(name).as_path());
        link.cast::<IPersistFile>()?.Save(&path, true)?;
        SHChangeNotify(SHCNE_CREATE, SHCNF_PATHW, Some(path.as_ptr().cast()), None);
        Ok(())
    }
}

/// Windows'un dili sonradan değiştiyse kısayolun ve kaydın adını yeni dile çevirir. Kullanıcının sildiği kısayol geri gelmez.
pub fn follow_language() {
    let name = crate::t!("Geçit", "Gate");
    if !is_installed_copy() || shortcut(name).exists() || !NAMES.iter().any(|n| shortcut(n).exists()) { return; }
    let size = std::fs::metadata(exe()).map_or(0, |m| m.len());
    if make_shortcut().is_ok() { let _ = win::register_app(&exe(), size as u32 / 1024); }
}

pub fn install() -> Result<(), String> {
    let always_on = win::autostart_enabled();
    if always_on { win::pause_autostart(); }
    ui::quit_existing_and_wait();
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(dir()).map_err(|e| crate::tf!("Klasör oluşturulamadı ({e})", "Couldn't create the folder ({e})"))?;
    // Eski sürümün süreci kapanırken dosya kısa süre kilitli kalabilir.
    let mut copied = std::fs::copy(&me, exe());
    for _ in 0..20 {
        if copied.is_ok() { break; }
        std::thread::sleep(Duration::from_millis(250));
        copied = std::fs::copy(&me, exe());
    }
    let size = copied.map_err(|e| crate::tf!("Dosya kopyalanamadı ({e})", "Couldn't copy the file ({e})"))?;
    make_shortcut().map_err(|e| crate::tf!("Kısayol oluşturulamadı ({})", "Couldn't create the shortcut ({})", e.message()))?;
    win::register_app(&exe(), size as u32 / 1024).map_err(|e| crate::tf!("Kurulum kaydı yazılamadı ({})", "Couldn't register the app ({})", e.message()))?;
    if !win::set_cleanup_task(Some(&exe())) { return Err(crate::t!("Açılış temizliği kurulamadı", "Couldn't set up the startup cleanup").into()); }
    if always_on { win::set_autostart_for(&exe())?; }
    Ok(())
}

/// Kurulu olmayan kopya açılınca sorar. `true`: bu kopya çalışmaya devam etsin.
pub fn offer() -> bool {
    let update = exe().exists();
    let text = if update { crate::t!("Geçit zaten kurulu. Bu sürümle güncellensin mi?\n\nHayır dersen bu dosya kurulmadan çalışır.", "Gate is already installed. Update it to this version?\n\nChoose No to run this file without installing it.") }
        else { crate::t!("Geçit bu bilgisayara kurulsun mu?\n\nBaşlat menüsüne eklenir, aratınca çıkar. Hayır dersen kurulmadan çalışır.", "Install Gate on this computer?\n\nIt will be added to the Start menu and show up in search. Choose No to run it without installing.") };
    match ask(text, MB_YESNOCANCEL | MB_ICONQUESTION) {
        IDYES => {
            match install() {
                Ok(()) => { let _ = Command::new(exe()).spawn(); }
                Err(e) => { ask(&crate::tf!("Kurulamadı.\n{e}", "Couldn't install.\n{e}"), MB_ICONERROR); }
            }
            false
        }
        IDNO => true,
        _ => false,
    }
}

pub fn uninstall(quiet: bool) {
    if !quiet && ask(crate::t!("Geçit ve ayarları bu bilgisayardan kaldırılsın mı?", "Remove Gate and its settings from this computer?"), MB_YESNO | MB_ICONQUESTION) != IDYES { return; }
    if win::autostart_enabled() { let _ = win::set_autostart(false); }
    win::set_cleanup_task(None);
    ui::quit_existing_and_wait();
    win::cleanup();
    for n in NAMES { let _ = std::fs::remove_file(shortcut(n)); }
    win::unregister_app();
    let data = win::data_dir();
    for f in ["ayarlar.txt", "gunluk.txt", "bulunan.txt"] { let _ = std::fs::remove_file(data.join(f)); }
    let _ = std::fs::remove_dir(data); // yalnızca boşsa silinir
    if !quiet { ask(crate::t!("Geçit kaldırıldı.", "Gate was removed."), MB_ICONINFORMATION); }
    // Çalışan exe kendini silemez; kapandıktan hemen sonra silinir. rmdir yalnızca boş klasörü siler.
    let _ = Command::new("cmd").raw_arg(format!("/d /c ping -n 3 127.0.0.1 >nul & del /f \"{}\" & rmdir \"{}\"", exe().display(), dir().display()))
        .current_dir(base("SystemRoot", r"C:\Windows")).creation_flags(NO_WINDOW).spawn();
}
