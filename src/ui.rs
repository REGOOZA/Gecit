//! Pencere, sistem tepsisi ve motoru yöneten iş parçacığı.
use crate::config::Config;
use crate::doh::Http;
use crate::domains::normalize;
use crate::detect::{self, Attempt};
use crate::engine::{Engine, Event, Shared};
use crate::win;
use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::sync::atomic::{AtomicIsize, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::*;
use windows::Win32::Graphics::Direct2D::Common::*;
use windows::Win32::Graphics::Direct2D::*;
use windows::Win32::Graphics::DirectWrite::*;
use windows::Win32::Graphics::Dwm::*;
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::*;
use windows::Win32::UI::HiDpi::*;
use windows::Win32::UI::Input::KeyboardAndMouse::*;
use windows::Win32::UI::Shell::*;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{BOOL, HSTRING, PCWSTR, Result, w};
use windows_numerics::Vector2;

const CLASS: PCWSTR = w!("GecitPencere");
const WM_STATE: u32 = WM_APP + 1;
const WM_TRAY: u32 = WM_APP + 2;
const WM_SHOW_ME: u32 = WM_APP + 3;
const WM_QUIT_ME: u32 = WM_APP + 4;
const TIMER: usize = 1;
const STATS: usize = 2;
const EM_LIMITTEXT: u32 = 0xC5;
const WM_MOUSELEAVE: u32 = 0x2A3;
const W: f32 = 380.0;
const H: f32 = 640.0;
const TABS: f32 = 592.0;
const LIST_BOTTOM: f32 = 582.0;
const ROW: f32 = 32.0;

const BG: u32 = 0x14181B;
const CARD: u32 = 0x1D2327;
const LINE: u32 = 0x2C343A;
const TEXT: u32 = 0xEEF1F2;
const MUTED: u32 = 0x9BA6AD;
const ON: u32 = 0x34C38F;
const BAD: u32 = 0xF2857A;

// ---------------------------------------------------------------- motor iş parçacığı

#[derive(Clone, Copy, PartialEq, Debug)]
enum Phase { Off, Busy, On }
#[derive(Clone, Copy, PartialEq, Debug)]
enum Health { Idle, Checking, Good, Bad(&'static str) }
#[derive(Clone)]
struct State { phase: Phase, error: Option<String>, discord: Health, roblox: Health }

enum Cmd { Start(Config), Update(Config), Repair(Option<Config>), Stop, Quit }

#[derive(Clone, Default)]
struct TestState { running: bool, report: Option<detect::Report>, measuring: bool, latency: [Option<Option<(u32, u32)>>; 3] }

struct Link { notice: Mutex<Option<String>>, newer: Mutex<Option<String>>, state: Mutex<State>, test: Mutex<TestState>, shared: Mutex<Option<Arc<Shared>>>, hwnd: AtomicIsize, generation: AtomicU64 }
impl Link {
    fn set(&self, f: impl FnOnce(&mut State)) {
        f(&mut self.state.lock().unwrap());
        let h = HWND(self.hwnd.load(Ordering::Relaxed) as *mut _);
        if !h.is_invalid() { unsafe { let _ = PostMessageW(Some(h), WM_STATE, WPARAM(0), LPARAM(0)); } }
    }
}

fn check_discord(h: &Http) -> Health {
    match h.get("discord.com", "/api/v10/gateway", None) {
        Ok((200, b)) if b.windows(15).any(|w| w == b"gateway.discord") => {
            // Masaüstü uygulamasının güncelleyicisi tarayıcılardan farklı bağlanır; ayrıca denenir.
            if detect::app_path_open("updates.discord.com") { Health::Good } else { Health::Bad(crate::t!("Site açık, uygulama bağlanamıyor", "Site works, the app can't connect")) }
        }
        Ok(_) => Health::Bad(crate::t!("Beklenmeyen cevap geldi", "Unexpected response")),
        Err(e) => { crate::tlog!("Discord kontrolü: {e:?}", "Discord check: {e:?}"); Health::Bad(crate::t!("Ulaşılamıyor, yeniden denenecek", "Unreachable, will retry")) }
    }
}
fn check_roblox(h: &Http) -> Health {
    if let Err(e) = h.get("www.roblox.com", "/robots.txt", None) { crate::tlog!("Roblox kontrolü: {e:?}", "Roblox check: {e:?}"); return Health::Bad(crate::t!("Ulaşılamıyor, yeniden denenecek", "Unreachable, will retry")); }
    // Herhangi bir HTTP cevabı, görsel sunucusuna ulaşıldığını gösterir.
    if let Err(e) = h.get("tr.rbxcdn.com", "/", None) { crate::tlog!("Görsel kontrolü: {e:?}", "Image check: {e:?}"); return Health::Bad(crate::t!("Site açık, görsel sunucusu yanıtsız", "Site works, image server not responding")); }
    Health::Good
}

/// Windows'un kendi DNS'i üzerinden, yani uygulamaların izlediği yoldan dener. Düzelene kadar seyrekleşerek tekrarlar.
fn probe(link: Arc<Link>, mut cfg: Config) {
    if cfg.everything { cfg.discord = true; cfg.roblox = true; }
    let my = link.generation.fetch_add(1, Ordering::SeqCst) + 1;
    link.set(|s| { let v = |on| if on { Health::Checking } else { Health::Idle }; s.discord = v(cfg.discord); s.roblox = v(cfg.roblox); });
    let run = |want: bool, check: fn(&Http) -> Health, put: fn(&mut State, Health)| {
        let link = link.clone();
        if want { crate::engine::spawn("kontrol", move || {
            for wait in [0u64, 4, 10, 20, 40, 60].into_iter().chain(std::iter::repeat(120)) {
                std::thread::sleep(Duration::from_secs(wait));
                if link.generation.load(Ordering::SeqCst) != my { return; }
                let r = Http::new(12000).map_or(Health::Bad(crate::t!("Kontrol edilemedi", "Couldn't check")), |h| check(&h));
                if link.generation.load(Ordering::SeqCst) != my { return; }
                link.set(|s| put(s, r));
                if r == Health::Good { return; }
            }
        }); }
    };
    run(cfg.discord, check_discord, |s, h| s.discord = h);
    run(cfg.roblox, check_roblox, |s, h| s.roblox = h);
}

fn worker(rx: Receiver<Cmd>, link: Arc<Link>, system: bool) {
    let mut engine: Option<Engine> = None;
    let mut pending = None;
    // Açık kalması istenen ayar; geçit kendi kendine düşerse bununla yeniden kurulur.
    let mut want: Option<Config> = None;
    let (mut fails, mut retry_at, mut seen) = (0u32, Instant::now(), 0);
    loop {
        let cmd = match pending.take() {
            Some(c) => c,
            None => match rx.recv_timeout(Duration::from_secs(2)) {
                Ok(c) => c,
                Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => {
                    let Some(cfg) = want.clone() else { continue };
                    match &engine {
                        // Windows açılırken ağ bileşenleri hazır olmayabilir.
                        None if fails > 0 && Instant::now() >= retry_at => Cmd::Start(cfg),
                        Some(e) if e.shared.needs_restart.load(Ordering::SeqCst) => Cmd::Repair(Some(cfg)),
                        Some(e) => {
                            let n = e.shared.net_changes.load(Ordering::SeqCst);
                            if n != seen { seen = n; probe(link.clone(), cfg); }
                            continue;
                        }
                        None => continue,
                    }
                }
            },
        };
        match &cmd { Cmd::Start(c) => want = Some(c.clone()), Cmd::Update(c) if want.is_some() => want = Some(c.clone()), Cmd::Repair(c) => want = c.clone(), Cmd::Stop | Cmd::Quit => { want = None; fails = 0; } _ => {} }

        match cmd {
            Cmd::Start(cfg) => {
                if engine.is_some() { continue; }
                link.set(|s| { s.phase = Phase::Busy; s.error = None; });
                match Engine::start(cfg.matcher(), cfg.provider, system) {
                    Ok(e) => { *link.shared.lock().unwrap() = Some(e.shared.clone()); engine = Some(e); fails = 0; seen = 0; link.set(|s| s.phase = Phase::On); probe(link.clone(), cfg); }
                    Err(e) => {
                        fails += 1;
                        let wait = (fails as u64 * 3).min(30);
                        retry_at = Instant::now() + Duration::from_secs(wait);
                        crate::tlog!("başlatılamadı: {e}; {wait} sn sonra yeniden denenecek", "couldn't start: {e}; retrying in {wait} s");
                        let e = crate::tf!("{e}. Yeniden denenecek.", "{e}. Will retry.");
                        link.set(|s| { s.phase = Phase::Off; s.error = Some(e); }); }
                }
            }
            Cmd::Update(mut cfg) => {
                // Art arda gelen değişiklikleri tek seferde uygula.
                loop {
                    match rx.recv_timeout(Duration::from_millis(150)) {
                        Ok(Cmd::Update(c)) => cfg = c,
                        Ok(other) => { pending = Some(other); break; }
                        Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => break,
                    }
                }
                if let Some(e) = &engine {
                    e.shared.resolver.prefer(cfg.provider);
                    let r = e.update(cfg.matcher());
                    link.set(|s| s.error = r.err());
                    probe(link.clone(), cfg);
                }
            }
            Cmd::Repair(again) => {
                link.generation.fetch_add(1, Ordering::SeqCst);
                link.shared.lock().unwrap().take();
                if let Some(mut e) = engine.take() { e.stop(); }
                if system { win::cleanup(); win::refresh_dns(); }
                match again { Some(c) => pending = Some(Cmd::Start(c)), None => link.set(|s| s.phase = Phase::Off) }
            }
            Cmd::Stop | Cmd::Quit => {
                link.shared.lock().unwrap().take();

                let quit = matches!(cmd, Cmd::Quit);
                link.generation.fetch_add(1, Ordering::SeqCst);
                if let Some(mut e) = engine.take() { link.set(|s| s.phase = Phase::Busy); e.stop(); }
                link.set(|s| { s.phase = Phase::Off; s.error = None; s.discord = Health::Idle; s.roblox = Health::Idle; });
                if quit { break; }
            }
        }
    }
}

// ---------------------------------------------------------------- pencere

#[derive(Clone, Copy, PartialEq, Debug)]
enum Hit { Tab(Page), Power, Scope(bool), Discord, Roblox, Seg(usize), Field, Action, AddTested, Measure, Remove(usize), Provider(usize), Autostart, Repair, Log, Newer, Uninstall }
#[derive(Clone, Copy, PartialEq, Debug)]
enum Page { Gate, Sites, Activity, Test, Settings }
const RELEASES: &str = "https://github.com/REGOOZA/Gecit/releases/latest";
/// "1.10.0" > "1.9.2"
fn is_newer(tag: &str, mine: &str) -> bool {
    let v = |s: &str| -> Option<Vec<u32>> { s.trim_start_matches('v').split('.').map(|p| p.parse().ok()).collect() };
    matches!((v(tag), v(mine)), (Some(a), Some(b)) if a > b)
}
fn latest_tag() -> Option<String> {
    let (code, body) = Http::new(12000).ok()?.get("api.github.com", "/repos/REGOOZA/Gecit/releases/latest", Some("application/vnd.github+json")).ok()?;
    let text = String::from_utf8_lossy(&body).into_owned();
    let rest = text.split_once("\"tag_name\"")?.1.split('"').nth(1)?.to_string();
    (code == 200).then_some(rest)
}
const PAGES: [(Page, &str, &str); 5] = [(Page::Gate, "Geçit", "Gate"), (Page::Sites, "Siteler", "Sites"), (Page::Activity, "Etkinlik", "Activity"), (Page::Test, "Test", "Test"), (Page::Settings, "Ayarlar", "Settings")];
fn tab_rect(i: usize) -> D2D_RECT_F { let w = W / PAGES.len() as f32; rect(i as f32 * w, TABS, (i + 1) as f32 * w, H) }
fn seg_rect(i: usize, n: usize, y: f32) -> D2D_RECT_F { let w = (W - 40.0) / n as f32; rect(20.0 + i as f32 * w, y, 20.0 + (i + 1) as f32 * w, y + 36.0) }
fn size(b: u64) -> String { let mb = b as f64 / 1e6; if mb < 1000.0 { format!("{mb:.0} MB") } else { format!("{:.1} GB", mb / 1000.0).replace('.', if crate::lang::tr() { "," } else { "." }) } }


struct Fonts { heading: IDWriteTextFormat, title: IDWriteTextFormat, body: IDWriteTextFormat, strong: IDWriteTextFormat, small: IDWriteTextFormat, small_center: IDWriteTextFormat, button: IDWriteTextFormat }

struct App {
    hwnd: HWND, edit: HWND, dpi: Cell<f32>,
    link: Arc<Link>, tx: Sender<Cmd>, worker: RefCell<Option<std::thread::JoinHandle<()>>>,
    cfg: RefCell<Config>, cfg_path: Option<PathBuf>,
    page: Cell<Page>, seg: Cell<usize>, found: RefCell<Vec<String>>, events: RefCell<Vec<Event>>, other: Cell<Option<&'static str>>, polls: Cell<u32>,
    autostart: Cell<bool>, note: RefCell<Option<String>>, scroll: Cell<f32>,
    hover: Cell<Option<Hit>>, focus: Cell<Option<Hit>>, pressed: Cell<Option<Hit>>,
    // Anahtar konumları (0..1): güç, Discord, Roblox, otomatik başlatma
    anim: [Cell<f32>; 4], last_tick: Cell<Instant>, spin: Cell<f32>, animate: bool,
    d2d: ID2D1Factory, target: RefCell<Option<ID2D1HwndRenderTarget>>, fonts: Fonts,
    edit_brush: HBRUSH, edit_font: Cell<HFONT>, icon: HICON, tray_told: Cell<bool>, taskbar_created: u32,
}

fn rgb(c: u32, a: f32) -> D2D1_COLOR_F { let f = |s: u32| ((c >> s) & 255) as f32 / 255.0; D2D1_COLOR_F { r: f(16), g: f(8), b: f(0), a } }
fn mix(a: u32, b: u32, t: f32) -> u32 { [16, 8, 0].iter().fold(0, |o, s| { let (x, y) = (((a >> s) & 255) as f32, ((b >> s) & 255) as f32); o | (((x + (y - x) * t).round() as u32) << s) }) }
fn colorref(c: u32) -> COLORREF { COLORREF((c & 0xff) << 16 | (c & 0xff00) | (c >> 16)) }
fn rect(l: f32, t: f32, r: f32, b: f32) -> D2D_RECT_F { D2D_RECT_F { left: l, top: t, right: r, bottom: b } }
fn pt(x: f32, y: f32) -> Vector2 { Vector2 { X: x, Y: y } }

impl App {
    fn phase(&self) -> Phase { self.link.state.lock().unwrap().phase }
    fn redraw(&self) { unsafe { let _ = InvalidateRect(Some(self.hwnd), None, false); } }
    fn save(&self) { if let Some(p) = &self.cfg_path { self.cfg.borrow().save(p); } }
    fn rows(&self) -> usize { match self.page.get() { Page::Sites => self.sites().len(), Page::Activity => self.events.borrow().len(), _ => 0 } }
    fn max_scroll(&self) -> f32 { (self.rows() as f32 * ROW - (LIST_BOTTOM - self.list_top())).max(0.0) }

    fn areas(&self) -> Vec<(Hit, D2D_RECT_F)> {
        let mut v = vec![];
        match self.page.get() {
            Page::Gate => {
                v.push((Hit::Power, rect(W / 2.0 - 62.0, 28.0, W / 2.0 + 62.0, 152.0)));
                v.extend([(Hit::Scope(false), seg_rect(0, 2, 246.0)), (Hit::Scope(true), seg_rect(1, 2, 246.0))]);
                if !self.cfg.borrow().everything { v.extend([(Hit::Discord, rect(20.0, 356.0, W - 20.0, 416.0)), (Hit::Roblox, rect(20.0, 416.0, W - 20.0, 476.0))]); }
            }
            Page::Sites => {
                v.extend((0..3).map(|i| (Hit::Seg(i), seg_rect(i, 3, 60.0))));
                if self.seg.get() < 2 {
                    v.extend([(Hit::Field, rect(20.0, 150.0, 276.0, 188.0)), (Hit::Action, rect(284.0, 150.0, W - 20.0, 188.0))]);
                }
                for i in 0..self.sites().len() {
                    let y = self.list_top() + i as f32 * ROW - self.scroll.get();
                    if y + ROW / 2.0 > self.list_top() && y + ROW / 2.0 < LIST_BOTTOM { v.push((Hit::Remove(i), rect(W - 90.0, y + 2.0, W - 20.0, y + ROW - 2.0))); }
                }
            }
            Page::Activity => {}
            Page::Test => {
                v.extend([(Hit::Field, rect(20.0, 84.0, 276.0, 122.0)), (Hit::Action, rect(284.0, 84.0, W - 20.0, 122.0))]);
                let t = self.link.test.lock().unwrap();
                if !t.running && self.note.borrow().is_none() && t.report.as_ref().is_some_and(|r| r.blocked() && !self.cfg.borrow().matcher().matches(&r.host)) { v.push((Hit::AddTested, rect(36.0, 256.0, 176.0, 286.0))); }
                v.push((Hit::Measure, rect(284.0, 314.0, W - 20.0, 350.0)));
            }
            Page::Settings => v.extend([
                (Hit::Autostart, rect(W - 112.0, 78.0, W - 36.0, 114.0)), (Hit::Provider(0), seg_rect(0, 2, 184.0)), (Hit::Provider(1), seg_rect(1, 2, 184.0)),
                (Hit::Repair, rect(20.0, 348.0, 184.0, 386.0)), (Hit::Log, rect(196.0, 348.0, W - 20.0, 386.0)), (Hit::Newer, rect(20.0, 446.0, 184.0, 484.0)), (Hit::Uninstall, rect(196.0, 446.0, W - 20.0, 484.0)),
            ]),
        }
        v.extend(PAGES.iter().enumerate().map(|(i, p)| (Hit::Tab(p.0), tab_rect(i))));
        v
    }
    fn hit(&self, lp: LPARAM) -> Option<Hit> {
        let k = 96.0 / self.dpi.get();
        let (x, y) = ((lp.0 & 0xffff) as i16 as f32 * k, ((lp.0 >> 16) & 0xffff) as i16 as f32 * k);
        self.areas().into_iter().find(|(_, r)| x >= r.left && x < r.right && y >= r.top && y < r.bottom).map(|a| a.0)
    }

    fn power(&self) {
        let on = match self.phase() { Phase::Busy => return, Phase::On => false, Phase::Off => true };
        self.note.replace(None);
        self.cfg.borrow_mut().enabled = on;
        self.save();
        let _ = self.tx.send(if on { Cmd::Start(self.cfg.borrow().clone()) } else { Cmd::Stop });
        self.link.set(|s| { s.phase = Phase::Busy; s.error = None; });
    }
    fn changed(&self) { self.save(); let _ = self.tx.send(Cmd::Update(self.cfg.borrow().clone())); self.wake(); }

    fn typed(&self) -> String {
        let mut buf = [0u16; 300];
        let n = unsafe { GetWindowTextW(self.edit, &mut buf) } as usize;
        String::from_utf16_lossy(&buf[..n])
    }
    fn submit(&self) {
        let text = self.typed();
        if text.trim().is_empty() { self.focus_on(Hit::Field); return; }
        let Some(d) = normalize(&text) else { self.note.replace(Some(crate::t!("Geçerli bir adres değil. Örnek: ornek.com", "Not a valid address. Example: example.com").into())); self.redraw(); return };
        if self.page.get() == Page::Test { self.test_site(d); return; }
        if self.add_site(d) { unsafe { let _ = SetWindowTextW(self.edit, w!("")); } }
        self.redraw();
    }
    fn add_site(&self, d: String) -> bool {
        let avoid = self.page.get() == Page::Sites && self.seg.get() == 1;
        {
            let mut c = self.cfg.borrow_mut();
            let c = &mut *c;
            let (to, other) = if avoid { (&mut c.exclude, &mut c.extra) } else { (&mut c.extra, &mut c.exclude) };
            if to.contains(&d) { self.note.replace(Some(crate::tf!("{d} zaten listede", "{d} is already in the list"))); return false; }
            other.retain(|x| *x != d); // aynı site iki listede birden olmasın
            to.push(d);
        }
        self.note.replace(None);
        if self.page.get() == Page::Sites { self.scroll.set(self.max_scroll()); }
        self.changed();
        true
    }
    fn activate(&self, h: Hit) {
        match h {
            Hit::Tab(p) => self.go(p),
            Hit::Power => self.power(),
            Hit::Scope(all) => if self.cfg.borrow().everything != all { self.cfg.borrow_mut().everything = all; self.changed(); },
            Hit::Discord => { self.cfg.borrow_mut().discord ^= true; self.changed(); }
            Hit::Roblox => { self.cfg.borrow_mut().roblox ^= true; self.changed(); }
            Hit::Seg(i) => { self.seg.set(i); self.go(Page::Sites); }
            Hit::Field => self.focus_on(Hit::Field),
            Hit::Action => self.submit(),
            Hit::AddTested => { let host = self.link.test.lock().unwrap().report.as_ref().map(|r| r.host.clone()); if let Some(h) = host { self.add_site(h); } }
            Hit::Measure => self.measure(),
            // Bulunan bir site: geçitten çıkar, bir daha alma.
            Hit::Remove(i) if self.seg.get() == 2 => {
                let host = self.found.borrow().get(i).cloned();
                if let Some(h) = host {
                    { let mut c = self.cfg.borrow_mut(); c.extra.retain(|x| *x != h); if !c.exclude.contains(&h) { c.exclude.push(h.clone()); } }
                    self.found.borrow_mut().remove(i);
                    self.scroll.set(self.scroll.get().min(self.max_scroll()));
                    self.focus.set(None);
                    self.changed();
                }
            }
            Hit::Remove(i) => {
                {
                    let mut c = self.cfg.borrow_mut();
                    let l = if self.seg.get() == 1 { &mut c.exclude } else { &mut c.extra };
                    if i < l.len() { l.remove(i); }
                }
                self.scroll.set(self.scroll.get().min(self.max_scroll()));
                self.focus.set(None);
                self.changed();
            }
            Hit::Provider(i) => { self.cfg.borrow_mut().provider = i; self.changed(); }
            // Yönetici yetkisiyle çalışan görev yalnızca Program Files'taki kopyayı göstermeli.
            Hit::Autostart | Hit::Uninstall if !crate::install::is_installed_copy() => { self.note.replace(Some(crate::t!("Önce Geçit'i kur: dosyayı yeniden açıp soruya Evet de.", "Install Gate first: open the file again and answer Yes.").into())); }
            Hit::Autostart => {
                let on = !self.autostart.get();
                match win::set_autostart(on) {
                    Ok(()) => {
                        self.autostart.set(on);
                        self.note.replace(Some(if on { crate::t!("7/24 çalışma kuruldu.", "24/7 mode is installed.") } else { crate::t!("7/24 çalışma kaldırıldı. Geçit şimdilik açık kalır.", "24/7 mode is removed. Gate stays on for now.") }.into()));
                        if on && self.phase() == Phase::Off { self.power(); }
                    }
                    Err(e) => { self.note.replace(Some(e)); }
                }
            }
            Hit::Uninstall => if let Ok(exe) = std::env::current_exe() { let _ = std::process::Command::new(exe).arg("--kaldir").spawn(); },

            Hit::Repair => if self.phase() != Phase::Busy {
                let on = self.phase() == Phase::On;
                self.link.set(|s| s.phase = Phase::Busy);
                let _ = self.tx.send(Cmd::Repair(on.then(|| self.cfg.borrow().clone())));
                self.note.replace(Some(crate::t!("Geçit ayarları temizlendi.", "Gate's Windows settings were reset.").into()));
            },
            Hit::Newer => {
                if self.link.newer.lock().unwrap().is_some() {
                    // Gezgin üzerinden: tarayıcı yönetici yetkisiyle açılmasın.
                    unsafe { ShellExecuteW(None, w!("open"), w!("explorer.exe"), &HSTRING::from(RELEASES), PCWSTR::null(), SW_SHOWNORMAL); }
                    return;
                }
                self.note.replace(Some(crate::t!("Bakılıyor", "Checking").into()));
                let link = self.link.clone();
                crate::engine::spawn("surum", move || {
                    let mine = env!("CARGO_PKG_VERSION");
                    let text = match latest_tag() {
                        Some(t) if is_newer(&t, mine) => { let s = crate::tf!("Yeni sürüm var: {}", "New version available: {}", t.trim_start_matches('v')); *link.newer.lock().unwrap() = Some(t); s }
                        Some(_) => crate::t!("En güncel sürümü kullanıyorsun.", "You have the latest version.").into(),
                        None => crate::t!("Sürüm bilgisi alınamadı. Bağlantını kontrol edip yeniden dene.", "Couldn't check for updates. Check your connection and try again.").into(),
                    };
                    *link.notice.lock().unwrap() = Some(text);
                    link.set(|_| {});
                });
            }
            Hit::Log => unsafe { ShellExecuteW(None, w!("open"), w!("notepad.exe"), &HSTRING::from(format!("\"{}\"", win::data_dir().join("gunluk.txt").display())), PCWSTR::null(), SW_SHOWNORMAL); },
        }
        self.wake();
    }
    fn focus_on(&self, h: Hit) {
        self.focus.set(Some(h));
        unsafe { let _ = SetFocus(Some(if h == Hit::Field { self.edit } else { self.hwnd })); }
        self.redraw();
    }
    fn tab(&self, back: bool) {
        let list: Vec<Hit> = self.areas().into_iter().map(|a| a.0).collect();
        let cur = self.focus.get().and_then(|f| list.iter().position(|h| *h == f));
        let n = list.len();
        self.focus_on(list[match (cur, back) { (None, false) => 0, (None, true) => n - 1, (Some(i), false) => (i + 1) % n, (Some(i), true) => (i + n - 1) % n }]);
    }

    fn goals(&self) -> [f32; 4] {
        let c = self.cfg.borrow();
        [self.phase() == Phase::On, c.discord, c.roblox, self.autostart.get()].map(|b| b as u8 as f32)
    }
    /// Zamanlayıcı yalnızca hareket varken çalışır; boştayken işlemci kullanılmaz.
    fn wake(&self) {
        if !unsafe { IsWindowVisible(self.hwnd) }.as_bool() { for (a, g) in self.anim.iter().zip(self.goals()) { a.set(g); } return; }
        self.last_tick.set(Instant::now()); unsafe { SetTimer(Some(self.hwnd), TIMER, 15, None); } self.redraw(); }
    fn tick(&self) {
        let dt = self.last_tick.replace(Instant::now()).elapsed().as_secs_f32().min(0.05);
        let mut moving = self.phase() == Phase::Busy;
        self.spin.set((self.spin.get() + dt * 0.9) % 1.0);
        for (c, g) in self.anim.iter().zip(self.goals()) {
            let d = g - c.get();
            if !self.animate || d.abs() < 0.01 { c.set(g); } else { c.set(c.get() + d * (1.0 - (-dt * 18.0).exp())); moving = true; }
        }
        if !moving { unsafe { let _ = KillTimer(Some(self.hwnd), TIMER); } }
        self.redraw();
    }

    fn paint(&self) -> Result<()> {
        if self.target.borrow().is_none() {
            let mut rc = RECT::default();
            unsafe {
                GetClientRect(self.hwnd, &mut rc)?;
                let size = D2D_SIZE_U { width: rc.right as u32, height: rc.bottom as u32 };
                let t = self.d2d.CreateHwndRenderTarget(&D2D1_RENDER_TARGET_PROPERTIES { dpiX: self.dpi.get(), dpiY: self.dpi.get(), ..Default::default() },
                    &D2D1_HWND_RENDER_TARGET_PROPERTIES { hwnd: self.hwnd, pixelSize: size, presentOptions: D2D1_PRESENT_OPTIONS_NONE })?;
                self.target.replace(Some(t));
            }
        }
        let t = self.target.borrow().clone().unwrap();
        unsafe {
            t.BeginDraw();
            t.Clear(Some(&rgb(BG, 1.0)));
            self.draw(&Canvas { brush: t.CreateSolidColorBrush(&rgb(TEXT, 1.0), None)?, t: &t, d2d: &self.d2d })?;
            if t.EndDraw(None, None).is_err() { self.target.replace(None); self.redraw(); }
        }
        Ok(())
    }

    fn draw(&self, c: &Canvas) -> Result<()> {
        match self.page.get() { Page::Gate => self.draw_gate(c)?, Page::Sites => self.draw_sites(c), Page::Activity => self.draw_activity(c), Page::Test => self.draw_test(c)?, Page::Settings => self.draw_settings(c) }
        // Alt sekmeler
        c.fill_round(rect(0.0, TABS, W, H), 0.0, CARD);
        for (i, (p, tr, en)) in PAGES.iter().enumerate() {
            let name = crate::lang::pick(tr, en);
            let r = tab_rect(i);
            let here = self.page.get() == *p;
            c.text(name, &self.fonts.button, r, if here || self.hot(Hit::Tab(*p)) { TEXT } else { MUTED });
            if here { c.fill_round(rect(r.left + 18.0, TABS, r.right - 18.0, TABS + 2.5), 1.0, ON); }
            self.ring(c, Hit::Tab(*p), rect(r.left + 6.0, r.top + 7.0, r.right - 6.0, r.bottom - 7.0), 6.0);
        }
        Ok(())
    }
    fn hot(&self, h: Hit) -> bool { self.hover.get() == Some(h) }
    fn ring(&self, c: &Canvas, h: Hit, r: D2D_RECT_F, rad: f32) {
        if self.focus.get() == Some(h) { c.stroke_round(rect(r.left - 3.0, r.top - 3.0, r.right + 3.0, r.bottom + 3.0), rad + 3.0, TEXT, 1.5); }
    }
    fn button(&self, c: &Canvas, h: Hit, r: D2D_RECT_F, label: &str) {
        c.fill_round(r, 8.0, if self.hot(h) { mix(LINE, TEXT, 0.12) } else { LINE });
        c.text(label, &self.fonts.button, r, TEXT);
        self.ring(c, h, r, 8.0);
    }
    /// Yan yana seçenekler; seçili olan dolu görünür.
    fn segments(&self, c: &Canvas, items: &[(Hit, &str)], chosen: usize, y: f32) {
        c.fill_round(rect(20.0, y, W - 20.0, y + 36.0), 9.0, CARD);
        for (i, (h, label)) in items.iter().enumerate() {
            let r = seg_rect(i, items.len(), y);
            let inner = rect(r.left + 3.0, r.top + 3.0, r.right - 3.0, r.bottom - 3.0);
            if i == chosen { c.fill_round(inner, 7.0, 0x3A444B); }
            c.text(label, &self.fonts.button, r, if i == chosen || self.hot(*h) { TEXT } else { MUTED });
            self.ring(c, *h, rect(inner.left + 3.0, inner.top + 3.0, inner.right - 3.0, inner.bottom - 3.0), 5.0);
        }
    }
    fn field(&self, c: &Canvas, y: f32) {
        c.fill_round(rect(20.0, y, 276.0, y + 38.0), 8.0, CARD);
        c.stroke_round(rect(20.5, y + 0.5, 275.5, y + 37.5), 8.0, if self.focus.get() == Some(Hit::Field) { TEXT } else { LINE }, 1.0);
    }

    fn draw_gate(&self, c: &Canvas) -> Result<()> {
        let st = self.link.state.lock().unwrap().clone();
        let cfg = self.cfg.borrow().clone();
        let f = &self.fonts;
        let [on, da, ra] = [0, 1, 2].map(|i| self.anim[i].get());

        let (cx, cy) = (W / 2.0, 90.0);
        let face = mix(CARD, ON, on);
        c.circle(cx, cy, 58.0, if self.hot(Hit::Power) { mix(face, TEXT, 0.10) } else { face });
        let ink = mix(TEXT, 0x0C1F18, on);
        c.arc(cx, cy, 21.0, 0.10, 0.90, ink, 4.5)?;
        c.line(cx, cy - 27.0, cx, cy - 5.0, ink, 4.5)?;
        if st.phase == Phase::Busy { let s = self.spin.get(); c.arc(cx, cy, 60.5, s, s + 0.28, ON, 3.0)?; }
        else { c.ring(cx, cy, 60.5, mix(LINE, ON, on), 1.5); }
        if self.focus.get() == Some(Hit::Power) { c.ring(cx, cy, 66.0, TEXT, 1.5); }

        let title = match st.phase { Phase::On => crate::t!("Açık", "On"), Phase::Off => crate::t!("Kapalı", "Off"), Phase::Busy if cfg.enabled => crate::t!("Açılıyor", "Turning on"), Phase::Busy => crate::t!("Kapanıyor", "Turning off") };
        c.text(title, &f.title, rect(20.0, 164.0, W - 20.0, 196.0), TEXT);
        let nothing = !cfg.everything && !cfg.discord && !cfg.roblox && cfg.extra.is_empty();
        let note = self.note.borrow().clone();
        let stats = self.stats();
        let down = self.link.shared.lock().unwrap().as_ref().is_some_and(|s| s.line_down());
        let (sub, col) = match (&st.error, &note, st.phase) {
            (Some(e), ..) => (e.clone(), BAD),
            (_, Some(n), _) => (n.clone(), BAD),
            (_, _, Phase::On) if down => (crate::t!("İnternetten yanıt gelmiyor. Bağlantı gelince Geçit kendiliğinden devam eder.", "No response from the internet. Gate will continue by itself when it's back.").into(), BAD),
            (_, _, Phase::On) if nothing => (crate::t!("Listede site yok", "No sites in the list").into(), MUTED),
            (_, _, Phase::On) => (stats.map_or(crate::t!("Hazır", "Ready").into(), |s| crate::tf!("{} açık bağlantı, {} aktarıldı", "Open connections: {}, transferred: {}", s.0, size(s.1))), MUTED),
            _ => (crate::t!("Açmak için düğmeye bas", "Press the button to turn on").into(), MUTED),
        };
        c.text(&sub, &f.small_center, rect(24.0, 198.0, W - 24.0, 234.0), col);

        self.segments(c, &[(Hit::Scope(false), crate::t!("Seçili siteler", "Selected sites")), (Hit::Scope(true), crate::t!("Tüm bilgisayar", "Whole computer"))], cfg.everything as usize, 246.0);
        let about = if cfg.everything { crate::t!("Her program ve tarayıcıda engelli siteler otomatik bulunup açılır. Engelsiz siteler ve oyunlar doğrudan bağlanır.", "Blocked sites are found and opened automatically in every app and browser. Other sites and games connect directly.") }
            else { crate::t!("Yalnızca Discord, Roblox ve Siteler sayfasına eklediklerin geçitten geçer. Bütün programlarda çalışır.", "Only Discord, Roblox and the sites you add on the Sites page go through Gate. Works in every app.") };
        c.text(about, &f.small, rect(22.0, 292.0, W - 22.0, 346.0), MUTED);

        c.fill_round(rect(20.0, 356.0, W - 20.0, 476.0), 12.0, CARD);
        c.line(36.0, 416.0, W - 36.0, 416.0, LINE, 1.0)?;
        for (h, name, y, a, enabled, health, good) in [
            (Hit::Discord, "Discord", 356.0, da, cfg.discord, st.discord, crate::t!("Çalışıyor", "Working")),
            (Hit::Roblox, "Roblox", 416.0, ra, cfg.roblox, st.roblox, crate::t!("Site ve görseller çalışıyor", "Site and images are working")),
        ] {
            let (s, col) = match (enabled || cfg.everything, st.phase, health) {
                (false, ..) => (crate::t!("Geçitten geçmiyor", "Not going through Gate"), MUTED),
                (_, Phase::On, Health::Good) => (good, ON),
                (_, Phase::On, Health::Bad(m)) => (m, BAD),
                (_, Phase::On, _) => (crate::t!("Kontrol ediliyor", "Checking"), MUTED),
                _ => (crate::t!("Geçit kapalı", "Gate is off"), MUTED),
            };
            c.text(name, &f.strong, rect(36.0, y + 9.0, 280.0, y + 31.0), TEXT);
            c.text(s, &f.small, rect(36.0, y + 31.0, 290.0, y + 51.0), col);
            if !cfg.everything {
                c.toggle(W - 78.0, y + 18.0, a, self.hot(h));
                self.ring(c, h, rect(W - 78.0, y + 18.0, W - 36.0, y + 42.0), 12.0);
            }
        }
        if let Some(o) = self.other.get() {
            c.text(&crate::tf!("{o} da açık. Discord onun üzerinden gidiyor olabilir; Geçit'i denemek için onu kapat.", "{o} is also running. Discord may be going through it; close it to test Gate."), &f.small_center, rect(24.0, 520.0, W - 24.0, 560.0), TEXT);
        }
        let extra = match (cfg.everything, self.found.borrow().len(), cfg.extra.len()) {
            (true, 0, _) => crate::t!("Henüz başka engelli siteye rastlanmadı", "No other blocked sites found yet").to_string(),
            (true, n, _) => crate::tf!("{n} engelli adres otomatik bulundu", "Blocked sites found automatically: {n}"),
            (false, _, 0) => crate::t!("Başka site eklemek için Siteler sayfasını aç", "Open the Sites page to add more sites").to_string(),
            (false, _, n) => crate::tf!("Ayrıca {n} site eklendi", "Extra sites added: {n}"),
        };
        c.text(&extra, &f.small_center, rect(20.0, 492.0, W - 20.0, 514.0), MUTED);
        Ok(())
    }

    fn draw_sites(&self, c: &Canvas) {
        let f = &self.fonts;
        c.text(crate::t!("Siteler", "Sites"), &f.heading, rect(20.0, 20.0, W - 20.0, 50.0), TEXT);
        self.segments(c, &[(Hit::Seg(0), crate::t!("Geçitten geçsin", "Through Gate")), (Hit::Seg(1), crate::t!("Dokunma", "Bypass")), (Hit::Seg(2), crate::t!("Bulunanlar", "Found"))], self.seg.get(), 60.0);
        let list = self.sites();
        let everything = self.cfg.borrow().everything;
        let about = match self.seg.get() {
            0 => crate::t!("Bu siteler bütün programlarda geçitten geçer.", "These sites go through Gate in every app."),
            1 => crate::t!("Bu siteler hiçbir zaman geçitten geçmez. Sorun çıkaran bir site olursa buraya ekle.", "These sites never go through Gate. If a site has problems, add it here."),
            _ if everything => crate::t!("\"Tüm bilgisayar\" modunda engelli olduğu anlaşılan adresler.", "Sites found to be blocked in \"Whole computer\" mode."),
            _ => crate::t!("Bu liste yalnızca \"Tüm bilgisayar\" modunda dolar.", "This list only fills in \"Whole computer\" mode."),
        };
        let note = self.note.borrow().clone();
        c.text(note.as_deref().unwrap_or(about), &f.small, rect(22.0, 106.0, W - 22.0, 144.0), if note.is_some() { BAD } else { MUTED });
        if self.seg.get() < 2 { self.field(c, 150.0); self.button(c, Hit::Action, rect(284.0, 150.0, W - 20.0, 188.0), crate::t!("Ekle", "Add")); }
        let top = self.list_top();
        if list.is_empty() {
            if self.seg.get() < 2 { c.text(crate::t!("Liste boş. Adresi yazıp Ekle'ye bas.", "The list is empty. Type an address and press Add."), &f.small, rect(22.0, top + 4.0, W - 22.0, top + 24.0), MUTED); }
            return;
        }
        unsafe { c.t.PushAxisAlignedClip(&rect(0.0, top - 4.0, W, LIST_BOTTOM + 2.0), D2D1_ANTIALIAS_MODE_ALIASED) };
        for (i, d) in list.iter().enumerate() {
            let y = top + i as f32 * ROW - self.scroll.get();
            if y > LIST_BOTTOM || y + ROW < top { continue; }
            c.text(d, &f.body, rect(22.0, y + 6.0, W - 96.0, y + 28.0), TEXT);
            let r = rect(W - 90.0, y + 2.0, W - 20.0, y + ROW - 2.0);
            if self.hot(Hit::Remove(i)) { c.fill_round(r, 6.0, CARD); }
            c.text(if self.seg.get() == 2 { crate::t!("Dokunma", "Bypass") } else { crate::t!("Kaldır", "Remove") }, &f.button, r, if self.hot(Hit::Remove(i)) { TEXT } else { MUTED });
            self.ring(c, Hit::Remove(i), rect(r.left + 3.0, r.top + 3.0, r.right - 3.0, r.bottom - 3.0), 6.0);
        }
        unsafe { c.t.PopAxisAlignedClip() };
        self.scrollbar(c, top);
    }
    fn scrollbar(&self, c: &Canvas, top: f32) {
        let over = self.max_scroll();
        if over > 0.0 {
            let view = LIST_BOTTOM - top;
            let len = view * view / (view + over);
            let y = top + (view - len) * self.scroll.get() / over;
            c.fill_round(rect(W - 10.0, y, W - 7.0, y + len), 1.5, MUTED);
        }
    }

    /// Geçitten geçen son bağlantılar.
    fn draw_activity(&self, c: &Canvas) {
        let f = &self.fonts;
        c.text(crate::t!("Etkinlik", "Activity"), &f.heading, rect(20.0, 20.0, W - 20.0, 50.0), TEXT);
        c.text(crate::t!("Geçitten geçen son adresler. Geçit kapanınca silinir.", "Recent addresses through Gate. Cleared when Gate turns off."), &f.small, rect(22.0, 54.0, W - 22.0, 74.0), MUTED);
        let (list, top) = (self.events.borrow(), self.list_top());
        if list.is_empty() {
            let s = if self.phase() == Phase::On { crate::t!("Henüz bağlantı yok. Engelli bir site ya da uygulama açınca burada görünür.", "No connections yet. Open a blocked site or app and it will appear here.") } else { crate::t!("Geçit kapalı.", "Gate is off.") };
            return c.text(s, &f.small, rect(22.0, top + 4.0, W - 22.0, top + 44.0), MUTED);
        }
        unsafe { c.t.PushAxisAlignedClip(&rect(0.0, top - 4.0, W, LIST_BOTTOM + 2.0), D2D1_ANTIALIAS_MODE_ALIASED) };
        for (i, e) in list.iter().enumerate() {
            let y = top + i as f32 * ROW - self.scroll.get();
            if y > LIST_BOTTOM || y + ROW < top { continue; }
            let name = if e.count > 1 { format!("{}  ×{}", e.host, e.count) } else { e.host.clone() };
            c.text(&name, &f.body, rect(22.0, y + 6.0, W - 124.0, y + 28.0), TEXT);
            let (s, col) = match e.result { Ok(crate::tls::Strategy::Direct) => (crate::t!("Doğrudan", "Direct"), MUTED), Ok(_) => (crate::t!("Açıldı", "Opened"), ON), Err(m) => (m, BAD) };
            c.text(s, &f.body, rect(W - 118.0, y + 6.0, W - 14.0, y + 28.0), col);
        }
        unsafe { c.t.PopAxisAlignedClip() };
        self.scrollbar(c, top);
    }

    fn draw_test(&self, c: &Canvas) -> Result<()> {
        let f = &self.fonts;
        let t = self.link.test.lock().unwrap().clone();
        let line = |y: f32, name: &str, value: &str, col: u32| {
            c.text(name, &f.body, rect(36.0, y, 176.0, y + 22.0), MUTED);
            c.text(value, &f.body, rect(176.0, y, W - 30.0, y + 22.0), col);
        };
        c.text("Test", &f.heading, rect(20.0, 20.0, W - 20.0, 50.0), TEXT);
        c.text(crate::t!("Bir site engelli mi, geçit açabiliyor mu?", "Is a site blocked, and can Gate open it?"), &f.small, rect(22.0, 54.0, W - 22.0, 74.0), MUTED);
        self.field(c, 84.0);
        self.button(c, Hit::Action, rect(284.0, 84.0, W - 20.0, 122.0), crate::t!("Dene", "Test"));
        c.fill_round(rect(20.0, 136.0, W - 20.0, 296.0), 12.0, CARD);
        let note = self.note.borrow().clone();
        match (&note, t.running, &t.report) {
            (Some(n), ..) => c.text(n, &f.body, rect(36.0, 152.0, W - 36.0, 196.0), BAD),
            (_, true, _) => c.text(crate::t!("Deneniyor", "Testing"), &f.body, rect(36.0, 152.0, W - 36.0, 174.0), MUTED),
            (_, _, None) => c.text(crate::t!("Sonuç burada görünecek.", "The result will appear here."), &f.body, rect(36.0, 152.0, W - 36.0, 174.0), MUTED),
            (_, _, Some(r)) => {
                let verdict = match (r.direct, r.gate, r.blocked()) {
                    (None, ..) => (crate::t!("Böyle bir site bulunamadı", "No such site was found"), BAD),
                    (Some(Attempt::Unreachable), ..) => (crate::t!("Sunucu yanıt vermiyor", "The server is not responding"), BAD),
                    (_, Some(_), true) => (crate::t!("Engelli, geçit açabiliyor", "Blocked, Gate can open it"), ON),
                    (_, None, true) => (crate::t!("Engelli, geçit açamadı", "Blocked, Gate couldn't open it"), BAD),
                    (Some(Attempt::Open), ..) => (crate::t!("Engelli değil, geçit gerekmiyor", "Not blocked, Gate isn't needed"), TEXT),
                    _ => (crate::t!("Bağlantı kesildi, sorun sitede olabilir", "Connection cut, the site may be at fault"), BAD),
                };
                c.text(&r.host, &f.strong, rect(36.0, 148.0, W - 36.0, 170.0), TEXT);
                c.text(verdict.0, &f.body, rect(36.0, 170.0, W - 36.0, 192.0), verdict.1);
                line(204.0, crate::t!("Operatör DNS'i", "ISP's DNS"), match r.dns { Some(true) => crate::t!("Engelliyor", "Blocks it"), Some(false) => crate::t!("Temiz", "Clean"), None => crate::t!("Belirlenemedi", "Unknown") }, TEXT);
                line(228.0, crate::t!("Doğrudan", "Direct"), match r.direct { Some(Attempt::Open) => crate::t!("Açılıyor", "Opens"), Some(Attempt::Cut) => crate::t!("Kesiliyor", "Gets cut"), Some(Attempt::Unreachable) => crate::t!("Yanıt yok", "No response"), None => crate::t!("Denenmedi", "Not tested") }, TEXT);
                if r.blocked() && !self.cfg.borrow().matcher().matches(&r.host) { self.button(c, Hit::AddTested, rect(36.0, 256.0, 176.0, 286.0), crate::t!("Listeye ekle", "Add to list")); }
                else { line(252.0, crate::t!("Geçitten", "Through Gate"), match (r.gate, r.apps) { (None, _) => crate::t!("Açılamadı", "Couldn't open"), (_, true) => crate::t!("Tarayıcı ve uygulamalar", "Browser and apps"), _ => crate::t!("Yalnızca tarayıcı", "Browser only") }, TEXT); }
            }
        }
        c.text(crate::t!("Gecikme", "Latency"), &f.strong, rect(20.0, 322.0, 200.0, 344.0), TEXT);
        self.button(c, Hit::Measure, rect(284.0, 314.0, W - 20.0, 350.0), if t.measuring { crate::t!("Ölçülüyor", "Measuring") } else { crate::t!("Ölç", "Measure") });
        c.fill_round(rect(20.0, 362.0, W - 20.0, 470.0), 12.0, CARD);
        for (i, name) in [crate::t!("İnternet hattın", "Your internet"), "Discord", "Roblox"].iter().enumerate() {
            let (v, col) = match &t.latency[i] {
                None => ("-".to_string(), MUTED),
                Some(None) => (crate::t!("Yanıt yok", "No response").into(), BAD),
                Some(Some((m, x))) => (crate::tf!("{m} ms, en yüksek {x} ms", "{m} ms, highest {x} ms"), if *m > 150 || *x > 400 { BAD } else { TEXT }),
            };
            line(374.0 + i as f32 * 30.0, name, &v, col);
        }
        c.text(crate::t!("Geçitten bağımsız, sunucuya doğrudan ölçülür. Hattın yüksekse oyundaki gecikme internetten gelir. Oyun trafiği geçide hiç girmez.", "Measured directly to the server, without Gate. If your line is high, in-game lag comes from your internet. Game traffic never enters Gate."), &f.small, rect(22.0, 482.0, W - 22.0, 540.0), MUTED);
        Ok(())
    }

    fn draw_settings(&self, c: &Canvas) {
        let f = &self.fonts;
        c.text(crate::t!("Ayarlar", "Settings"), &f.heading, rect(20.0, 20.0, W - 20.0, 50.0), TEXT);
        c.fill_round(rect(20.0, 62.0, W - 20.0, 130.0), 12.0, CARD);
        c.text(crate::t!("7/24 açık kalsın", "Keep running 24/7"), &f.strong, rect(36.0, 74.0, 264.0, 96.0), TEXT);
        let on = self.autostart.get();
        c.text(if on { crate::t!("Kurulu. Kapanırsa kendiliğinden açılır", "Installed. Restarts itself if closed") } else { crate::t!("Windows ile başlar, hep açık kalır", "Starts with Windows, stays on") }, &f.small, rect(36.0, 97.0, 264.0, 118.0), if on { ON } else { MUTED });
        self.button(c, Hit::Autostart, rect(W - 112.0, 78.0, W - 36.0, 114.0), if on { crate::t!("Kaldır", "Remove") } else { crate::t!("Kur", "Install") });

        c.text(crate::t!("Şifreli DNS", "Encrypted DNS"), &f.strong, rect(20.0, 154.0, W - 20.0, 176.0), TEXT);
        self.segments(c, &[(Hit::Provider(0), crate::doh::PROVIDERS[0]), (Hit::Provider(1), crate::doh::PROVIDERS[1])], self.cfg.borrow().provider, 184.0);
        c.text(crate::t!("Biri yanıt vermezse diğerine kendiliğinden geçilir.", "If one doesn't respond, the other is used automatically."), &f.small, rect(22.0, 228.0, W - 22.0, 248.0), MUTED);

        c.text(crate::t!("Bir şey bozulursa", "If something breaks"), &f.strong, rect(20.0, 276.0, W - 20.0, 298.0), TEXT);
        c.text(crate::t!("Onar düğmesi geçidin Windows'a yazdığı her şeyi silip temiz biçimde yeniden kurar.", "Repair removes everything Gate wrote to Windows and sets it up again cleanly."), &f.small, rect(22.0, 300.0, W - 22.0, 340.0), MUTED);
        self.button(c, Hit::Repair, rect(20.0, 348.0, 184.0, 386.0), crate::t!("Onar", "Repair"));
        self.button(c, Hit::Log, rect(196.0, 348.0, W - 20.0, 386.0), crate::t!("Günlüğü aç", "Open log"));
        self.button(c, Hit::Newer, rect(20.0, 446.0, 184.0, 484.0), if self.link.newer.lock().unwrap().is_some() { crate::t!("Yeni sürümü indir", "Download update") } else { crate::t!("Güncelleme denetle", "Check for updates") });
        self.button(c, Hit::Uninstall, rect(196.0, 446.0, W - 20.0, 484.0), crate::t!("Geçit'i kaldır", "Uninstall Gate"));
        if let Some(n) = self.note.borrow().as_ref() { c.text(n, &f.small, rect(22.0, 398.0, W - 22.0, 436.0), TEXT); }
        c.text(crate::t!("Geçit internet adresini (IP) gizlemez ve trafiği başka bir sunucudan geçirmez. Bu yüzden VPN'in aksine hızını düşürmez.", "Gate doesn't hide your IP address or send traffic through another server. So unlike a VPN, it doesn't slow you down."), &f.small, rect(22.0, 500.0, W - 22.0, 556.0), MUTED);
        c.text(&crate::tf!("Sürüm {}", "Version {}", env!("CARGO_PKG_VERSION")), &f.small, rect(22.0, 562.0, W - 22.0, 582.0), MUTED);
    }

    fn stats(&self) -> Option<(usize, u64)> { self.link.shared.lock().unwrap().as_ref().map(|s| (s.active(), s.bytes.load(Ordering::Relaxed))) }
    fn sites(&self) -> Vec<String> { match self.seg.get() { 0 => self.cfg.borrow().extra.clone(), 1 => self.cfg.borrow().exclude.clone(), _ => self.found.borrow().clone() } }
    fn list_top(&self) -> f32 { if self.page.get() == Page::Activity { 86.0 } else if self.seg.get() < 2 { 202.0 } else { 152.0 } }
    fn go(&self, p: Page) {
        self.page.set(p);
        self.note.replace(None);
        self.hover.set(None);
        self.scroll.set(0.0);
        unsafe { let _ = SetWindowTextW(self.edit, w!("")); }
        self.place_edit();
        self.redraw();
    }
    /// Metin kutusunu geçerli sayfadaki yerine koyar ya da gizler.
    fn place_edit(&self) {
        let y = match self.page.get() { Page::Sites if self.seg.get() < 2 => Some(150.0), Page::Test => Some(84.0), _ => None };
        let px = |v: f32| (v * self.dpi.get() / 96.0).round() as i32;
        unsafe {
            if let Some(y) = y { let _ = SetWindowPos(self.edit, None, px(32.0), px(y + 9.0), px(232.0), px(20.0), SWP_NOZORDER | SWP_NOACTIVATE); }
            else if self.focus.get() == Some(Hit::Field) { let _ = SetFocus(Some(self.hwnd)); }
            let _ = ShowWindow(self.edit, if y.is_some() { SW_SHOWNA } else { SW_HIDE });
        }
    }
    fn test_site(&self, host: String) {
        self.note.replace(None);
        { let mut t = self.link.test.lock().unwrap(); if t.running { return; } t.running = true; }
        let link = self.link.clone();
        crate::engine::spawn("test", move || {
            let r = detect::diagnose(&host);
            crate::log!("test: {r:?}");
            { let mut t = link.test.lock().unwrap(); t.running = false; t.report = Some(r); }
            link.set(|_| {});
        });
        self.redraw();
    }
    fn measure(&self) {
        { let mut t = self.link.test.lock().unwrap(); if t.measuring { return; } t.measuring = true; t.latency = [None; 3]; }
        let link = self.link.clone();
        crate::engine::spawn("olc", move || {
            // Sırayla: aynı anda ölçmek zayıf hatta sonucu şişirirdi.
            for (i, h) in [None, Some("discord.com"), Some("www.roblox.com")].into_iter().enumerate() {
                let v = detect::latency(h);
                link.test.lock().unwrap().latency[i] = Some(v);
                link.set(|_| {});
            }
            link.test.lock().unwrap().measuring = false;
            link.set(|_| {});
        });
        self.redraw();
    }

    /// DPI değişince metin kutusunu ve çizim yüzeyini yeniler.
    fn relayout(&self) {
        let k = self.dpi.get() / 96.0;
        let px = |v: f32| (v * k).round() as i32;
        unsafe {
            let font = CreateFontW(-px(14.0), 0, 0, 0, 400, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, 0, w!("Segoe UI"));
            SendMessageW(self.edit, WM_SETFONT, Some(WPARAM(font.0 as usize)), Some(LPARAM(1)));
            let old = self.edit_font.replace(font);
            if !old.is_invalid() { let _ = DeleteObject(old.into()); }
        }
        self.place_edit();
        self.target.replace(None);
        self.redraw();
    }

    fn tray(&self, msg: NOTIFY_ICON_MESSAGE, balloon: Option<&str>) {
        let mut n = NOTIFYICONDATAW { cbSize: size_of::<NOTIFYICONDATAW>() as u32, hWnd: self.hwnd, uID: 1, uFlags: NIF_ICON | NIF_MESSAGE | NIF_TIP, uCallbackMessage: WM_TRAY, hIcon: self.icon, ..Default::default() };
        let put = |dst: &mut [u16], s: &str| { let n = dst.len() - 1; for (d, c) in dst[..n].iter_mut().zip(s.encode_utf16()) { *d = c; } };
        put(&mut n.szTip, match self.phase() { Phase::On => crate::t!("Geçit: açık", "Gate: on"), Phase::Off => crate::t!("Geçit: kapalı", "Gate: off"), Phase::Busy => crate::t!("Geçit: bekleniyor", "Gate: please wait") });
        if let Some(b) = balloon { n.uFlags |= NIF_INFO; put(&mut n.szInfoTitle, crate::t!("Geçit çalışmaya devam ediyor", "Gate is still running")); put(&mut n.szInfo, b); }
        unsafe { let _ = Shell_NotifyIconW(msg, &n); }
    }
    /// Pencere görünürken saniyede bir sayaçları tazeler.
    fn poll(&self) {
        let found = self.link.shared.lock().unwrap().as_ref().map(|s| s.detector.found()).unwrap_or_default();
        let skip = self.cfg.borrow().exclude.clone();
        self.found.replace(found.into_iter().filter(|h| !skip.contains(h)).collect());
        self.events.replace(self.link.shared.lock().unwrap().as_ref().map(|s| s.events()).unwrap_or_default());
        self.scroll.set(self.scroll.get().min(self.max_scroll()));
        if self.polls.replace(self.polls.get().wrapping_add(1)) % 5 == 0 { self.other.set(win::other_tool()); }
        self.redraw();
    }
    /// Tepsideyken çizim belleği tutulmaz ve sayaç durur.
    fn hide(&self) {
        unsafe {
            let _ = ShowWindow(self.hwnd, SW_HIDE);
            for t in [TIMER, STATS] { let _ = KillTimer(Some(self.hwnd), t); }
            self.target.replace(None);
            let _ = SetProcessWorkingSetSize(GetCurrentProcess(), usize::MAX, usize::MAX);
        }
    }
    fn show(&self) { unsafe { self.polls.set(0); SetTimer(Some(self.hwnd), STATS, 1000, None); let _ = ShowWindow(self.hwnd, SW_SHOWNORMAL); let _ = SetForegroundWindow(self.hwnd); } self.wake(); }
    fn tray_menu(&self) {
        unsafe {
            let Ok(m) = CreatePopupMenu() else { return };
            let _ = AppendMenuW(m, MF_STRING, 1, &HSTRING::from(crate::t!("Pencereyi aç", "Open window")));
            let _ = AppendMenuW(m, MF_STRING, 2, &HSTRING::from(if self.phase() == Phase::On { crate::t!("Geçidi kapat", "Turn Gate off") } else { crate::t!("Geçidi aç", "Turn Gate on") }));
            let _ = AppendMenuW(m, MF_SEPARATOR, 0, PCWSTR::null());
            let _ = AppendMenuW(m, MF_STRING, 3, &HSTRING::from(if self.autostart.get() { crate::t!("Çık (7/24 kurulu, 1 dakikada geri açılır)", "Exit (24/7 is on, restarts within a minute)") } else { crate::t!("Çık", "Exit") }));
            let mut p = POINT::default();
            let _ = GetCursorPos(&mut p);
            let _ = SetForegroundWindow(self.hwnd); // dışarı tıklayınca menü kapansın
            let r = TrackPopupMenu(m, TPM_RETURNCMD | TPM_RIGHTBUTTON, p.x, p.y, None, self.hwnd, None).0;
            let _ = DestroyMenu(m);
            match r { 1 => self.show(), 2 => self.power(), 3 => { let _ = DestroyWindow(self.hwnd); } _ => {} }
        }
    }
    fn shutdown(&self) {
        let _ = self.tx.send(Cmd::Quit);
        if let Some(t) = self.worker.borrow_mut().take() { let _ = t.join(); }
    }

    fn message(&self, msg: u32, wp: WPARAM, lp: LPARAM) -> Option<LRESULT> {
        match msg {
            WM_PAINT => {
                if let Err(e) = self.paint() { crate::tlog!("çizim: {}", "drawing: {}", e.message()); }
                unsafe { let _ = ValidateRect(Some(self.hwnd), None); }
            }
            WM_ERASEBKGND => return Some(LRESULT(1)),
            WM_TIMER if wp.0 == STATS => self.poll(),
            WM_TIMER => self.tick(),
            WM_STATE => {
                if let Some(n) = self.link.notice.lock().unwrap().take() && self.page.get() == Page::Settings { self.note.replace(Some(n)); }
                self.tray(NIM_MODIFY, None); self.wake(); }
            WM_MOUSEMOVE => {
                let h = self.hit(lp);
                if self.hover.replace(h) != h { self.redraw(); }
                let mut t = TRACKMOUSEEVENT { cbSize: size_of::<TRACKMOUSEEVENT>() as u32, dwFlags: TME_LEAVE, hwndTrack: self.hwnd, dwHoverTime: 0 };
                unsafe { let _ = TrackMouseEvent(&mut t); }
            }
            WM_MOUSELEAVE => { self.hover.set(None); self.redraw(); }
            WM_SETCURSOR if (lp.0 & 0xffff) as u32 == HTCLIENT && self.hover.get().is_some() && wp.0 == self.hwnd.0 as usize => unsafe {
                let id = if self.hover.get() == Some(Hit::Field) { IDC_IBEAM } else { IDC_HAND };
                if let Ok(c) = LoadCursorW(None, id) { SetCursor(Some(c)); }
                return Some(LRESULT(1));
            },
            WM_LBUTTONDOWN => { self.focus.set(None); unsafe { let _ = SetFocus(Some(self.hwnd)); } self.pressed.set(self.hit(lp)); self.redraw(); }
            WM_LBUTTONUP => { let h = self.hit(lp); if let Some(h) = h && self.pressed.take() == Some(h) { self.activate(h); } }
            WM_MOUSEWHEEL => {
                let d = (wp.0 >> 16) as u16 as i16 as f32 / 120.0;
                self.scroll.set((self.scroll.get() - d * ROW).clamp(0.0, self.max_scroll()));
                self.redraw();
            }
            WM_KEYDOWN if wp.0 == VK_SPACE.0 as usize || wp.0 == VK_RETURN.0 as usize => { if lp.0 & (1 << 30) == 0 { self.activate(self.focus.get().unwrap_or(Hit::Power)); } }
            WM_CTLCOLOREDIT => unsafe {
                let dc = HDC(wp.0 as *mut _);
                SetTextColor(dc, colorref(TEXT));
                SetBkColor(dc, colorref(CARD));
                return Some(LRESULT(self.edit_brush.0 as isize));
            },
            WM_COMMAND if lp.0 == self.edit.0 as isize => match (wp.0 >> 16) as u32 {
                EN_SETFOCUS => { self.focus.set(Some(Hit::Field)); self.redraw(); }
                EN_KILLFOCUS => { if self.focus.get() == Some(Hit::Field) { self.focus.set(None); } self.redraw(); }
                EN_CHANGE => { if self.note.replace(None).is_some() { self.redraw(); } }
                _ => {}
            },
            WM_DPICHANGED => unsafe {
                self.dpi.set((wp.0 & 0xffff) as f32);
                let r = &*(lp.0 as *const RECT);
                let _ = SetWindowPos(self.hwnd, None, r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOZORDER | SWP_NOACTIVATE);
                self.relayout();
            },
            WM_SIZE => { self.target.replace(None); }
            WM_TRAY => match lp.0 as u32 { WM_LBUTTONUP => self.show(), WM_RBUTTONUP => self.tray_menu(), _ => {} },
            WM_SHOW_ME => self.show(),
            WM_QUIT_ME => unsafe { let _ = DestroyWindow(self.hwnd); },
            // Açıkken pencereyi kapatmak geçidi kapatmaz, tepsiye iner.
            WM_CLOSE => if self.phase() == Phase::Off { unsafe { let _ = DestroyWindow(self.hwnd); } } else {
                self.hide();
                if !self.tray_told.replace(true) { self.tray(NIM_MODIFY, Some(crate::t!("Kapatmak için saatin yanındaki simgeye sağ tıkla.", "To exit, right-click the icon next to the clock."))); }
            },
            WM_ENDSESSION if wp.0 != 0 => self.shutdown(),
            WM_DESTROY => { unsafe { let _ = ShowWindow(self.hwnd, SW_HIDE); } self.tray(NIM_DELETE, None); self.shutdown(); unsafe { PostQuitMessage(0) }; }
            m if m == self.taskbar_created && m != 0 => self.tray(NIM_ADD, None),
            _ => return None,
        }
        Some(LRESULT(0))
    }
}

struct Canvas<'a> { t: &'a ID2D1HwndRenderTarget, d2d: &'a ID2D1Factory, brush: ID2D1SolidColorBrush }
impl Canvas<'_> {
    fn ink(&self, c: u32) -> &ID2D1SolidColorBrush { unsafe { self.brush.SetColor(&rgb(c, 1.0)) }; &self.brush }
    fn round(&self, r: D2D_RECT_F, rad: f32) -> D2D1_ROUNDED_RECT { D2D1_ROUNDED_RECT { rect: r, radiusX: rad, radiusY: rad } }
    fn fill_round(&self, r: D2D_RECT_F, rad: f32, c: u32) { unsafe { self.t.FillRoundedRectangle(&self.round(r, rad), self.ink(c)) } }
    fn stroke_round(&self, r: D2D_RECT_F, rad: f32, c: u32, w: f32) { unsafe { self.t.DrawRoundedRectangle(&self.round(r, rad), self.ink(c), w, None) } }
    fn circle(&self, x: f32, y: f32, r: f32, c: u32) { unsafe { self.t.FillEllipse(&D2D1_ELLIPSE { point: pt(x, y), radiusX: r, radiusY: r }, self.ink(c)) } }
    fn ring(&self, x: f32, y: f32, r: f32, c: u32, w: f32) { unsafe { self.t.DrawEllipse(&D2D1_ELLIPSE { point: pt(x, y), radiusX: r, radiusY: r }, self.ink(c), w, None) } }
    fn caps(&self) -> Result<ID2D1StrokeStyle> {
        unsafe { self.d2d.CreateStrokeStyle(&D2D1_STROKE_STYLE_PROPERTIES { startCap: D2D1_CAP_STYLE_ROUND, endCap: D2D1_CAP_STYLE_ROUND, ..Default::default() }, None) }
    }
    fn line(&self, x0: f32, y0: f32, x1: f32, y1: f32, c: u32, w: f32) -> Result<()> { unsafe { self.t.DrawLine(pt(x0, y0), pt(x1, y1), self.ink(c), w, &self.caps()?) }; Ok(()) }
    /// `a`..`b`: tepeden saat yönünde tur oranı.
    fn arc(&self, x: f32, y: f32, r: f32, a: f32, b: f32, c: u32, w: f32) -> Result<()> {
        let at = |v: f32| { let (s, k) = (v * std::f32::consts::TAU).sin_cos(); pt(x + r * s, y - r * k) };
        unsafe {
            let g = self.d2d.CreatePathGeometry()?;
            let s = g.Open()?;
            s.BeginFigure(at(a), D2D1_FIGURE_BEGIN_HOLLOW);
            s.AddArc(&D2D1_ARC_SEGMENT { point: at(b), size: D2D_SIZE_F { width: r, height: r }, rotationAngle: 0.0, sweepDirection: D2D1_SWEEP_DIRECTION_CLOCKWISE,
                arcSize: if b - a > 0.5 { D2D1_ARC_SIZE_LARGE } else { D2D1_ARC_SIZE_SMALL } });
            s.EndFigure(D2D1_FIGURE_END_OPEN);
            s.Close()?;
            self.t.DrawGeometry(&g, self.ink(c), w, &self.caps()?);
        }
        Ok(())
    }
    fn toggle(&self, x: f32, y: f32, a: f32, hot: bool) {
        let c = mix(0x3A444B, ON, a);
        self.fill_round(rect(x, y, x + 42.0, y + 24.0), 12.0, if hot { mix(c, TEXT, 0.12) } else { c });
        self.circle(x + 12.0 + 18.0 * a, y + 12.0, 8.5, 0xFFFFFF);
    }
    fn text(&self, s: &str, f: &IDWriteTextFormat, r: D2D_RECT_F, c: u32) {
        let u: Vec<u16> = s.encode_utf16().collect();
        unsafe { self.t.DrawText(&u, f, &r, self.ink(c), D2D1_DRAW_TEXT_OPTIONS_CLIP, DWRITE_MEASURING_MODE_NATURAL) }
    }
}

fn fonts() -> Result<Fonts> {
    unsafe {
        let dw: IDWriteFactory = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED)?;
        let make = |size: f32, weight: i32, center: bool, middle: bool, wrap: bool| -> Result<IDWriteTextFormat> {
            let f = dw.CreateTextFormat(w!("Segoe UI"), None, DWRITE_FONT_WEIGHT(weight), DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, size, if crate::lang::tr() { w!("tr-TR") } else { w!("en-US") })?;
            if center { f.SetTextAlignment(DWRITE_TEXT_ALIGNMENT_CENTER)?; }
            if middle { f.SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER)?; }
            if !wrap {
                f.SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP)?;
                f.SetTrimming(&DWRITE_TRIMMING { granularity: DWRITE_TRIMMING_GRANULARITY_CHARACTER, delimiter: 0, delimiterCount: 0 }, &dw.CreateEllipsisTrimmingSign(&f)?)?;
            }
            Ok(f)
        };
        Ok(Fonts { heading: make(20.0, 600, false, false, false)?, title: make(23.0, 600, true, false, false)?, body: make(14.0, 400, false, false, false)?, strong: make(15.0, 600, false, false, false)?,
            small: make(12.5, 400, false, false, true)?, small_center: make(13.0, 400, true, false, true)?, button: make(13.5, 500, true, true, false)? })
    }
}

extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    unsafe {
        // App yalnızca paylaşımlı erişilir (Cell/RefCell); iç içe mesajlar güvenlidir.
        let app = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const App;
        if let Some(r) = app.as_ref().and_then(|a| a.message(msg, wp, lp)) { return r; }
        DefWindowProcW(hwnd, msg, wp, lp)
    }
}

pub fn run(system: bool, hidden: bool) {
    if let Err(e) = run_inner(system, hidden) {
        crate::tlog!("arayüz: {}", "interface: {}", e.message());
        unsafe { MessageBoxW(None, &HSTRING::from(crate::tf!("Geçit penceresi açılamadı.\n{}", "Couldn't open the Gate window.\n{}", e.message())), &HSTRING::from(crate::t!("Geçit", "Gate")), MB_ICONERROR); }
    }
}

fn run_inner(system: bool, hidden: bool) -> Result<()> {
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let inst: HINSTANCE = GetModuleHandleW(None)?.into();
        let load = |m: SYSTEM_METRICS_INDEX| LoadImageW(Some(inst), PCWSTR(1 as *const u16), IMAGE_ICON, GetSystemMetrics(m), GetSystemMetrics(m), LR_DEFAULTCOLOR).map(|h| HICON(h.0));
        let icon = load(SM_CXSMICON).or_else(|_| LoadIconW(None, IDI_APPLICATION))?;
        let big = load(SM_CXICON).unwrap_or(icon);
        RegisterClassExW(&WNDCLASSEXW { cbSize: size_of::<WNDCLASSEXW>() as u32, lpfnWndProc: Some(wndproc), hInstance: inst, hIcon: big, hIconSm: icon, hCursor: LoadCursorW(None, IDC_ARROW)?, lpszClassName: CLASS, ..Default::default() });
        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
        let hwnd = CreateWindowExW(Default::default(), CLASS, &HSTRING::from(crate::t!("Geçit", "Gate")), style, CW_USEDEFAULT, CW_USEDEFAULT, 100, 100, None, None, Some(inst), None)?;
        let dpi = GetDpiForWindow(hwnd);
        let mut r = RECT { left: 0, top: 0, right: (W * dpi as f32 / 96.0).round() as i32, bottom: (H * dpi as f32 / 96.0).round() as i32 };
        AdjustWindowRectExForDpi(&mut r, style, false, Default::default(), dpi)?;
        let (w, h) = (r.right - r.left, r.bottom - r.top);
        let mut area = RECT::default();
        SystemParametersInfoW(SPI_GETWORKAREA, 0, Some((&raw mut area).cast()), Default::default())?;
        SetWindowPos(hwnd, None, (area.left + area.right - w) / 2, ((area.top + area.bottom - h) / 2).max(area.top), w, h, SWP_NOZORDER | SWP_NOACTIVATE)?;
        let set = |a: DWMWINDOWATTRIBUTE, v: u32| { let _ = DwmSetWindowAttribute(hwnd, a, (&raw const v).cast(), 4); };
        set(DWMWA_USE_IMMERSIVE_DARK_MODE, 1);
        set(DWMWA_CAPTION_COLOR, colorref(BG).0);
        set(DWMWA_BORDER_COLOR, colorref(LINE).0);

        let edit = CreateWindowExW(Default::default(), w!("EDIT"), PCWSTR::null(), WS_CHILD | WS_VISIBLE | WINDOW_STYLE(ES_AUTOHSCROLL as u32), 0, 0, 10, 10, Some(hwnd), None, Some(inst), None)?;
        SendMessageW(edit, 0x1501 /* EM_SETCUEBANNER */, Some(WPARAM(1)), Some(LPARAM((if crate::lang::tr() { w!("ornek.com") } else { w!("example.com") }).0 as isize)));
        SendMessageW(edit, EM_LIMITTEXT, Some(WPARAM(250)), None);

        let link = Arc::new(Link { notice: Mutex::default(), newer: Mutex::default(), state: Mutex::new(State { phase: Phase::Off, error: None, discord: Health::Idle, roblox: Health::Idle }), test: Mutex::default(), shared: Mutex::default(), hwnd: AtomicIsize::new(hwnd.0 as isize), generation: AtomicU64::new(0) });
        let (tx, rx) = channel();
        let l2 = link.clone();
        let worker = std::thread::spawn(move || worker(rx, l2, system));
        let cfg_path = system.then(|| win::data_dir().join("ayarlar.txt"));
        let cfg = cfg_path.as_deref().map(Config::load).unwrap_or_default();
        let mut anim_on = BOOL(1);
        let _ = SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, Some((&raw mut anim_on).cast()), Default::default());
        let app = Box::new(App {
            hwnd, edit, dpi: Cell::new(dpi as f32), link, tx, worker: RefCell::new(Some(worker)), cfg: RefCell::new(cfg), cfg_path,
            page: Cell::new(Page::Gate), seg: Cell::new(0), found: RefCell::default(), events: RefCell::default(), other: Cell::new(None), polls: Cell::new(0),
            autostart: Cell::new(system && win::autostart_enabled()), note: RefCell::new(None), scroll: Cell::new(0.0),
            hover: Cell::new(None), focus: Cell::new(None), pressed: Cell::new(None), anim: Default::default(), last_tick: Cell::new(Instant::now()), spin: Cell::new(0.0), animate: anim_on.as_bool(),
            d2d: D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, None)?, target: RefCell::new(None), fonts: fonts()?,
            edit_brush: CreateSolidBrush(colorref(CARD)), edit_font: Cell::new(HFONT::default()), icon, tray_told: Cell::new(hidden), taskbar_created: RegisterWindowMessageW(w!("TaskbarCreated")),
        });
        for (a, g) in app.anim.iter().zip(app.goals()) { a.set(g); }
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, &*app as *const App as isize);
        // Yönetici olarak çalışırken Gezgin'in bu mesajları gönderebilmesi için.
        for m in [app.taskbar_created, WM_TRAY] { let _ = ChangeWindowMessageFilterEx(hwnd, m, MSGFLT_ALLOW, None); }
        app.relayout();
        app.tray(NIM_ADD, None);
        if hidden || app.cfg.borrow().enabled { app.power(); }
        if !hidden { app.show(); }

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            if msg.message == WM_KEYDOWN && (msg.hwnd == hwnd || msg.hwnd == edit) {
                if msg.wParam.0 == VK_TAB.0 as usize { app.tab(GetKeyState(VK_SHIFT.0 as i32) < 0); continue; }
                if msg.hwnd == edit && msg.wParam.0 == VK_RETURN.0 as usize { app.submit(); continue; }
            }
            if msg.message == WM_CHAR && msg.hwnd == edit && (msg.wParam.0 == 13 || msg.wParam.0 == 9) { continue; } // bip sesi çıkmasın
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        Ok(())
    }
}

/// İkinci kez açılınca çalışan pencereyi öne getirir.
pub fn show_existing() { tell_existing(WM_SHOW_ME) }
pub fn quit_existing() { tell_existing(WM_QUIT_ME) }
/// Çalışan kopya geçidi düzgünce kapatana kadar bekler (en çok 10 sn).
pub fn quit_existing_and_wait() {
    quit_existing();
    for _ in 0..100 {
        if unsafe { FindWindowW(CLASS, PCWSTR::null()) }.is_err() { break; }
        std::thread::sleep(Duration::from_millis(100));
    }
}
fn tell_existing(msg: u32) {
    unsafe { if let Ok(h) = FindWindowW(CLASS, PCWSTR::null()) { let _ = AllowSetForegroundWindow(ASFW_ANY); let _ = PostMessageW(Some(h), msg, WPARAM(0), LPARAM(0)); } }
}

/// Bekçi: ana program çöker ya da zorla kapatılırsa DNS kurallarını geri alır.
pub fn guard(pid: u32) {
    extern "system" fn proc(h: HWND, m: u32, w: WPARAM, l: LPARAM) -> LRESULT {
        if m == WM_ENDSESSION && w.0 != 0 { win::cleanup(); }
        unsafe { DefWindowProcW(h, m, w, l) }
    }
    unsafe {
        let Ok(parent) = OpenProcess(PROCESS_SYNCHRONIZE, false, pid) else { return win::cleanup() };
        let _ = SetProcessShutdownParameters(0x101, 0); // Windows kapanırken ana programdan sonra kapan
        if let Ok(inst) = GetModuleHandleW(None) {
            RegisterClassExW(&WNDCLASSEXW { cbSize: size_of::<WNDCLASSEXW>() as u32, lpfnWndProc: Some(proc), hInstance: inst.into(), lpszClassName: w!("GecitBekci"), ..Default::default() });
            let _ = CreateWindowExW(Default::default(), w!("GecitBekci"), PCWSTR::null(), WS_OVERLAPPED, 0, 0, 0, 0, None, None, Some(inst.into()), None);
        }
        loop {
            if MsgWaitForMultipleObjectsEx(Some(&[parent]), INFINITE, QS_ALLINPUT, MWMO_INPUTAVAILABLE) != WAIT_EVENT(WAIT_OBJECT_0.0 + 1) { break; }
            let mut m = MSG::default();
            while PeekMessageW(&mut m, None, 0, 0, PM_REMOVE).as_bool() { DispatchMessageW(&m); }
        }
        win::cleanup();
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn compares_versions_as_numbers() {
        assert!(super::is_newer("v1.10.0", "1.9.2"));
        for t in ["v1.1.0", "v1.0.9", "bozuk", ""] { assert!(!super::is_newer(t, "1.1.0"), "{t}"); }
    }
}
