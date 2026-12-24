//! Basit günlük: %APPDATA%\Gecit\gunluk.txt (her açılışta sıfırlanır, 1 MB sınırı).
use std::io::Write;
use std::sync::Mutex;
use std::time::Instant;

struct Sink { file: Option<std::fs::File>, start: Instant, written: usize, echo: bool }
static SINK: Mutex<Option<Sink>> = Mutex::new(None);

pub fn init(path: Option<std::path::PathBuf>, echo: bool) {
    let file = path.and_then(|p| std::fs::File::create(p).ok());
    *SINK.lock().unwrap() = Some(Sink { file, start: Instant::now(), written: 0, echo });
}

pub fn write(msg: &str) {
    let mut g = SINK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(s) = g.as_mut() else { return };
    let line = format!("[{:>9.3}] {msg}\r\n", s.start.elapsed().as_secs_f32());
    if s.echo { eprint!("{line}"); }
    if s.written < 1_000_000 {
        s.written += line.len();
        if let Some(f) = s.file.as_mut() { let _ = f.write_all(line.as_bytes()); }
    }
}

#[macro_export]
macro_rules! log { ($($a:tt)*) => { $crate::log::write(&format!($($a)*)) } }
