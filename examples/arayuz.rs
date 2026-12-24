//! Arayüzü yönetici izni olmadan ve Windows ayarlarına dokunmadan açar.
fn main() { gecit::log::init(None, true); gecit::ui::run(false, std::env::args().any(|a| a == "gizli")); }
