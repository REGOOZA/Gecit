//! Arayüz dili: Windows Türkçeyse Türkçe "Geçit", değilse İngilizce "Gate".
use std::sync::OnceLock;
use windows::Win32::Globalization::GetUserDefaultUILanguage;

/// `GECIT_DIL=en` ya da `GECIT_DIL=tr` denemek için Windows dilinin önüne geçer.
pub fn tr() -> bool {
    static TR: OnceLock<bool> = OnceLock::new();
    *TR.get_or_init(|| choose(std::env::var("GECIT_DIL").ok().as_deref(), unsafe { GetUserDefaultUILanguage() }))
}
fn choose(forced: Option<&str>, langid: u16) -> bool {
    match forced { Some("tr") => true, Some("en") => false, _ => langid & 0x3ff == 0x1f } // LANG_TURKISH
}
pub fn pick<'a>(tr_text: &'a str, en_text: &'a str) -> &'a str { if tr() { tr_text } else { en_text } }

/// İki dilde sabit yazı.
#[macro_export]
macro_rules! t { ($tr:literal, $en:literal) => { $crate::lang::pick($tr, $en) } }
/// İki dilde `format!`.
#[macro_export]
macro_rules! tf { ($tr:literal, $en:literal $(, $($a:tt)*)?) => { if $crate::lang::tr() { format!($tr $(, $($a)*)?) } else { format!($en $(, $($a)*)?) } } }
/// İki dilde günlük satırı.
#[macro_export]
macro_rules! tlog { ($($a:tt)*) => { $crate::log::write(&$crate::tf!($($a)*)) } }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn follows_windows_language() {
        assert!(choose(None, 0x041f)); // Türkçe
        for other in [0x0409, 0x0809, 0x0407, 0x0419] { assert!(!choose(None, other)); }
        assert!(!choose(Some("en"), 0x041f));
        assert!(choose(Some("tr"), 0x0409));
    }
}
