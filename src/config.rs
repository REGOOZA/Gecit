//! Ayarlar: %APPDATA%\Gecit\ayarlar.txt
use crate::domains::{Matcher, normalize};
use std::path::Path;

#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    pub discord: bool, pub roblox: bool, pub enabled: bool,
    /// Seçili siteler yerine tüm bilgisayar.
    pub everything: bool,
    pub provider: usize,
    pub extra: Vec<String>, pub exclude: Vec<String>,
}
impl Default for Config {
    fn default() -> Self { Self { discord: true, roblox: true, enabled: false, everything: false, provider: 0, extra: vec![], exclude: vec![] } }
}

impl Config {
    pub fn parse(text: &str) -> Self {
        let mut c = Self::default();
        let add = |l: &mut Vec<String>, v: &str| if let Some(d) = normalize(v) && !l.contains(&d) { l.push(d) };
        for (k, v) in text.lines().filter_map(|l| l.split_once('=')) {
            let v = v.trim();
            match k.trim() {
                "discord" => c.discord = v != "0",
                "roblox" => c.roblox = v != "0",
                "acik" => c.enabled = v == "1",
                "tum_bilgisayar" => c.everything = v == "1",
                "dns" => c.provider = v.parse().unwrap_or(0) % crate::doh::PROVIDERS.len(),
                "site" => add(&mut c.extra, v),
                "haric" => add(&mut c.exclude, v),
                _ => {}
            }
        }
        c
    }
    pub fn render(&self) -> String {
        let mut s = format!("discord={}\nroblox={}\nacik={}\ntum_bilgisayar={}\ndns={}\n", self.discord as u8, self.roblox as u8, self.enabled as u8, self.everything as u8, self.provider);
        for d in &self.extra { s += &format!("site={d}\n"); }
        for d in &self.exclude { s += &format!("haric={d}\n"); }
        s
    }
    pub fn load(p: &Path) -> Self { Self::parse(&std::fs::read_to_string(p).unwrap_or_default()) }
    pub fn save(&self, p: &Path) { if let Err(e) = std::fs::write(p, self.render()) { crate::tlog!("ayarlar kaydedilemedi: {e}", "couldn't save settings: {e}"); } }
    pub fn matcher(&self) -> Matcher { Matcher::new(self.discord, self.roblox, &self.extra).with(self.everything, &self.exclude) }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn round_trip() {
        let c = Config { discord: false, enabled: true, everything: true, provider: 1, extra: vec!["ornek.com".into()], exclude: vec!["banka.com.tr".into()], ..Default::default() };
        assert_eq!(Config::parse(&c.render()), c);
        assert_eq!(Config::parse("bozuk\nsite=!!\ndns=x\n"), Config::default());
    }
}
