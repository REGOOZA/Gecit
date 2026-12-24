//! Hangi alan adlarının geçitten geçeceği.

pub const DISCORD: &[&str] = &[
    "discord.com", "discord.gg", "discord.media", "discordapp.com", "discordapp.net",
    "discordcdn.com", "discord.dev", "discord.new", "discord.gift", "discord.gifts",
    "discord.co", "discord.app", "discordstatus.com", "discordactivities.com",
    "discordsays.com", "discordsez.com", "discordmerch.com", "discordpartygames.com", "dis.gd",
];
pub const ROBLOX: &[&str] = &[
    "roblox.com", "rbxcdn.com", "rbx.com", "ro.blox.com", "robloxlabs.com", "robloxdev.com",
];
/// Çoğu sağlayıcıda engelli olmayan CDN'ler: önce hiç dokunmadan denenir.
const DIRECT_FIRST: &[&str] = &["rbxcdn.com", "discordapp.net"];

fn under(host: &str, suffix: &str) -> bool {
    host.strip_suffix(suffix).is_some_and(|r| r.is_empty() || r.ends_with('.'))
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Route {
    /// Geçitten geçer.
    Gate,
    /// Kullanıcı istemedi ya da yerel ağ adı: Windows'un kendi DNS'ine bırakılır.
    Leave,
    /// "Tüm bilgisayar" modunda engelli olup olmadığına bakılır.
    Detect,
}

#[derive(Clone, Default)]
pub struct Matcher { list: Vec<String>, exclude: Vec<String>, everything: bool }

impl Matcher {
    pub fn new(discord: bool, roblox: bool, extra: &[String]) -> Self {
        let mut list: Vec<String> = Vec::new();
        if discord { list.extend(DISCORD.iter().map(|s| s.to_string())); }
        if roblox { list.extend(ROBLOX.iter().map(|s| s.to_string())); }
        list.extend(extra.iter().cloned());
        list.sort();
        list.dedup();
        Self { list, exclude: vec![], everything: false }
    }
    pub fn with(mut self, everything: bool, exclude: &[String]) -> Self { self.everything = everything; self.exclude = exclude.to_vec(); self }
    pub fn everything(&self) -> bool { self.everything }
    pub fn route(&self, host: &str) -> Route {
        if self.exclude.iter().any(|d| under(host, d)) { return Route::Leave; }
        if self.list.iter().any(|d| under(host, d)) { return Route::Gate; }
        if !self.everything || is_local(host) { Route::Leave } else { Route::Detect }
    }
    pub fn matches(&self, host: &str) -> bool { self.route(host) == Route::Gate }
    /// DNS kuralına yazılacak adlar; "." bütün adlar demektir.
    pub fn rule_names(&self) -> Vec<String> {
        if self.everything { return vec![".".into()]; }
        self.list.iter().flat_map(|d| [d.clone(), format!(".{d}")]).collect()
    }
    pub fn len(&self) -> usize { self.list.len() }
    pub fn is_empty(&self) -> bool { self.list.is_empty() }
}

/// Modem, yazıcı, ev ağı gibi internette karşılığı olmayan adlar.
fn is_local(host: &str) -> bool {
    !host.contains('.') || ["local", "lan", "home", "internal", "localdomain", "arpa", "localhost", "home.arpa", "corp"].iter().any(|s| under(host, s))
}

pub fn direct_first(host: &str) -> bool { DIRECT_FIRST.iter().any(|d| under(host, d)) }
/// Ses sunucusu bağlantıları 443 dışındaki Cloudflare portlarını da kullanır.
pub fn wants_alt_ports(host: &str) -> bool { under(host, "discord.media") || under(host, "discord.gg") }

/// Kullanıcının yazdığını (tam adres de olabilir) alan adına çevirir.
pub fn normalize(input: &str) -> Option<String> {
    let s = input.trim().to_lowercase();
    let s = s.split_once("://").map_or(s.as_str(), |x| x.1);
    let s = s.split(['/', '?', '#']).next()?;
    let s = s.rsplit('@').next()?.split(':').next()?;
    let s = s.trim_start_matches("*.").trim_matches('.');
    let s = s.strip_prefix("www.").unwrap_or(s);
    let labels: Vec<&str> = s.split('.').collect();
    let label_ok = |l: &&str| {
        !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    let tld_ok = labels.last().is_some_and(|t| t.len() >= 2 && !t.bytes().all(|b| b.is_ascii_digit()));
    // "com.tr" gibi bir üst uzantı bütün siteleri kapsardı.
    let bare_suffix = labels.len() == 2 && labels[1].len() == 2 && GENERIC_SLD.contains(&labels[0]);
    (labels.len() >= 2 && s.len() <= 200 && labels.iter().all(label_ok) && tld_ok && !bare_suffix)
        .then(|| s.to_string())
}

const GENERIC_SLD: &[&str] = &["com", "net", "org", "gov", "edu", "co", "gen", "bel", "web", "k12", "ac"];

/// Alt adlar atılınca kalan site adı ("a.b.ornek.com.tr" -> "ornek.com.tr").
pub fn site(host: &str) -> &str {
    let labels: Vec<&str> = host.split('.').collect();
    let n = labels.len();
    let mut idx = n.saturating_sub(2);
    if n >= 3 && labels[n - 1].len() == 2 && GENERIC_SLD.contains(&labels[n - 2]) { idx = n - 3; }
    &host[labels[..idx].iter().map(|l| l.len() + 1).sum()..]
}

/// SNI içinde kesilecek yer: asıl alan adının ortası ("disc|ord.com").
pub fn split_offset(host: &str) -> usize {
    let s = site(host);
    (host.len() - s.len() + s.split('.').next().map_or(0, str::len) / 2).max(1)
}


#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn matching_is_label_aware() {
        let m = Matcher::new(true, true, &["ornek.com.tr".into()]);
        for h in ["discord.com", "gateway.discord.gg", "tr.rbxcdn.com", "a.ornek.com.tr"] { assert!(m.matches(h), "{h}"); }
        for h in ["notdiscord.com", "discord.com.evil.net", "google.com", "com.tr"] { assert!(!m.matches(h), "{h}"); }
        assert!(!Matcher::new(false, true, &[]).matches("discord.com"));
    }
    #[test]
    fn whole_computer_scope() {
        let m = Matcher::new(true, false, &["iki.com".into()]).with(true, &["banka.com.tr".into(), "x.discord.com".into()]);
        assert_eq!(m.route("discord.com"), Route::Gate);
        assert_eq!(m.route("wikipedia.org"), Route::Detect);
        for h in ["www.banka.com.tr", "x.discord.com", "modem", "yazici.local", "1.0.0.127.in-addr.arpa"] { assert_eq!(m.route(h), Route::Leave, "{h}"); }
        assert_eq!(m.rule_names(), ["."]);
        let m = m.with(false, &[]);
        assert_eq!(m.route("wikipedia.org"), Route::Leave);
        assert!(m.rule_names().contains(&".iki.com".to_string()));
    }
    #[test]
    fn normalizes_user_input() {
        assert_eq!(normalize(" https://www.Ornek.com/a?b=c ").as_deref(), Some("ornek.com"));
        assert_eq!(normalize("*.site.net:443").as_deref(), Some("site.net"));
        assert_eq!(normalize("site.com.tr").as_deref(), Some("site.com.tr"));
        for bad in ["", "ornek", "com.tr", "a b.com", "1.2.3.4", "-x.com", "çay.com"] { assert_eq!(normalize(bad), None, "{bad}"); }
    }
    #[test]
    fn finds_site_name() {
        for (h, s) in [("a.b.ornek.com.tr", "ornek.com.tr"), ("www.ornek.com", "ornek.com"), ("ornek.com", "ornek.com"), ("yerel", "yerel")] { assert_eq!(site(h), s); }
    }
    #[test]
    fn splits_inside_registered_name() {
        let cut = |h: &str| { let o = split_offset(h); format!("{}|{}", &h[..o], &h[o..]) };
        assert_eq!(cut("discord.com"), "dis|cord.com");
        assert_eq!(cut("assetdelivery.roblox.com"), "assetdelivery.rob|lox.com");
        assert_eq!(cut("www.ornek.com.tr"), "www.or|nek.com.tr");
        assert_eq!(cut("t.co"), "|t.co".replace("|t", "t|"));
    }
}
