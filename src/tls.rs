//! ClientHello çözümleme ve parçalama yöntemleri.

pub const HANDSHAKE: u8 = 0x16;
pub const ALERT: u8 = 0x15;

fn u16_at(b: &[u8], i: usize) -> Option<usize> { Some(((*b.get(i)? as usize) << 8) | *b.get(i + 1)? as usize) }

/// İlk TLS kaydının (5 bayt başlık dahil) toplam uzunluğu.
pub fn record_len(b: &[u8]) -> Option<usize> { (b.first() == Some(&HANDSHAKE)).then(|| u16_at(b, 3).map(|l| l + 5))? }

/// SNI'ın (tampondaki konumu, adı).
pub fn find_sni(b: &[u8]) -> Option<(usize, String)> {
    if *b.first()? != HANDSHAKE || *b.get(5)? != 1 { return None; }
    let mut p = 5 + 4 + 2 + 32;
    p += 1 + *b.get(p)? as usize; // oturum kimliği
    p += 2 + u16_at(b, p)?; // şifre takımları
    p += 1 + *b.get(p)? as usize; // sıkıştırma
    let end = p + 2 + u16_at(b, p)?;
    p += 2;
    while p + 4 <= end {
        let (kind, len) = (u16_at(b, p)?, u16_at(b, p + 2)?);
        p += 4;
        if kind == 0 {
            // liste uzunluğu(2) tür(1) ad uzunluğu(2) ad
            let n = u16_at(b, p + 3)?;
            let name = b.get(p + 5..p + 5 + n)?;
            let name = std::str::from_utf8(name).ok()?.to_ascii_lowercase();
            return (!name.is_empty()).then_some((p + 5, name));
        }
        p += len;
    }
    None
}

/// Düz HTTP isteğinde Host değerinin (konumu, adı).
pub fn find_http_host(b: &[u8]) -> Option<(usize, String)> {
    let mut pos = 0;
    for line in b.split_inclusive(|&c| c == b'\n') {
        if line.len() > 5 && line[..5].eq_ignore_ascii_case(b"host:") {
            let raw = &line[5..];
            let lead = raw.iter().take_while(|c| **c == b' ').count();
            let name = std::str::from_utf8(&raw[lead..]).ok()?.trim_end();
            let name = name.split(':').next()?.to_ascii_lowercase();
            return (!name.is_empty()).then_some((pos + 5 + lead, name));
        }
        pos += line.len();
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Strategy { Direct, RecordSplit, Record, Split, DisorderRecord, Disorder, Oob }

impl Strategy {
    /// Hızlıdan yavaşa.
    pub const DESYNC: [Strategy; 6] = [
        Strategy::RecordSplit, Strategy::Record, Strategy::Split,
        Strategy::DisorderRecord, Strategy::Disorder, Strategy::Oob,
    ];
    pub fn name(self) -> &'static str {
        match self {
            Strategy::Direct => "doğrudan",
            Strategy::RecordSplit => "kayıt+paket bölme",
            Strategy::Record => "kayıt bölme",
            Strategy::Split => "paket bölme",
            Strategy::DisorderRecord => "sırasız kayıt",
            Strategy::Disorder => "sırasız paket",
            Strategy::Oob => "acil bayt",
        }
    }
}

#[derive(PartialEq, Debug)]
pub enum Step {
    Send(Vec<u8>),
    /// TTL=1 ile gönderilir: DPI'a ulaşmadan ölür, Windows sonradan yeniden yollar.
    SendShortTtl(Vec<u8>),
    /// Son bayt TCP acil verisidir; sunucu onu akıştan atar.
    SendOob(Vec<u8>),
}

/// İlk TLS kaydını `at` konumundan iki geçerli kayda böler. İkinci kaydın başladığı yeri de verir.
fn split_record(b: &[u8], at: usize) -> Option<(Vec<u8>, usize)> {
    let end = record_len(b)?;
    if at <= 5 || at >= end || end > b.len() { return None; }
    let mut out = Vec::with_capacity(b.len() + 5);
    for part in [&b[5..at], &b[at..end]] {
        out.extend_from_slice(&b[..3]);
        out.extend_from_slice(&(part.len() as u16).to_be_bytes());
        out.extend_from_slice(part);
    }
    out.extend_from_slice(&b[end..]);
    Some((out, at))
}

pub fn plan(s: Strategy, data: &[u8], at: usize) -> Vec<Step> {
    if at == 0 || at >= data.len() || s == Strategy::Direct { return vec![Step::Send(data.to_vec())]; }
    let two = |d: &[u8], cut: usize| (d[..cut].to_vec(), d[cut..].to_vec());
    // Düz HTTP'de kayıt yoktur: kayıt yöntemleri paket bölmeye düşer.
    let rec = || split_record(data, at).unwrap_or_else(|| (data.to_vec(), at));
    match s {
        Strategy::Direct => unreachable!(),
        Strategy::Record => vec![Step::Send(rec().0)],
        Strategy::RecordSplit => { let (d, c) = rec(); let (a, b) = two(&d, c); vec![Step::Send(a), Step::Send(b)] }
        Strategy::Split => { let (a, b) = two(data, at); vec![Step::Send(a), Step::Send(b)] }
        Strategy::Disorder => { let (a, b) = two(data, at); vec![Step::SendShortTtl(a), Step::Send(b)] }
        Strategy::DisorderRecord => { let (d, c) = rec(); let (a, b) = two(&d, c); vec![Step::SendShortTtl(a), Step::Send(b)] }
        Strategy::Oob => { let (mut a, b) = two(data, at); a.push(b'a'); vec![Step::SendOob(a), Step::Send(b)] }
    }
}

/// Test için gerçek sunucuların yanıtladığı, küçük bir ClientHello.
pub fn hello(host: &str) -> Vec<u8> {
    use std::hash::{BuildHasher, Hasher};
    let random = || -> Vec<u8> { (0..4).flat_map(|_| std::hash::RandomState::new().build_hasher().finish().to_be_bytes()).collect() };
    let sized = |d: &[u8]| -> Vec<u8> { [&(d.len() as u16).to_be_bytes()[..], d].concat() };
    let mut name = vec![0];
    name.extend(sized(host.as_bytes()));
    let mut ext = Vec::new();
    let mut add = |kind: u16, data: &[u8]| { ext.extend(kind.to_be_bytes()); ext.extend(sized(data)); };
    add(0, &sized(&name));
    add(10, &sized(&[0, 29, 0, 23]));
    add(11, &[1, 0]);
    add(13, &sized(&[4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1, 8, 6, 6, 1]));
    add(43, &[4, 3, 4, 3, 3]);
    add(51, &sized(&[&[0, 29][..], &sized(&random())].concat()));
    let mut body = vec![3, 3];
    body.extend(random());
    body.push(32);
    body.extend(random());
    body.extend(sized(&[0x13, 1, 0x13, 2, 0xc0, 0x2b, 0xc0, 0x2f, 0xc0, 0x2c, 0xc0, 0x30]));
    body.extend([1, 0]);
    body.extend(sized(&ext));
    let mut hs = vec![1, 0];
    hs.extend(sized(&body));
    let mut rec = vec![HANDSHAKE, 3, 1];
    rec.extend(sized(&hs));
    rec
}

#[cfg(test)]
mod tests {
    use super::*;
    /// Sunucunun göreceği el sıkışma: kayıt başlıkları soyulmuş içerik.
    fn unwrap_records(mut b: &[u8]) -> Vec<u8> {
        let mut out = vec![];
        while let Some(l) = record_len(b) { out.extend(&b[5..l]); b = &b[l..]; }
        assert!(b.is_empty());
        out
    }
    #[test]
    fn finds_sni() {
        let h = hello("Gateway.Discord.gg");
        let (p, n) = find_sni(&h).unwrap();
        assert_eq!(n, "gateway.discord.gg");
        assert_eq!(&h[p..p + n.len()], b"Gateway.Discord.gg");
        for i in 0..h.len() { let _ = find_sni(&h[..i]); } // kesik veri çökertmemeli
        assert_eq!(find_sni(b"GET / HTTP/1.1"), None);
    }
    #[test]
    fn every_plan_preserves_the_handshake() {
        let h = hello("www.roblox.com");
        let at = find_sni(&h).unwrap().0 + 5;
        for s in Strategy::DESYNC.into_iter().chain([Strategy::Direct]) {
            let mut wire = vec![];
            let steps = plan(s, &h, at);
            for st in &steps {
                match st {
                    Step::Send(d) | Step::SendShortTtl(d) => wire.extend(d),
                    Step::SendOob(d) => wire.extend(&d[..d.len() - 1]),
                }
                let (Step::Send(d) | Step::SendShortTtl(d) | Step::SendOob(d)) = st;
                let whole = d.windows(10).any(|w| w == b"roblox.com");
                assert_eq!(whole, s == Strategy::Direct, "{s:?}");
            }
            assert_eq!(unwrap_records(&wire), &h[5..], "{s:?}");
        }
    }
    #[test]
    fn http_host() {
        let r = b"GET / HTTP/1.1\r\nHost: Discord.com:80\r\n\r\n";
        assert_eq!(find_http_host(r).unwrap(), (22, "discord.com".into()));
        let steps = plan(Strategy::RecordSplit, r, 25);
        assert_eq!(steps, vec![Step::Send(r[..25].to_vec()), Step::Send(r[25..].to_vec())]);
    }
}
