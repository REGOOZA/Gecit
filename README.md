# Geçit

Discord, Roblox ve Türkiye'de engelli diğer siteleri açan küçük Windows uygulaması. Sürücü kurmaz, reklam içermez, tek dosyadır.

**[⬇ Geçit'i indir (Gecit.exe)](https://github.com/REGOOZA/Gecit/releases/latest/download/Gecit.exe)**

<img src="docs/gecit.png" width="300" alt="Geçit ana ekranı: açık, Discord ve Roblox çalışıyor">

## Kurulum
1. Yukarıdan `Gecit.exe` dosyasını indir ve aç.
2. Uygulama imzalı olmadığı için Windows "Bilgisayarınızı korudu" diyebilir. **Ek bilgi → Yine de çalıştır**'a bas.
3. Windows izin sorusuna **Evet**, kurulum sorusuna da **Evet** de.
4. Büyük düğmeye bas.

Sonraki açılışlarda Başlat menüsünde **Geçit** diye arat. Kaldırmak için Ayarlar → Uygulamalar → Geçit.

Windows 10 ve 11 (64 bit) içindir. Windows 11'de denendi.

## Sayfalar
| Sayfa | Ne yapar |
|---|---|
| Geçit | Açma/kapama. **Seçili siteler** ya da **Tüm bilgisayar** (engelli siteleri kendisi bulur) |
| Siteler | Site ekleme, "Dokunma" listesi, otomatik bulunanlar |
| Test | Bir site engelli mi, geçit açabiliyor mu; internet gecikmesi ölçümü |
| Ayarlar | Windows ile başlatma, şifreli DNS seçimi, Onar, günlük |

Pencereyi kapatınca saatin yanında çalışmaya devam eder; çıkmak için simgeye sağ tıkla.

## Nasıl çalışır
- Windows'un alan adı kuralı (NRPT) ile yalnızca gereken DNS sorguları uygulamaya gelir. Adresler Cloudflare ya da Google'ın şifreli DNS'i ile sorulur.
- Engelli sitelerin bağlantısı bilgisayarın içindeki geçitten geçer. Yalnızca ilk paket (ClientHello) bölünür, gerisi aynen akar. Şifreli içerik açılmaz.
- Engelsiz siteler doğrudan bağlanır.
- Bir yöntem işe yaramazsa uygulama fark etmeden sıradaki denenir.
- Kurallar geçicidir: kapatınca, çökünce ya da bilgisayar yeniden başlayınca silinir.

"Tüm bilgisayar" modunda bir sitenin engelli olup olmadığını anlamak için site adı operatörünün DNS'ine de sorulur.

## Sınırları
- VPN değildir, IP adresini gizlemez.
- UDP'ye (oyun trafiği, Discord sesi) dokunmaz.
- Tarayıcıda elle özel bir "Güvenli DNS" seçiliyse o tarayıcı geçidi atlar; ayarı varsayılana al.
- Bir site sorun çıkarırsa Siteler → Dokunma listesine ekle.

## Kaynaktan derleme
Rust 1.88+ ve Windows SDK gerekir: `cargo build --release` → `target\release\Gecit.exe`. Testler: `cargo test`.

Komutlar: `--kur`, `--kaldir`, `--tepsi` (gizli başlat), `--kapat`, `--temizle` (kalan ağ ayarlarını sil).

Yayımlanan `Gecit.exe`, [GitHub Actions](.github/workflows/yayimla.yml) tarafından bu kaynak koddan derlenir; SHA-256 özeti sürüm sayfasındadır.
