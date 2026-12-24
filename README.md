# Geçit

**Türkçe** | [English](README.en.md)

Discord, Roblox ve Türkiye'de engelli diğer siteleri açan küçük Windows uygulaması. Sürücü kurmaz, reklam içermez, tek dosyadır.

**[⬇ Geçit'i indir (Gecit.exe)](https://github.com/REGOOZA/Gecit/releases/latest/download/Gecit.exe)**

<img src="docs/gecit.png" width="300" alt="Geçit ana ekranı: açık, Discord ve Roblox çalışıyor">

Uygulama Windows'un diline uyar: Türkçede **Geçit**, diğer dillerde **Gate** adıyla İngilizce açılır.

## Kurulum
1. Yukarıdan `Gecit.exe` dosyasını indir ve aç.
2. Uygulama imzalı olmadığı için Windows "Bilgisayarınızı korudu" diyebilir. **Ek bilgi → Yine de çalıştır**'a bas.
3. Windows izin sorusuna **Evet**, kurulum sorusuna da **Evet** de.
4. Büyük düğmeye bas.

Sonraki açılışlarda Başlat menüsünde **Geçit** diye arat. Hep açık kalsın istiyorsan uygulamada Ayarlar → **7/24 açık kalsın → Kur**'a bas: Windows ile başlar, kapanırsa bir dakika içinde geri açılır. Aynı yerdeki **Kaldır** bunu geri alır.

Programı silmek için Ayarlar sayfasındaki **Geçit'i kaldır** düğmesini kullan.

ByeDPI, SplitWire, GoodbyeDPI ya da Zapret kullanıyorsan önce onu kapat; ikisi birlikte açıkken hangisinin çalıştığı anlaşılmaz.

Windows 10 ve 11 (64 bit) içindir. Windows 11'de denendi.

## Sayfalar
| Sayfa | Ne yapar |
|---|---|
| Geçit | Açma/kapama. **Seçili siteler** ya da **Tüm bilgisayar** (engelli siteleri kendisi bulur) |
| Siteler | Site ekleme, "Dokunma" listesi, otomatik bulunanlar |
| Etkinlik | Geçitten geçen son adresler ve sonuçları |
| Test | Bir site engelli mi, geçit tarayıcıda ve uygulamalarda açabiliyor mu; internet gecikmesi ölçümü |
| Ayarlar | 7/24 çalışma, şifreli DNS seçimi, Onar, günlük, güncelleme denetimi, kaldırma |

Pencereyi kapatınca saatin yanında çalışmaya devam eder; çıkmak için simgeye sağ tıkla.

## Nasıl çalışır
- Windows'un alan adı kuralı (NRPT) ile yalnızca gereken DNS sorguları uygulamaya gelir. Adresler Cloudflare ya da Google'ın şifreli DNS'i ile sorulur.
- Engelli sitelerin bağlantısı bilgisayarın içindeki geçitten geçer. Yalnızca ilk mesaj (ClientHello) engelleyen cihazın okuyamayacağı biçimde gönderilir, gerisi aynen akar. Şifreli içerik açılmaz.
- Engelsiz siteler doğrudan bağlanır.
- Bir yöntem işe yaramazsa sıradaki denenir. İşe yarayan, tarayıcı ve eski tür (TLS 1.2) uygulama bağlantıları için ayrı hatırlanır.
- Ağ değişince ya da bilgisayar uyanınca bağlantılar yenilenir; silinen ayarlar yeniden yazılır.
- Kurallar geçicidir: kapatınca, çökünce ya da bilgisayar yeniden başlayınca silinir. Ani kapanmaya karşı küçük bir görev her oturum açılışında kalıntı arar.

"Tüm bilgisayar" modunda bir sitenin engelli olup olmadığını anlamak için site adı operatörünün DNS'ine de sorulur ve siteye bir deneme bağlantısı yapılır. Bu, bir siteyi ilk açışında çoğunlukla 0,35 saniyeden kısa bir bekleme ekleyebilir; sonraki açılışlarda beklenmez.

Bulunan engelli siteler `%APPDATA%\Gecit\bulunan.txt` dosyasında saklanır. Günlük (`gunluk.txt`) geçitten geçen adresleri içerir ve her açılışta sıfırlanır. İkisi de bilgisayarından çıkmaz.

## Sınırları
- VPN değildir, IP adresini gizlemez.
- UDP'ye (oyun trafiği, Discord sesi) dokunmaz.
- Tarayıcıda elle özel bir "Güvenli DNS" seçiliyse o tarayıcı geçidi atlar; ayarı varsayılana al.
- Bir site sorun çıkarırsa Siteler → Dokunma listesine ekle.

## Kaynaktan derleme
Rust 1.88+ ve Windows SDK gerekir: `cargo build --release` → `target\release\Gecit.exe`. Testler: `cargo test`.

Komutlar: `--kur`, `--kaldir`, `--tepsi` (gizli başlat), `--kapat`, `--temizle` (kalan ağ ayarlarını sil). Öteki dili denemek için `GECIT_DIL=en` ya da `GECIT_DIL=tr` ortam değişkenini ver.

Yayımlanan `Gecit.exe`, [GitHub Actions](.github/workflows/yayimla.yml) tarafından bu kaynak koddan derlenir; SHA-256 özeti sürüm sayfasındadır.
