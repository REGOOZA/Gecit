# Gate

[Türkçe](README.md) | **English**

A small Windows app that opens Discord, Roblox and other sites blocked in Türkiye. No driver, no ads, a single file.

**[⬇ Download Gate (Gate.exe)](https://github.com/REGOOZA/Gecit/releases/latest/download/Gate.exe)**

<img src="docs/gate.png" width="300" alt="Gate main screen: on, Discord and Roblox working">

The app follows your Windows display language: it is **Geçit** in Turkish, and **Gate** in every other language. `Gate.exe` and `Gecit.exe` are the same file.

## Install
1. Download `Gate.exe` above and open it.
2. The app isn't signed, so Windows may say "Windows protected your PC". Choose **More info → Run anyway**.
3. Answer **Yes** to the Windows permission prompt and **Yes** to the install question.
4. Press the big button.

After that, search for **Gate** in the Start menu.

To keep it always on, go to Settings → **Keep running 24/7 → Install**: it starts with Windows and comes back within a minute if it closes. **Remove** in the same place undoes this.

To delete the app, use **Uninstall Gate** on the Settings page.

If you use ByeDPI, SplitWire, GoodbyeDPI or Zapret, close it first; with both running you can't tell which one is doing the work.

For Windows 10 and 11 (64-bit). Tested on Windows 11.

## Pages
| Page | What it does |
|---|---|
| Gate | On/off. **Selected sites** or **Whole computer** (finds blocked sites by itself) |
| Sites | Add sites, the "Bypass" list, sites found automatically |
| Activity | Recent addresses through Gate and their results |
| Test | Is a site blocked, and can Gate open it in browsers and apps; latency measurement |
| Settings | 24/7 mode, encrypted DNS choice, Repair, log, update check, uninstall |

Closing the window keeps it running next to the clock; right-click the icon to exit.

## How it works
- A Windows name rule (NRPT) sends only the needed DNS queries to the app. Addresses are looked up over Cloudflare's or Google's encrypted DNS.
- Connections to blocked sites pass through a gate inside your computer. Only the first message (ClientHello) is sent in a form the blocking device can't read; the rest flows unchanged. Encrypted content is never opened.
- Sites that aren't blocked connect directly.
- If one method fails, the next is tried. The one that works is remembered separately for browsers and for older (TLS 1.2) app connections.
- When the network changes or the computer wakes up, connections are renewed; settings that were removed are written again.
- The rules are temporary: they are removed when you turn Gate off, if it crashes, or when the computer restarts. In case of a sudden shutdown, a small task looks for leftovers at every sign-in.

In "Whole computer" mode, to find out whether a site is blocked, its name is also asked to your ISP's DNS and one test connection is made to the site. This can add a wait, usually under 0.35 seconds, the first time you open a site; later visits don't wait.

Blocked sites that were found are kept in `%APPDATA%\Gecit\bulunan.txt`. The log (`gunluk.txt`) contains the addresses that went through Gate and is reset at every start. Neither leaves your computer.

## Limits
- It is not a VPN and doesn't hide your IP address.
- It doesn't touch UDP (game traffic, Discord voice).
- If a custom "Secure DNS" is set by hand in a browser, that browser skips Gate; set it back to the default.
- If a site has problems, add it to Sites → Bypass.

## Building from source
Requires Rust 1.88+ and the Windows SDK: `cargo build --release` → `target\release\Gecit.exe`. Tests: `cargo test`.

Commands: `--kur` (install), `--kaldir` (uninstall), `--tepsi` (start hidden), `--kapat` (quit), `--temizle` (remove leftover network settings). Set `GECIT_DIL=en` or `GECIT_DIL=tr` to try the other language.

The published files are built from this source by [GitHub Actions](.github/workflows/yayimla.yml); their SHA-256 hashes are on the release page.
