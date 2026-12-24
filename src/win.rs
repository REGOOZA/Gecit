//! Windows ayarları: alan adına özel DNS kuralı (NRPT), yerel adresler, otomatik başlatma.
use std::net::Ipv4Addr;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use windows::Win32::Foundation::{ERROR_OBJECT_ALREADY_EXISTS, ERROR_SUCCESS, HMODULE, WIN32_ERROR};
use windows::Win32::NetworkManagement::IpHelper::*;
use windows::Win32::Networking::WinSock::{AF_INET, IpDadStatePreferred};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::Registry::*;
use windows::Win32::System::Services::*;
use windows::core::{HSTRING, PCSTR, PCWSTR, PWSTR, Result, s, w};

const NRPT_LOCAL: PCWSTR = w!(r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig");
const NRPT_POLICY: PCWSTR = w!(r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig");
const RULE_PREFIX: &str = "Gecit-";

struct Key(HKEY);
impl Drop for Key { fn drop(&mut self) { unsafe { let _ = RegCloseKey(self.0); } } }

fn open(path: PCWSTR) -> Option<Key> {
    let mut k = HKEY::default();
    (unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, None, KEY_READ | KEY_WRITE, &mut k) } == ERROR_SUCCESS).then_some(Key(k))
}
fn create(parent: HKEY, path: PCWSTR, opt: REG_OPEN_CREATE_OPTIONS) -> Result<Key> {
    let mut k = HKEY::default();
    unsafe { RegCreateKeyExW(parent, path, None, PCWSTR::null(), opt, KEY_READ | KEY_WRITE, None, &mut k, None).ok()? };
    Ok(Key(k))
}
fn subkeys(k: &Key) -> Vec<String> {
    let mut out = vec![];
    for i in 0.. {
        let (mut buf, mut len) = ([0u16; 256], 256u32);
        if unsafe { RegEnumKeyExW(k.0, i, Some(PWSTR(buf.as_mut_ptr())), &mut len, None, None, None, None) } != ERROR_SUCCESS { break; }
        out.push(String::from_utf16_lossy(&buf[..len as usize]));
    }
    out
}
fn wide(s: &str) -> Vec<u8> { s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect() }

/// Yalnızca verilen alan adlarının DNS sorgularını `server`e yönlendirir.
/// Kurallar geçici (volatile) anahtardır: bilgisayar yeniden başlayınca kendiliğinden silinir.
pub fn set_dns_rules(names: &[String], server: Ipv4Addr) -> Result<()> {
    clear_rules();
    // Grup ilkesi kuralı varsa Windows yerel kuralları yok sayar; o zaman oraya yazılır.
    let parent = match open(NRPT_POLICY).filter(|k| !subkeys(k).is_empty()) {
        Some(k) => k,
        None => create(HKEY_LOCAL_MACHINE, NRPT_LOCAL, REG_OPTION_NON_VOLATILE)?,
    };
    // Kural başına en çok 50 ad.
    for (i, chunk) in names.chunks(50).enumerate() {
        let k = create(parent.0, PCWSTR(HSTRING::from(format!("{RULE_PREFIX}{i}")).as_ptr()), REG_OPTION_VOLATILE)?;
        let mut value: Vec<u8> = chunk.iter().flat_map(|d| wide(d)).collect();
        value.extend([0, 0]);
        unsafe {
            RegSetValueExW(k.0, w!("Version"), None, REG_DWORD, Some(&2u32.to_le_bytes())).ok()?;
            RegSetValueExW(k.0, w!("ConfigOptions"), None, REG_DWORD, Some(&8u32.to_le_bytes())).ok()?;
            RegSetValueExW(k.0, w!("Name"), None, REG_MULTI_SZ, Some(&value)).ok()?;
            RegSetValueExW(k.0, w!("GenericDNSServers"), None, REG_SZ, Some(&wide(&server.to_string()))).ok()?;
            RegSetValueExW(k.0, w!("Comment"), None, REG_SZ, Some(&wide("Gecit"))).ok()?;
        }
    }
    refresh_dns();
    Ok(())
}

/// Kural yerinde ve etkin mi? Sonradan grup ilkesi (ör. bir VPN) eklenirse yerel kurallar yok sayılır.
pub fn dns_rules_ok() -> bool {
    let ours = |k: &Key| subkeys(k).iter().any(|n| n.starts_with(RULE_PREFIX));
    match open(NRPT_POLICY).filter(|k| !subkeys(k).is_empty()) { Some(k) => ours(&k), None => open(NRPT_LOCAL).is_some_and(|k| ours(&k)) }
}

fn clear_rules() -> bool {
    let mut any = false;
    for k in [NRPT_LOCAL, NRPT_POLICY].into_iter().filter_map(open) {
        for name in subkeys(&k).into_iter().filter(|n| n.starts_with(RULE_PREFIX)) {
            any = true;
            unsafe { let _ = RegDeleteTreeW(k.0, &HSTRING::from(name)); }
        }
    }
    any
}
pub fn remove_dns_rules() { if clear_rules() { refresh_dns(); } }

/// DNS istemcisine kuralları yeniden okutur ve önbelleği boşaltır.
pub fn refresh_dns() {
    unsafe {
        if let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) {
            if let Ok(svc) = OpenServiceW(scm, w!("Dnscache"), SERVICE_PAUSE_CONTINUE) {
                let mut st = SERVICE_STATUS::default();
                if let Err(e) = ControlService(svc, SERVICE_CONTROL_PARAMCHANGE, &mut st) { crate::tlog!("DNS istemcisi uyarılamadı: {}", "couldn't notify the DNS client: {}", e.message()); }
                let _ = CloseServiceHandle(svc);
            }
            let _ = CloseServiceHandle(scm);
        }
        if let Ok(lib) = LoadLibraryW(w!("dnsapi.dll")) && let Some(f) = proc(lib, s!("DnsFlushResolverCache")) { f(); }
    }
}
unsafe fn proc(lib: HMODULE, name: PCSTR) -> Option<unsafe extern "system" fn() -> isize> { unsafe { GetProcAddress(lib, name) } }

fn row(ip: Ipv4Addr) -> MIB_UNICASTIPADDRESS_ROW {
    let mut r = MIB_UNICASTIPADDRESS_ROW::default();
    unsafe { InitializeUnicastIpAddressEntry(&mut r) };
    r.Address.Ipv4.sin_family = AF_INET;
    r.Address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
    r.InterfaceIndex = 1; // Windows'ta geri döngü arabirimi hep 1'dir
    r.OnLinkPrefixLength = 32;
    r.SkipAsSource = true;
    r.DadState = IpDadStatePreferred;
    r
}
/// Bu yolla eklenen adresler kalıcı değildir, yeniden başlatınca kaybolur.
pub fn add_addresses(ips: &[Ipv4Addr]) -> Result<()> {
    for ip in ips {
        let e: WIN32_ERROR = unsafe { CreateUnicastIpAddressEntry(&row(*ip)) };
        if e != ERROR_OBJECT_ALREADY_EXISTS { e.ok()?; }
    }
    Ok(())
}
pub fn remove_addresses(ips: &[Ipv4Addr]) { for ip in ips { unsafe { let _ = DeleteUnicastIpAddressEntry(&row(*ip)); } } }

/// Program çöktüyse geride kalan her şeyi siler.
pub fn cleanup() {
    remove_dns_rules();
    remove_addresses(&(1..=254).map(|i| Ipv4Addr::new(192, 0, 2, i)).collect::<Vec<_>>());
}

pub fn data_dir() -> PathBuf {
    let d = PathBuf::from(std::env::var_os("APPDATA").unwrap_or_default()).join("Gecit");
    let _ = std::fs::create_dir_all(&d);
    d
}

const NO_WINDOW: u32 = 0x0800_0000;
const TASK: &str = "Gecit";
fn schtasks(args: &[&str]) -> bool {
    std::process::Command::new("schtasks").args(args).creation_flags(NO_WINDOW).output().is_ok_and(|o| o.status.success())
}
pub fn autostart_enabled() -> bool { schtasks(&["/Query", "/TN", TASK]) }
/// Güncelleme sırasında eski kopya geri açılmasın.
pub fn pause_autostart() { schtasks(&["/Change", "/TN", TASK, "/DISABLE"]); }
/// 7/24 görevi: oturum açılınca yönetici onayı sormadan başlar, kapanırsa bir dakika içinde yeniden açılır.
pub fn set_autostart(on: bool) -> std::result::Result<(), String> {
    if !on { return if schtasks(&["/Delete", "/TN", TASK, "/F"]) { Ok(()) } else { Err(crate::t!("7/24 çalışma kaldırılamadı", "Couldn't remove 24/7 mode").into()) }; }
    set_autostart_for(&std::env::current_exe().map_err(|e| e.to_string())?)
}
pub fn set_autostart_for(exe: &std::path::Path) -> std::result::Result<(), String> {
    let esc = |s: String| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let exe = esc(exe.display().to_string());
    let var = |k| std::env::var(k).unwrap_or_default();
    let user = esc(format!("{}\\{}", var("USERDOMAIN"), var("USERNAME")));
    let xml = format!(r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{user}</UserId></LogonTrigger>
<TimeTrigger><Repetition><Interval>PT1M</Interval></Repetition><StartBoundary>2026-01-01T00:00:00</StartBoundary><Enabled>true</Enabled></TimeTrigger></Triggers>
<Principals><Principal id="A"><UserId>{user}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><StartWhenAvailable>true</StartWhenAvailable><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Priority>5</Priority></Settings>
<Actions Context="A"><Exec><Command>{exe}</Command><Arguments>--tepsi</Arguments></Exec></Actions></Task>"#);
    if create_task(TASK, &xml) { Ok(()) } else { Err(crate::t!("7/24 çalışma kurulamadı", "Couldn't set up 24/7 mode").into()) }
}
fn create_task(name: &str, xml: &str) -> bool {
    let path = data_dir().join("gorev.xml");
    let bytes: Vec<u8> = [0xff, 0xfe].into_iter().chain(xml.encode_utf16().flat_map(u16::to_le_bytes)).collect();
    let ok = std::fs::write(&path, bytes).is_ok() && schtasks(&["/Create", "/TN", name, "/XML", &path.to_string_lossy(), "/F"]);
    let _ = std::fs::remove_file(&path);
    ok
}
const CLEAN_TASK: &str = "Gecit-Temizlik";
/// Elektrik kesilir ya da Windows "hızlı başlatma" ile açılırsa DNS kuralı geride kalabilir ve interneti bozar.
/// Bu görev her oturum açılışında, geçit çalışmıyorsa kalıntıyı siler.
pub fn set_cleanup_task(exe: Option<&std::path::Path>) -> bool {
    let Some(exe) = exe else { return schtasks(&["/Delete", "/TN", CLEAN_TASK, "/F"]) };
    let exe = exe.display().to_string().replace('&', "&amp;");
    create_task(CLEAN_TASK, &format!(r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>
<Principals><Principal id="A"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
<Settings><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT2M</ExecutionTimeLimit><Priority>4</Priority></Settings>
<Actions Context="A"><Exec><Command>{exe}</Command><Arguments>--temizle</Arguments></Exec></Actions></Task>"#))
}


/// Etkin ağlardaki DNS sunucuları: (şu an kullanılan, operatörün/modemin DHCP ile verdiği)
pub fn dns_servers() -> (Vec<Ipv4Addr>, Vec<Ipv4Addr>) {
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::Networking::WinSock::SOCKADDR_IN;
    let mut size = 32 * 1024u32;
    let mut found = vec![];
    for _ in 0..3 {
        let mut buf = vec![0u64; size as usize / 8 + 1];
        let head = buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH;
        let r = unsafe { GetAdaptersAddresses(AF_INET.0 as u32, GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, None, Some(head), &mut size) };
        if r == 111 { continue; } // ERROR_BUFFER_OVERFLOW: istenen boyutla tekrar
        if r != 0 { break; }
        let mut p = head as *const IP_ADAPTER_ADDRESSES_LH;
        while let Some(a) = unsafe { p.as_ref() } {
            p = a.Next;
            if a.OperStatus != IfOperStatusUp || a.FirstGatewayAddress.is_null() { continue; }
            let mut now = vec![];
            let mut d = a.FirstDnsServerAddress;
            while let Some(s) = unsafe { d.as_ref() } {
                let sa = unsafe { &*(s.Address.lpSockaddr as *const SOCKADDR_IN) };
                if sa.sin_family == AF_INET { now.push(Ipv4Addr::from(unsafe { sa.sin_addr.S_un.S_addr }.to_ne_bytes())); }
                d = s.Next;
            }
            let guid = unsafe { a.AdapterName.to_string() }.unwrap_or_default();
            found.push((a.Ipv4Metric, now, dhcp_dns(&guid)));
        }
        break;
    }
    found.sort_by_key(|f| f.0);
    let ours = crate::engine::DNS_IP;
    let current: Vec<_> = found.iter().flat_map(|f| f.1.clone()).filter(|ip| *ip != ours).collect();
    let mut isp: Vec<_> = found.iter().flat_map(|f| f.2.clone()).collect();
    if isp.is_empty() { isp = current.iter().copied().filter(|ip| !ip.is_loopback()).collect(); }
    (current, isp)
}
fn dhcp_dns(guid: &str) -> Vec<Ipv4Addr> {
    let (mut buf, mut len) = ([0u16; 512], 1024u32);
    let path = HSTRING::from(format!(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{guid}"));
    let r = unsafe { RegGetValueW(HKEY_LOCAL_MACHINE, &path, w!("DhcpNameServer"), RRF_RT_REG_SZ, None, Some(buf.as_mut_ptr().cast()), Some(&mut len)) };
    if r != ERROR_SUCCESS { return vec![]; }
    String::from_utf16_lossy(&buf[..(len as usize / 2).saturating_sub(1)]).split([' ', ',']).filter_map(|s| s.parse().ok()).collect()
}

const UNINSTALL: PCWSTR = w!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Gecit");
/// Ayarlar > Uygulamalar listesine ekler.
pub fn register_app(exe: &std::path::Path, size_kb: u32) -> Result<()> {
    let k = create(HKEY_LOCAL_MACHINE, UNINSTALL, REG_OPTION_NON_VOLATILE)?;
    let exe = exe.display();
    let text = [("DisplayName", crate::t!("Geçit", "Gate").to_string()), ("DisplayVersion", env!("CARGO_PKG_VERSION").into()), ("Publisher", "REGOOZA".into()),
        ("DisplayIcon", format!("{exe}")), ("UninstallString", format!("\"{exe}\" --kaldir")), ("QuietUninstallString", format!("\"{exe}\" --kaldir --sessiz")),
        ("URLInfoAbout", "https://github.com/REGOOZA/Gecit".into())];
    unsafe {
        for (n, v) in text { RegSetValueExW(k.0, &HSTRING::from(n), None, REG_SZ, Some(&wide(&v))).ok()?; }
        for (n, v) in [("EstimatedSize", size_kb), ("NoModify", 1), ("NoRepair", 1)] { RegSetValueExW(k.0, &HSTRING::from(n), None, REG_DWORD, Some(&v.to_le_bytes())).ok()?; }
    }
    Ok(())
}
pub fn unregister_app() { unsafe { let _ = RegDeleteTreeW(HKEY_LOCAL_MACHINE, UNINSTALL); } }

/// Aynı işi yapan başka bir program açıksa adı. İkisi birlikte açıkken hangisinin çalıştığı anlaşılmaz.
pub fn other_tool() -> Option<&'static str> {
    use windows::Win32::System::Diagnostics::ToolHelp::*;
    const TOOLS: [(&str, &str); 6] = [("ciadpi.exe", "ByeDPI"), ("proxifyre.exe", "ProxiFyre"), ("goodbyedpi.exe", "GoodbyeDPI"), ("winws.exe", "Zapret"), ("winws2.exe", "Zapret"), ("byedpi.exe", "ByeDPI")];
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).ok()?;
        let mut e = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        let mut found = None;
        let mut more = Process32FirstW(snap, &mut e).is_ok();
        while more && found.is_none() {
            let len = e.szExeFile.iter().position(|c| *c == 0).unwrap_or(0);
            let name = String::from_utf16_lossy(&e.szExeFile[..len]).to_ascii_lowercase();
            found = TOOLS.iter().find(|t| t.0 == name).map(|t| t.1);
            more = Process32NextW(snap, &mut e).is_ok();
        }
        let _ = windows::Win32::Foundation::CloseHandle(snap);
        found
    }
}
