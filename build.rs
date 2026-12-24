//! Simgeyi, sürüm bilgisini ve yönetici izni bildirimini exe'ye gömer.
use std::path::PathBuf;
fn main() {
    println!("cargo:rerun-if-changed=assets");
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("gecit.res");
    let kits = PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let mut found: Vec<PathBuf> = std::fs::read_dir(kits).into_iter().flatten().flatten().map(|d| d.path().join(r"x64\rc.exe")).filter(|p| p.exists()).collect();
    found.sort();
    let rc = found.pop().expect("Windows SDK (rc.exe) bulunamadı");
    let ok = std::process::Command::new(rc).args(["/nologo", "/fo"]).arg(&out).arg("gecit.rc").current_dir("assets").status().unwrap().success();
    assert!(ok, "rc.exe başarısız");
    println!("cargo:rustc-link-arg-bins={}", out.display());
}
