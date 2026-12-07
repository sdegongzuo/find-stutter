use std::{env, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=find-stutter.rc");
    println!("cargo:rerun-if-changed=../ui/assets/find-stutter.ico");

    let target = env::var("TARGET").expect("Cargo target");
    if !target.ends_with("-windows-msvc") {
        return;
    }

    let output = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo output directory"))
        .join("find-stutter.res");
    let status = cc::windows_registry::find_tool(&target, "rc.exe")
        .expect("Windows SDK resource compiler (rc.exe)")
        .to_command()
        .args(["/nologo", "/fo"])
        .arg(&output)
        .arg("find-stutter.rc")
        .status()
        .expect("run Windows resource compiler");
    assert!(status.success(), "compile find-stutter icon resource");
    println!("cargo:rustc-link-arg-bin=find-stutter={}", output.display());
    println!("cargo:rustc-link-arg-bin=find-stutter=/STACK:1048576,16384");
}
