use std::fmt::Write as _;
use std::path::{Path, PathBuf};

fn main() {
    slint_build::compile("ui/overlay.slint").expect("slint compilation failed");
    generate_embedded_skins();
}

// C28: 编译期扫描 crates/ui/skins 自动内嵌全部内置皮肤与装饰素材，保证单文件 exe 开箱即用
fn generate_embedded_skins() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let skins_root = manifest_dir.join("skins");
    println!("cargo:rerun-if-changed=skins");

    let mut skin_ids: Vec<String> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&skins_root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() || !path.join("skin.toml").is_file() {
                continue;
            }
            if let Some(id) = path.file_name().and_then(|n| n.to_str()) {
                skin_ids.push(id.to_string());
            }
        }
    }
    skin_ids.sort();

    let mut code = String::new();
    code.push_str("// C28: 由 crates/ui/build.rs 扫描 skins/ 自动生成，勿手改\n");
    code.push_str("pub(crate) struct EmbeddedAsset {\n");
    code.push_str("    pub rel_path: &'static str,\n");
    code.push_str("    pub bytes: &'static [u8],\n");
    code.push_str("}\n\n");
    code.push_str("pub(crate) struct EmbeddedSkin {\n");
    code.push_str("    pub id: &'static str,\n");
    code.push_str("    pub toml: &'static str,\n");
    code.push_str("    pub assets: &'static [EmbeddedAsset],\n");
    code.push_str("}\n\n");
    code.push_str("pub(crate) const EMBEDDED_SKINS: &[EmbeddedSkin] = &[\n");

    for id in &skin_ids {
        let skin_dir = skins_root.join(id);
        println!("cargo:rerun-if-changed=skins/{id}");
        println!("cargo:rerun-if-changed=skins/{id}/skin.toml");

        let mut rel_files: Vec<String> = Vec::new();
        collect_files(&skin_dir, &skin_dir, &mut rel_files);
        rel_files.sort();

        writeln!(code, "    EmbeddedSkin {{").unwrap();
        writeln!(code, "        id: {id:?},").unwrap();
        let toml_rel = format!("/skins/{id}/skin.toml");
        writeln!(
            code,
            "        toml: include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), {toml_rel:?})),"
        )
        .unwrap();
        writeln!(code, "        assets: &[").unwrap();
        for rel in &rel_files {
            if rel == "skin.toml" {
                continue;
            }
            println!("cargo:rerun-if-changed=skins/{id}/{rel}");
            let asset_rel = format!("/skins/{id}/{rel}");
            writeln!(code, "            EmbeddedAsset {{").unwrap();
            writeln!(code, "                rel_path: {rel:?},").unwrap();
            writeln!(
                code,
                "                bytes: include_bytes!(concat!(env!(\"CARGO_MANIFEST_DIR\"), {asset_rel:?})),"
            )
            .unwrap();
            writeln!(code, "            }},").unwrap();
        }
        writeln!(code, "        ],").unwrap();
        writeln!(code, "    }},").unwrap();
    }

    code.push_str("];\n");

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    std::fs::write(out_dir.join("embedded_skins.rs"), code)
        .expect("failed to write embedded_skins.rs");
}

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Ok(rel) = path.strip_prefix(root) {
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                if let Some(skin_name) = root.file_name().and_then(|n| n.to_str()) {
                    println!("cargo:rerun-if-changed=skins/{skin_name}/{rel_str}");
                }
            }
            collect_files(root, &path, out);
        } else if path.is_file() {
            if let Ok(rel) = path.strip_prefix(root) {
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
}
