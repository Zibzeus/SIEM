use serde_json::{json, Value};
use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn extract_first_semver(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        if bytes[idx].is_ascii_digit() {
            let mut end = idx;
            let mut dots = 0u8;
            while end < bytes.len() {
                let b = bytes[end];
                if b.is_ascii_digit() {
                    end += 1;
                } else if b == b'.' {
                    dots += 1;
                    end += 1;
                } else if (b == b'p' || b == b'P') && dots >= 1 && end + 1 < bytes.len() && bytes[end + 1].is_ascii_digit() {
                    end += 1;
                } else {
                    break;
                }
            }
            if dots >= 1 {
                let cand = s[idx..end].trim_end_matches('.').to_string();
                if !cand.is_empty() {
                    return Some(cand);
                }
            }
            idx = end;
        } else {
            idx += 1;
        }
    }
    None
}

fn push_app_dep(
    out: &mut Vec<Value>,
    seen: &mut HashSet<String>,
    eco: &str,
    name: &str,
    ver: &str,
    src_path: &str,
) {
    if out.len() >= 400 {
        return;
    }
    let clean_name = name.trim();
    let clean_ver = ver
        .trim()
        .trim_start_matches(|c: char| matches!(c, '^' | '~' | '=' | '>' | '<' | 'v' | ' '))
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_string();
    if clean_name.is_empty() || clean_ver.is_empty() || clean_ver == "*" {
        return;
    }
    let key = format!("{}|{}|{}", eco, clean_name.to_lowercase(), clean_ver);
    if seen.insert(key) {
        out.push(json!({
            "ecosystem": eco,
            "name": clean_name,
            "version": clean_ver,
            "source_path": src_path,
        }));
    }
}

fn parse_manifest_file(path: &Path, fname: &str, out: &mut Vec<Value>, seen: &mut HashSet<String>, dir_has_lock: bool) {
    if out.len() >= 400 {
        return;
    }
    if let Ok(meta) = fs::metadata(path) {
        if meta.len() > 4_194_304 {
            return;
        }
    }
    let txt = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(_) => return,
    };
    let spath = path.display().to_string();
    match fname {
        "package-lock.json" => {
            if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                if let Some(pkgs) = v.get("packages").and_then(|x| x.as_object()) {
                    for (k, val) in pkgs {
                        if let Some(ver) = val.get("version").and_then(|x| x.as_str()) {
                            let pkg = k.rsplit("node_modules/").next().unwrap_or("").trim();
                            if !pkg.is_empty() {
                                push_app_dep(out, seen, "npm", pkg, ver, &spath);
                            }
                        }
                    }
                }
                if let Some(deps) = v.get("dependencies").and_then(|x| x.as_object()) {
                    for (k, val) in deps {
                        if let Some(ver) = val.get("version").and_then(|x| x.as_str()) {
                            push_app_dep(out, seen, "npm", k, ver, &spath);
                        }
                    }
                }
            }
        }
        "package.json" if !dir_has_lock => {
            if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                for sec in ["dependencies", "devDependencies"] {
                    if let Some(deps) = v.get(sec).and_then(|x| x.as_object()) {
                        for (k, val) in deps {
                            if let Some(ver) = val.as_str() {
                                push_app_dep(out, seen, "npm", k, ver, &spath);
                            }
                        }
                    }
                }
            }
        }
        "composer.lock" => {
            if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                for sec in ["packages", "packages-dev"] {
                    if let Some(arr) = v.get(sec).and_then(|x| x.as_array()) {
                        for item in arr {
                            if let (Some(n), Some(ver)) = (
                                item.get("name").and_then(|x| x.as_str()),
                                item.get("version").and_then(|x| x.as_str()),
                            ) {
                                push_app_dep(out, seen, "Packagist", n, ver, &spath);
                            }
                        }
                    }
                }
            }
        }
        "requirements.txt" => {
            for line in txt.lines() {
                let t = line.split('#').next().unwrap_or("").trim();
                if t.is_empty() || t.starts_with('-') {
                    continue;
                }
                let t_no_marker = t.split(';').next().unwrap_or("").trim();
                if let Some((pkg, ver)) = t_no_marker.split_once("==") {
                    let clean_pkg = pkg.split('[').next().unwrap_or(pkg).trim();
                    push_app_dep(out, seen, "PyPI", clean_pkg, ver, &spath);
                }
            }
        }
        "go.mod" => {
            let mut in_block = false;
            for line in txt.lines() {
                let t = line.split("//").next().unwrap_or("").trim();
                if t.starts_with("require (") {
                    in_block = true;
                    continue;
                }
                if in_block && t == ")" {
                    in_block = false;
                    continue;
                }
                let entry = if let Some(rest) = t.strip_prefix("require ") {
                    Some(rest.trim())
                } else if in_block {
                    Some(t)
                } else {
                    None
                };
                if let Some(ent) = entry {
                    let mut parts = ent.split_whitespace();
                    if let (Some(m), Some(ver)) = (parts.next(), parts.next()) {
                        push_app_dep(out, seen, "Go", m, ver, &spath);
                    }
                }
            }
        }
        _ => {}
    }
}

fn scan_dir_manifests(dir: &Path, depth: u8, out: &mut Vec<Value>, seen: &mut HashSet<String>) {
    if depth > 3 || out.len() >= 400 || !dir.is_dir() {
        return;
    }
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => return,
    };
    let mut subdirs = Vec::new();
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    let mut has_lock = false;
    for ent in entries.flatten() {
        let name = ent.file_name().to_string_lossy().to_string();
        let lower = name.to_lowercase();
        let p = ent.path();
        if p.is_dir() {
            if matches!(
                lower.as_str(),
                "node_modules" | ".git" | ".venv" | "venv" | "target" | "vendor" | "__pycache__" | "proc" | "sys" | "rust"
            ) {
                continue;
            }
            subdirs.push(p);
        } else if matches!(
            lower.as_str(),
            "package-lock.json" | "package.json" | "composer.lock" | "requirements.txt" | "go.mod"
        ) {
            if lower == "package-lock.json" {
                has_lock = true;
            }
            files.push((lower, p));
        }
    }
    for (fname, fpath) in files {
        parse_manifest_file(&fpath, &fname, out, seen, has_lock);
    }
    for sd in subdirs {
        if out.len() >= 400 {
            break;
        }
        scan_dir_manifests(&sd, depth + 1, out, seen);
    }
}

pub fn collect_app_dependencies() -> Vec<Value> {
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let custom_dirs = env::var("RASTRO_APP_SCAN_DIRS").ok();
    let roots: Vec<String> = if let Some(ref raw) = custom_dirs {
        raw.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
    } else {
        #[cfg(windows)]
        {
            vec![
                "C:\\inetpub".to_string(),
                "C:\\xampp".to_string(),
                "C:\\wamp64".to_string(),
                "C:\\Apps".to_string(),
                "C:\\opt".to_string(),
            ]
        }
        #[cfg(not(windows))]
        {
            vec!["/var/www".to_string(), "/opt".to_string(), "/srv".to_string()]
        }
    };

    for root in roots {
        scan_dir_manifests(Path::new(&root), 0, &mut out, &mut seen);
    }

    let runtime_probes: &[(&str, &str, &[&str])] = &[
        ("php", "php", &["-v"]),
        ("node", "node", &["-v"]),
        ("python3", "python3", &["--version"]),
        ("java", "java", &["-version"]),
        ("nginx", "nginx", &["-v"]),
        ("apache", "apache2", &["-v"]),
        ("httpd", "httpd", &["-v"]),
        ("openssh", "sshd", &["-V"]),
    ];
    for (rname, bin, args) in runtime_probes {
        if let Ok(res) = Command::new(bin).args(*args).output() {
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&res.stdout),
                String::from_utf8_lossy(&res.stderr)
            );
            if let Some(ver) = extract_first_semver(&combined) {
                let norm_name = if *rname == "httpd" { "apache" } else { *rname };
                push_app_dep(&mut out, &mut seen, "runtime", norm_name, &ver, "system-runtime");
            }
        }
    }

    out
}
