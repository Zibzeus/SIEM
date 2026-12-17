use crate::collectors::app_deps::extract_first_semver;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

pub fn run_cmd_text(bin: &str, args: &[&str]) -> String {
    match Command::new(bin).args(args).output() {
        Ok(res) => format!(
            "{}\n{}",
            String::from_utf8_lossy(&res.stdout),
            String::from_utf8_lossy(&res.stderr)
        )
        .trim()
        .to_string(),
        Err(_) => String::new(),
    }
}

pub fn collect_crypto_inventory() -> Value {
    let mut libraries: Vec<Value> = Vec::new();
    let mut certs_and_keys: Vec<Value> = Vec::new();
    let mut configs: Vec<Value> = Vec::new();

    // 1. Crypto libraries & runtimes
    let ossl = run_cmd_text("openssl", &["version"]);
    if let Some(ver) = extract_first_semver(&ossl) {
        let providers = run_cmd_text("openssl", &["list", "-providers"]);
        libraries.push(json!({
            "name": "openssl",
            "version": ver,
            "detail": ossl.lines().next().unwrap_or(""),
            "providers": providers.chars().take(240).collect::<String>(),
        }));
    }

    let sshv = run_cmd_text("ssh", &["-V"]);
    if let Some(ver) = extract_first_semver(&sshv) {
        libraries.push(json!({
            "name": "openssh",
            "version": ver,
            "detail": sshv.lines().next().unwrap_or(""),
            "providers": "",
        }));
    }

    let gov = run_cmd_text("go", &["version"]);
    if let Some(ver) = extract_first_semver(&gov) {
        libraries.push(json!({
            "name": "go",
            "version": ver,
            "detail": gov.lines().next().unwrap_or(""),
            "providers": "",
        }));
    }

    #[cfg(not(windows))]
    {
        let pyc = run_cmd_text(
            "python3",
            &["-c", "import cryptography; print(cryptography.__version__)"],
        );
        if let Some(ver) = extract_first_semver(&pyc) {
            libraries.push(json!({
                "name": "python-cryptography",
                "version": ver,
                "detail": format!("cryptography {}", ver),
                "providers": "",
            }));
        }

        // 2a. SSH Public Host Keys (/etc/ssh/ssh_host_*.pub) - strictly .pub only
        if let Ok(entries) = fs::read_dir("/etc/ssh") {
            for ent in entries.flatten() {
                let name = ent.file_name().to_string_lossy().to_string();
                if name.starts_with("ssh_host_") && name.ends_with(".pub") {
                    if let Ok(txt) = fs::read_to_string(ent.path()) {
                        if txt.contains("PRIVATE KEY") {
                            continue;
                        }
                        let parts: Vec<&str> = txt.split_whitespace().collect();
                        if !parts.is_empty() {
                            let alg = parts[0];
                            let bits = if alg.contains("ed25519") {
                                255
                            } else if alg.contains("nistp384") {
                                384
                            } else if alg.contains("nistp521") {
                                521
                            } else if alg.contains("nistp256") {
                                256
                            } else {
                                2048
                            };
                            certs_and_keys.push(json!({
                                "kind": "ssh_host_key",
                                "path": ent.path().display().to_string(),
                                "algorithm": alg,
                                "bits": bits,
                                "signature_algo": alg,
                                "subject": parts.get(2).copied().unwrap_or("ssh-host"),
                                "not_after": "permanent",
                            }));
                        }
                    }
                }
            }
        }

        // 2b. Nginx public TLS certificates + config audit (strictly skip private keys)
        let mut nginx_cert_paths: HashSet<String> = HashSet::new();
        let mut nginx_cfg_lines: Vec<String> = Vec::new();
        let mut nginx_files = vec![PathBuf::from("/etc/nginx/nginx.conf")];
        for dir in &["/etc/nginx/sites-enabled", "/etc/nginx/conf.d"] {
            if let Ok(entries) = fs::read_dir(dir) {
                for ent in entries.flatten() {
                    nginx_files.push(ent.path());
                }
            }
        }
        for nf in nginx_files {
            if let Ok(raw) = fs::read_to_string(&nf) {
                for line in raw.lines() {
                    let tr = line.trim();
                    if tr.starts_with('#') {
                        continue;
                    }
                    if tr.starts_with("ssl_certificate ") && !tr.starts_with("ssl_certificate_key") {
                        let p = tr
                            .trim_start_matches("ssl_certificate ")
                            .trim_end_matches(';')
                            .trim()
                            .to_string();
                        if !p.is_empty() && !p.to_lowercase().contains("privkey") {
                            nginx_cert_paths.insert(p);
                        }
                    }
                    if tr.starts_with("ssl_protocols")
                        || tr.starts_with("ssl_ecdh_curve")
                        || tr.starts_with("ssl_ciphers")
                    {
                        nginx_cfg_lines.push(tr.trim_end_matches(';').to_string());
                    }
                }
            }
        }
        if !nginx_cfg_lines.is_empty() {
            configs.push(json!({
                "service": "nginx",
                "summary": nginx_cfg_lines.join(" | ").chars().take(480).collect::<String>(),
            }));
        }

        for cp in nginx_cert_paths.into_iter().take(12) {
            if let Ok(head) = fs::read_to_string(&cp) {
                if head.contains("PRIVATE KEY") || !head.contains("BEGIN CERTIFICATE") {
                    continue;
                }
            } else {
                continue;
            }
            let xtxt = run_cmd_text("openssl", &["x509", "-in", &cp, "-noout", "-subject", "-enddate", "-text"]);
            if !xtxt.is_empty() {
                let mut algo = "X509".to_string();
                let mut bits = 0u16;
                let mut sig = "unknown".to_string();
                let mut subj = String::new();
                let mut not_after = String::new();
                for ln in xtxt.lines() {
                    let t = ln.trim();
                    if let Some(rest) = t.strip_prefix("subject=") {
                        subj = rest.trim().to_string();
                    } else if let Some(rest) = t.strip_prefix("notAfter=") {
                        not_after = rest.trim().to_string();
                    } else if t.starts_with("Signature Algorithm:") && sig == "unknown" {
                        sig = t.trim_start_matches("Signature Algorithm:").trim().to_string();
                    } else if t.contains("Public-Key:") || t.contains("RSA Public-Key:") {
                        if let Some(num) = t.split(|c: char| !c.is_ascii_digit()).find(|s| !s.is_empty()) {
                            bits = num.parse::<u16>().unwrap_or(0);
                        }
                        if t.contains("RSA") {
                            algo = format!("RSA-{}", bits);
                        } else if t.contains("EC") || t.contains("ASN1") {
                            algo = format!("ECDSA-{}", bits);
                        }
                    } else if t.contains("ED25519") {
                        algo = "Ed25519".to_string();
                        bits = 255;
                    }
                }
                certs_and_keys.push(json!({
                    "kind": "x509_public_cert",
                    "path": cp,
                    "algorithm": algo,
                    "bits": bits,
                    "signature_algo": sig,
                    "subject": subj,
                    "not_after": not_after,
                }));
            }
        }

        // 3. SSHD crypto posture
        let mut sshd_lines: Vec<String> = Vec::new();
        let mut ssh_files = vec![PathBuf::from("/etc/ssh/sshd_config")];
        if let Ok(entries) = fs::read_dir("/etc/ssh/sshd_config.d") {
            for ent in entries.flatten() {
                ssh_files.push(ent.path());
            }
        }
        for sf in ssh_files {
            if let Ok(raw) = fs::read_to_string(&sf) {
                for line in raw.lines() {
                    let tr = line.trim();
                    if tr.starts_with('#') {
                        continue;
                    }
                    let low = tr.to_lowercase();
                    if low.starts_with("kexalgorithms")
                        || low.starts_with("hostkeyalgorithms")
                        || low.starts_with("ciphers")
                        || low.starts_with("macs")
                    {
                        sshd_lines.push(tr.to_string());
                    }
                }
            }
        }
        configs.push(json!({
            "service": "openssh-sshd",
            "summary": if sshd_lines.is_empty() {
                format!("sshd_config default KEX ({})", sshv.lines().next().unwrap_or("OpenSSH"))
            } else {
                sshd_lines.join(" | ").chars().take(480).collect::<String>()
            },
        }));
    }

    #[cfg(windows)]
    {
        let ps_out = run_cmd_text(
            "powershell",
            &[
                "-NoProfile",
                "-Command",
                "Get-ChildItem Cert:\\LocalMachine\\My | Select-Object -First 15 Subject, @{N='Algo';E={$_.PublicKey.Oid.FriendlyName}}, @{N='Bits';E={$_.PublicKey.Key.KeySize}}, @{N='Sig';E={$_.SignatureAlgorithm.FriendlyName}}, @{N='NotAfter';E={$_.NotAfter.ToString('yyyy-MM-dd')}} | ConvertTo-Json -Compress",
            ],
        );
        if let Ok(val) = serde_json::from_str::<Value>(&ps_out) {
            let items = if val.is_array() {
                val.as_array().cloned().unwrap_or_default()
            } else if val.is_object() {
                vec![val]
            } else {
                vec![]
            };
            for it in items {
                let alg = it.get("Algo").and_then(|x| x.as_str()).unwrap_or("RSA");
                let bits = it.get("Bits").and_then(|x| x.as_u64()).unwrap_or(0);
                certs_and_keys.push(json!({
                    "kind": "windows_cert_store",
                    "path": "Cert:\\LocalMachine\\My",
                    "algorithm": format!("{}-{}", alg, bits),
                    "bits": bits,
                    "signature_algo": it.get("Sig").and_then(|x| x.as_str()).unwrap_or("-"),
                    "subject": it.get("Subject").and_then(|x| x.as_str()).unwrap_or(""),
                    "not_after": it.get("NotAfter").and_then(|x| x.as_str()).unwrap_or(""),
                }));
            }
        }
    }

    json!({
        "libraries": libraries,
        "certs_and_keys": certs_and_keys,
        "configs": configs,
    })
}
