use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ring::signature::{UnparsedPublicKey, ED25519};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(windows)]
use std::process::Command;

const SIG_FIELDS: [&str; 2] = ["ed25519_sig", "ed25519_pubkey_b64"];

fn sort_json_recursive(val: &Value, strip_sig: bool) -> Value {
    match val {
        Value::Object(obj) => {
            let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
            for (k, v) in obj {
                if strip_sig && SIG_FIELDS.contains(&k.as_str()) {
                    continue;
                }
                sorted.insert(k.clone(), sort_json_recursive(v, false));
            }
            let mut out = Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(|v| sort_json_recursive(v, false)).collect()),
        other => other.clone(),
    }
}

pub fn canonical_manifest_json(manifest: &Value) -> String {
    let cleaned = sort_json_recursive(manifest, true);
    serde_json::to_string(&cleaned).unwrap_or_else(|_| "{}".to_string())
}

pub fn load_pinned_pubkey_b64() -> Option<String> {
    if let Ok(v) = env::var("RASTRO_UPDATE_PUBKEY_B64") {
        let t = v.trim().to_string();
        if !t.is_empty() {
            return Some(t);
        }
    }
    #[cfg(unix)]
    let pub_paths = [
        "/etc/rastrosoc/update_signing.pub",
        "/var/ossec/active-response/bin/update_signing.pub",
    ];
    #[cfg(windows)]
    let pub_paths = [
        "C:\\Program Files (x86)\\ossec-agent\\active-response\\bin\\update_signing.pub",
    ];
    #[cfg(not(any(unix, windows)))]
    let pub_paths: [&str; 0] = [];

    for p in pub_paths {
        if let Ok(raw) = fs::read_to_string(p) {
            let t = raw.trim().to_string();
            if !t.is_empty() {
                return Some(t);
            }
        }
    }
    None
}

pub fn verify_manifest_ed25519(manifest: &Value, pinned_pubkey_b64: Option<&str>) -> Result<(), String> {
    let sig_b64 = manifest
        .get("ed25519_sig")
        .and_then(|x| x.as_str())
        .map(|s| s.trim())
        .unwrap_or("");
    let pub_b64 = manifest
        .get("ed25519_pubkey_b64")
        .and_then(|x| x.as_str())
        .map(|s| s.trim())
        .unwrap_or("");
    if sig_b64.is_empty() || pub_b64.is_empty() {
        return Err("Manifest missing ed25519_sig or ed25519_pubkey_b64".to_string());
    }
    if let Some(pinned) = pinned_pubkey_b64 {
        if pub_b64 != pinned.trim() {
            return Err("Manifest Ed25519 public key mismatch against pinned key".to_string());
        }
    }
    let pub_bytes = B64
        .decode(pub_b64)
        .map_err(|e| format!("Invalid ed25519_pubkey_b64: {}", e))?;
    let sig_bytes = B64
        .decode(sig_b64)
        .map_err(|e| format!("Invalid ed25519_sig: {}", e))?;
    if pub_bytes.len() != 32 || sig_bytes.len() != 64 {
        return Err("Invalid Ed25519 key or signature length".to_string());
    }
    let canonical = canonical_manifest_json(manifest);
    let peer_key = UnparsedPublicKey::new(&ED25519, &pub_bytes);
    peer_key
        .verify(canonical.as_bytes(), &sig_bytes)
        .map_err(|_| "Ed25519 manifest signature verification failed".to_string())
}

pub fn verify_sha256_hex(bytes: &[u8], expected_hex: &str) -> Result<(), String> {
    let expected = expected_hex.trim().to_lowercase();
    if expected.len() != 64 {
        return Err("Manifest missing valid 64-char SHA-256 hex digest".to_string());
    }
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let actual = hex::encode(hasher.finalize());
    if actual != expected {
        return Err(format!("SHA-256 mismatch: expected {}, got {}", expected, actual));
    }
    Ok(())
}

pub fn perform_self_update(http: &ureq::Agent, server: &str, force: bool) -> Result<(String, bool), String> {
    let manifest_url = format!("{}/rastro-assets/rastro-agent-manifest.json", server);
    let mresp = http
        .get(&manifest_url)
        .call()
        .map_err(|e| format!("Manifest fetch failed: {}", e))?;
    let mval: Value = mresp
        .into_json()
        .map_err(|e| format!("Manifest parse failed: {}", e))?;

    let pinned = load_pinned_pubkey_b64();
    verify_manifest_ed25519(&mval, pinned.as_deref())?;

    let target_ver = mval
        .get("version")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim();
    if target_ver.is_empty() {
        return Err("Manifest missing version".to_string());
    }
    if target_ver == env!("CARGO_PKG_VERSION") && !force {
        return Ok((
            format!("Already on latest verified version v{}", env!("CARGO_PKG_VERSION")),
            false,
        ));
    }

    #[cfg(windows)]
    let (dl_path, hash_key) = ("rastro-agent-windows-amd64.exe", "windows_amd64_sha256");
    #[cfg(not(windows))]
    let (dl_path, hash_key) = ("rastro-agent-linux-amd64", "linux_amd64_sha256");

    let expected_sha = mval.get(hash_key).and_then(|x| x.as_str()).unwrap_or("");
    let bin_url = format!("{}/rastro-assets/{}", server, dl_path);
    let bresp = http
        .get(&bin_url)
        .call()
        .map_err(|e| format!("Binary download failed: {}", e))?;
    let mut bytes: Vec<u8> = Vec::with_capacity(3 * 1024 * 1024);
    bresp
        .into_reader()
        .take(25 * 1024 * 1024)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("Read binary failed: {}", e))?;

    verify_sha256_hex(&bytes, expected_sha)?;

    let cur_exe = env::current_exe().map_err(|e| format!("current_exe failed: {}", e))?;
    let mut new_path = cur_exe.clone();
    let new_name = format!(
        "{}.new",
        cur_exe
            .file_name()
            .and_then(|x| x.to_str())
            .unwrap_or("rastro-agent")
    );
    new_path.set_file_name(new_name);
    fs::write(&new_path, &bytes).map_err(|e| format!("Write failed ({}): {}", new_path.display(), e))?;

    #[cfg(unix)]
    {
        fs::set_permissions(&new_path, fs::Permissions::from_mode(0o750))
            .map_err(|e| format!("chmod failed: {}", e))?;
        fs::rename(&new_path, &cur_exe).map_err(|e| format!("rename failed: {}", e))?;
    }
    #[cfg(windows)]
    {
        let ps_cmd = format!(
            "Start-Sleep -Seconds 1; Move-Item -Force '{}' '{}'; try {{ Start-Service RastroAgent -ErrorAction Stop }} catch {{ Start-Process -FilePath '{}' -WindowStyle Hidden }}",
            new_path.display(),
            cur_exe.display(),
            cur_exe.display()
        );
        Command::new("powershell.exe")
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &ps_cmd])
            .spawn()
            .map_err(|e| format!("Spawn swapper failed: {}", e))?;
    }

    Ok((
        format!(
            "Updated v{} -> v{} (Ed25519 + SHA-256 verified); restarting agent",
            env!("CARGO_PKG_VERSION"),
            target_ver
        ),
        true,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use serde_json::json;

    #[test]
    fn test_ed25519_manifest_verification_and_tamper_detection() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("keygen");
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parse");
        let pub_b64 = B64.encode(kp.public_key().as_ref());

        let base_manifest = json!({
            "version": "1.4.1",
            "linux_amd64_sha256": "a".repeat(64),
        });
        let canon = canonical_manifest_json(&base_manifest);
        assert_eq!(
            canon,
            format!("{{\"linux_amd64_sha256\":\"{}\",\"version\":\"1.4.1\"}}", "a".repeat(64))
        );
        let sig_b64 = B64.encode(kp.sign(canon.as_bytes()).as_ref());

        let mut signed = base_manifest.clone();
        signed["ed25519_pubkey_b64"] = Value::String(pub_b64.clone());
        signed["ed25519_sig"] = Value::String(sig_b64);

        assert!(verify_manifest_ed25519(&signed, Some(&pub_b64)).is_ok());

        let mut tampered = signed.clone();
        tampered["version"] = Value::String("9.9.9".to_string());
        assert!(verify_manifest_ed25519(&tampered, Some(&pub_b64)).is_err());

        let wrong_pin = B64.encode([7u8; 32]);
        assert!(verify_manifest_ed25519(&signed, Some(&wrong_pin)).is_err());
    }

    #[test]
    fn test_verify_sha256_hex() {
        let data = b"rastro-signed-payload";
        let mut h = Sha256::new();
        h.update(data);
        let digest = hex::encode(h.finalize());
        assert!(verify_sha256_hex(data, &digest).is_ok());
        assert!(verify_sha256_hex(b"tampered", &digest).is_err());
        assert!(verify_sha256_hex(data, "badhex").is_err());
    }
}
