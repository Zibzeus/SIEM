pub mod app_deps;
pub mod containers;
pub mod crypto;
pub mod fim;
pub mod packages;
pub mod ports;
pub mod posture;

use crate::config::{detect_os_meta, wib_now};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::env;

use app_deps::collect_app_dependencies;
use containers::collect_container_workloads;
use crypto::collect_crypto_inventory;
use packages::collect_packages;
use ports::collect_open_ports;
use posture::collect_posture_checks;

pub fn build_exposure_payload(agent_id: &str, sensor_id: &str, hostname: &str, host_ip: &str) -> (String, Value) {
    let (os_pretty, os_id, os_version, kernel) = detect_os_meta();
    let packages = collect_packages();
    let app_dependencies = collect_app_dependencies();
    let open_ports = collect_open_ports();
    let posture_checks = collect_posture_checks();
    let crypto_inventory = collect_crypto_inventory();
    let containers = collect_container_workloads();

    let canonical = json!({
        "os": os_pretty,
        "os_id": os_id,
        "os_version": os_version,
        "kernel": kernel,
        "packages": packages,
        "app_dependencies": app_dependencies,
        "open_ports": open_ports,
        "posture_checks": posture_checks,
        "crypto_inventory": crypto_inventory,
        "containers": containers,
    });
    let mut hasher = Sha256::new();
    hasher.update(canonical.to_string().as_bytes());
    let inv_hash = hex::encode(hasher.finalize());

    let payload = json!({
        "agent_id": agent_id,
        "sensor_id": sensor_id,
        "hostname": hostname,
        "ip": host_ip,
        "os": os_pretty,
        "os_id": os_id,
        "os_version": os_version,
        "kernel": kernel,
        "platform": env::consts::OS,
        "arch": env::consts::ARCH,
        "version": env!("CARGO_PKG_VERSION"),
        "inventory_hash": inv_hash,
        "packages": packages,
        "app_dependencies": app_dependencies,
        "open_ports": open_ports,
        "posture_checks": posture_checks,
        "crypto_inventory": crypto_inventory,
        "containers": containers,
        "scanned_wib": wib_now(),
    });
    (inv_hash, payload)
}
