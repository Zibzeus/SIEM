use crate::collectors::crypto::run_cmd_text;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs;
use std::path::Path;

pub fn collect_container_workloads() -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    #[cfg(not(windows))]
    {
        let mut seen_ids: HashSet<String> = HashSet::new();

        // 1. Kubernetes CRI / containerd via crictl (read-only)
        let cri_raw = run_cmd_text("crictl", &["ps", "-o", "json"]);
        if let Ok(val) = serde_json::from_str::<Value>(&cri_raw) {
            if let Some(arr) = val.get("containers").and_then(|x| x.as_array()) {
                for c in arr.iter().take(40) {
                    let cid = c.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    if cid.is_empty() || seen_ids.contains(&cid) {
                        continue;
                    }
                    seen_ids.insert(cid.clone());
                    let labels = c.get("labels").cloned().unwrap_or_else(|| json!({}));
                    let cname = c
                        .get("metadata")
                        .and_then(|m| m.get("name"))
                        .and_then(|x| x.as_str())
                        .unwrap_or("container")
                        .to_string();
                    let pod_name = labels
                        .get("io.kubernetes.pod.name")
                        .and_then(|x| x.as_str())
                        .unwrap_or(&cname)
                        .to_string();
                    let ns = labels
                        .get("io.kubernetes.pod.namespace")
                        .and_then(|x| x.as_str())
                        .unwrap_or("default")
                        .to_string();
                    let img = c
                        .get("image")
                        .and_then(|m| m.get("image"))
                        .and_then(|x| x.as_str())
                        .unwrap_or("unknown")
                        .to_string();

                    let mut priv_flag = false;
                    let mut hnet = false;
                    let mut hpid = false;
                    let mut root_flag = false;
                    let mut sock_flag = false;
                    let mut flags: Vec<String> = Vec::new();

                    let insp = run_cmd_text("crictl", &["inspect", &cid]);
                    if let Ok(iv) = serde_json::from_str::<Value>(&insp) {
                        let sctx = iv
                            .pointer("/status/linux/securityContext")
                            .or_else(|| iv.pointer("/info/runtimeSpec/linux"));
                        if let Some(sc) = sctx {
                            if sc.get("privileged").and_then(|x| x.as_bool()) == Some(true) {
                                priv_flag = true;
                                flags.push("privileged".to_string());
                            }
                        }
                        if let Some(uid) = iv.pointer("/info/runtimeSpec/process/user/uid").and_then(|x| x.as_u64()) {
                            if uid == 0 {
                                root_flag = true;
                                flags.push("runAsRoot".to_string());
                            }
                        }
                        if let Some(mounts) = iv.pointer("/status/mounts").and_then(|x| x.as_array()) {
                            for m in mounts {
                                let hp = m.get("hostPath").and_then(|x| x.as_str()).unwrap_or("");
                                if hp.contains("docker.sock") || hp.contains("containerd.sock") {
                                    sock_flag = true;
                                    flags.push("runtime_socket_mounted".to_string());
                                }
                            }
                        }
                        if let Some(nss) = iv.pointer("/info/runtimeSpec/linux/namespaces").and_then(|x| x.as_array()) {
                            let has_net_ns = nss.iter().any(|n| n.get("type").and_then(|t| t.as_str()) == Some("network"));
                            let has_pid_ns = nss.iter().any(|n| n.get("type").and_then(|t| t.as_str()) == Some("pid"));
                            if !has_net_ns {
                                hnet = true;
                                flags.push("hostNetwork".to_string());
                            }
                            if !has_pid_ns {
                                hpid = true;
                                flags.push("hostPID".to_string());
                            }
                        }
                    }
                    out.push(json!({
                        "container_id": cid,
                        "container_name": cname,
                        "pod_name": pod_name,
                        "namespace": ns,
                        "image": img,
                        "runtime": "containerd-cri",
                        "state": "running",
                        "privileged": priv_flag,
                        "host_network": hnet,
                        "host_pid": hpid,
                        "run_as_root": root_flag,
                        "sock_mounted": sock_flag,
                        "risk_flags": flags,
                    }));
                }
            }
        }

        // 2. Docker runtime containers
        let d_raw = run_cmd_text(
            "docker",
            &["ps", "--no-trunc", "--format", "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}"],
        );
        for line in d_raw.lines().take(40) {
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() < 3 {
                continue;
            }
            let cid = cols[0].trim().to_string();
            if cid.is_empty() || seen_ids.contains(&cid) {
                continue;
            }
            seen_ids.insert(cid.clone());
            let cname = cols[1].trim().to_string();
            let img = cols[2].trim().to_string();
            let state = cols.get(3).copied().unwrap_or("running").trim().to_string();
            let mut priv_flag = false;
            let mut hnet = false;
            let mut hpid = false;
            let mut root_flag = false;
            let mut sock_flag = false;
            let mut flags: Vec<String> = Vec::new();
            let insp = run_cmd_text("docker", &["inspect", &cid]);
            if let Ok(iv) = serde_json::from_str::<Value>(&insp) {
                if let Some(obj) = iv.as_array().and_then(|a| a.first()) {
                    if obj.pointer("/HostConfig/Privileged").and_then(|x| x.as_bool()) == Some(true) {
                        priv_flag = true;
                        flags.push("privileged".to_string());
                    }
                    if obj.pointer("/HostConfig/NetworkMode").and_then(|x| x.as_str()) == Some("host") {
                        hnet = true;
                        flags.push("hostNetwork".to_string());
                    }
                    if obj.pointer("/HostConfig/PidMode").and_then(|x| x.as_str()) == Some("host") {
                        hpid = true;
                        flags.push("hostPID".to_string());
                    }
                    let u = obj.pointer("/Config/User").and_then(|x| x.as_str()).unwrap_or("");
                    if u.is_empty() || u == "0" || u == "root" {
                        root_flag = true;
                        flags.push("runAsRoot".to_string());
                    }
                    if let Some(mounts) = obj.get("Mounts").and_then(|x| x.as_array()) {
                        for m in mounts {
                            let src = m.get("Source").and_then(|x| x.as_str()).unwrap_or("");
                            if src.contains("docker.sock") || src.contains("containerd.sock") {
                                sock_flag = true;
                                flags.push("runtime_socket_mounted".to_string());
                            }
                        }
                    }
                }
            }
            out.push(json!({
                "container_id": cid,
                "container_name": cname,
                "pod_name": cname,
                "namespace": "docker",
                "image": img,
                "runtime": "docker",
                "state": state,
                "privileged": priv_flag,
                "host_network": hnet,
                "host_pid": hpid,
                "run_as_root": root_flag,
                "sock_mounted": sock_flag,
                "risk_flags": flags,
            }));
        }

        // 3. Cgroup fallback when container socket exists without crictl/docker CLI
        if out.is_empty()
            && (Path::new("/run/containerd/containerd.sock").exists()
                || Path::new("/var/run/docker.sock").exists())
        {
            if let Ok(entries) = fs::read_dir("/proc") {
                for ent in entries.flatten().take(400) {
                    if !ent.file_name().to_string_lossy().chars().all(|c| c.is_ascii_digit()) {
                        continue;
                    }
                    if let Ok(cg) = fs::read_to_string(ent.path().join("cgroup")) {
                        if cg.contains("kubepods") || cg.contains("containerd") || cg.contains("docker") {
                            let cid = cg.lines().next().unwrap_or("container").trim().chars().take(48).collect::<String>();
                            if !seen_ids.contains(&cid) {
                                seen_ids.insert(cid.clone());
                                out.push(json!({
                                    "container_id": cid,
                                    "container_name": "runtime-workload",
                                    "pod_name": "k8s-pod",
                                    "namespace": "kubepods",
                                    "image": "cgroup-detected",
                                    "runtime": "containerd",
                                    "state": "running",
                                    "privileged": false,
                                    "host_network": false,
                                    "host_pid": false,
                                    "run_as_root": false,
                                    "sock_mounted": false,
                                    "risk_flags": [],
                                }));
                            }
                        }
                    }
                }
            }
        }
    }
    out
}
