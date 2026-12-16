# Kubernetes, Serverless & Cloud Identity Telemetry

Untuk melindungi beban kerja modern di luar host tradisional, RastroSOC menyediakan konektor **Kubernetes API Audit + Node DaemonSet**, **Serverless Webhook**, dan **Cloud/Identity Poller & Webhook**.

---

## Arsitektur Telemetry Cloud-Native

```mermaid
flowchart TB
  subgraph K8S["Kubernetes Cluster"]
    API["kube-apiserver\nAudit Policy + Webhook"]
    DS["rastro-agent DaemonSet\ndeploy/kubernetes/rastro-agent-daemonset.yaml"]
  end

  subgraph SLS["Serverless Functions"]
    LAM["AWS Lambda / GCP Functions\nCloudflare Workers"]
  end

  subgraph CLD["Cloud & Identity Providers"]
    ENT["Microsoft Entra ID\nGraph Risk Detections"]
    GWS["Google Workspace\nLogin / Admin Reports"]
    CT["AWS CloudTrail"]
  end

  API -->|"/rastro-api/ingest/k8s-audit"| ENG["cloud_connectors.py\nRule Engine + Normalizer"]
  DS -->|"/rastro-api/agent/exposure & events"| ENG
  LAM -->|"/rastro-api/ingest/serverless"| ENG
  ENT & GWS & CT -->|"/rastro-api/ingest/cloud-identity & Poller"| ENG

  ENG --> CH[("ClickHouse alerts")]
  ENG -->|"Rule Level >= 10"| SOAR["SOAR Playbooks\nPB-K8S · PB-SERVERLESS"]
```

---

## Aturan Deteksi Kubernetes (`K8S-001` – `K8S-007`)

| Rule ID | Level | MITRE | Deteksi |
| :--- | :---: | :---: | :--- |
| **`K8S-001`** | `12` | `T1611` | Container `privileged: true`, `hostPID`, `hostNetwork`, atau `hostPath` mount |
| **`K8S-002`** | `12` | `T1098` | Pembuatan / perubahan binding `cluster-admin` |
| **`K8S-003`** | `10` | `T1609` | Eksekusi interaktif `pods/exec`, `pods/attach`, atau `portforward` |
| **`K8S-004`** | `10` | `T1552.007` | Akses baca `secrets` oleh akun non-`system:` |
| **`K8S-005`** | `11` | `T1078` | Permintaan `system:anonymous` di luar endpoint `/healthz` |
| **`K8S-006`** | `9` | `T1610` | Pembuatan workload di namespace `kube-system` oleh non-controller |
| **`K8S-007`** | `9` | `T1562` | Modifikasi `ValidatingWebhookConfiguration` / `MutatingWebhookConfiguration` |

---

## Aturan Deteksi Serverless (`SLS-001` – `SLS-005`)

| Rule ID | Level | MITRE | Deteksi |
| :--- | :---: | :---: | :--- |
| **`SLS-001`** | `11` | `T1098` | Tampering konfigurasi, IAM policy, atau kode fungsi (`UpdateFunctionCode`, `SetIamPolicy`) |
| **`SLS-002`** | `11` | `T1059` | Akses endpoint metadata cloud (`169.254.169.254` / `metadata.google.internal`) atau `/bin/sh` runtime |
| **`SLS-003`** | `9` | `T1496` | Indikasi OOM, timeout burst, atau pola cryptomining (`xmrig`, `stratum+tcp`) |
| **`SLS-004`** | `10` | `T1071` | Pola reverse shell / unauthorized egress trace |
| **`SLS-005`** | `8` | `T1190` | Lonjakan HTTP 401/403 atau WAF block pada endpoint serverless |

=== "Contoh Audit Webhook Header"
    Kirim event terautentikasi menggunakan header:
    ```text
    X-Rastro-Ingest-Token: <CLOUD_INGEST_TOKEN>
    ```
    atau:
    ```text
    Authorization: Bearer <CLOUD_INGEST_TOKEN>
    ```
