# Hybrid CNAPP / CWPP: Kubernetes, Serverless & Cloud Identity

RastroSOC menerapkan arsitektur **Hybrid CNAPP / CWPP** sesuai standar industri: memakai **Agent** di mana ada host/workload atau runtime container, serta **Agentless API Poller / Audit Webhook** di lapisan control-plane dan SaaS.

---

## Arsitektur Hybrid CNAPP / CWPP

```mermaid
flowchart TB
  subgraph K8S["Kubernetes Cluster (Agent + Webhook)"]
    DS["rastro-agent v1.4.0 DaemonSet (CWPP Node)<br/>containerd / CRI · Privileged/Root Pods · FIM · PQC"]
    API["kube-apiserver Audit Webhook (Control Plane)<br/>K8S-001..K8S-007 RBAC & exec"]
  end

  subgraph SLS["Serverless CWPP Extension + Webhook"]
    EXT["rastro-serverless-ext (Rust v1.4.0)<br/>AWS Lambda Telemetry API · Cloud Run Sidecar<br/>/tmp Executables · IMDS · Log Tail"]
  end

  subgraph CLD["Cloud & Identity Providers (Agentless CSPM/ITDR)"]
    ENT["Microsoft Entra ID<br/>Graph Risk Detections"]
    GWS["Google Workspace<br/>Login / Admin Reports"]
    CT["AWS CloudTrail"]
  end

  DS -->|"/rastro-api/agent/exposure -> cwpp_workloads"| CHW[("ClickHouse<br/>cwpp_workloads · exposure_findings")]
  API -->|"/rastro-api/ingest/k8s-audit"| ENG["cloud_connectors.py<br/>Rule Engine + Normalizer"]
  EXT -->|"/rastro-api/ingest/serverless"| ENG
  ENT & GWS & CT -->|"/rastro-api/ingest/cloud-identity & Poller"| ENG

  ENG -->|"nats_or_ch_insert (rastro.telemetry.*)"| NATS["NATS JetStream + rastro-ingestor<br/>(Automatic CH Fallback)"]
  NATS --> CHA[("ClickHouse<br/>alerts")]
  ENG -->|"Rule Level >= 10"| SOAR["SOAR Playbooks<br/>PB-K8S · PB-SERVERLESS"]
```

---

## 1. Kubernetes CWPP (DaemonSet v1.4.0 + Audit Webhook)

| Komponen | Cakupan | Manifest / Endpoint |
| :--- | :--- | :--- |
| **DaemonSet Sensor** (`rastro-agent` v1.4.0) | Menemukan container & pod aktif via `crictl` / `docker` / cgroups, mendeteksi flag berisiko (`privileged`, `runAsRoot`, `hostPID`, `hostNetwork`, mounted socket), OS/App SBOM CVE, FIM, & PQC CBOM | `deploy/kubernetes/rastro-agent-daemonset.yaml` & button **Copy DaemonSet YAML** di console |
| **API Audit Webhook** | Mendeteksi `cluster-admin` binding, `pods/exec`, secret reads, `system:anonymous`, dan webhook tampering (`K8S-001`–`K8S-007`) | `POST /rastro-api/ingest/k8s-audit` |

---

## 2. Serverless CWPP Extension (`rastro-serverless-ext`)

Karena AWS Lambda / Google Cloud Run tidak memiliki VM host untuk daemon, RastroSOC menyediakan binary Rust **`rastro-serverless-ext`** (dapat diunduh di UI atau `/rastro-assets/rastro-serverless-ext-linux-amd64`) tanpa perlu mengubah kode aplikasi:

- **AWS Lambda Layer Mode:** Otomatis aktif bila `AWS_LAMBDA_RUNTIME_API` ada; mendaftar ke Lambda Extensions API (`/2020-01-01/extension/register`) dan berlangganan **AWS Lambda Telemetry API (`127.0.0.1:4243/telemetry`)**. Bangun ZIP layer lewat `deploy/serverless/build-lambda-layer.sh`.
- **Cloud Run / Fargate Sidecar Mode:** Memantau file executable baru di `/tmp/`, perubahan environment, atau log runtime secara kontinu (`deploy/serverless/cloud-run-sidecar.yaml`).

---

## 3. Aturan Deteksi Kubernetes (`K8S-001` – `K8S-007`) & Serverless (`SLS-001` – `SLS-005`)

| Rule ID | Level | MITRE | Deteksi |
| :--- | :---: | :---: | :--- |
| **`K8S-001`** | `12` | `T1611` | Container `privileged: true`, `hostPID`, `hostNetwork`, atau `hostPath` mount |
| **`K8S-002`** | `12` | `T1098` | Pembuatan / perubahan binding `cluster-admin` |
| **`K8S-003`** | `10` | `T1609` | Eksekusi interaktif `pods/exec`, `pods/attach`, atau `portforward` |
| **`K8S-004`** | `10` | `T1552.007` | Akses baca `secrets` oleh akun non-`system:` |
| **`K8S-005`** | `11` | `T1078` | Permintaan `system:anonymous` di luar endpoint `/healthz` |
| **`K8S-006`** | `9` | `T1610` | Pembuatan workload di namespace `kube-system` oleh non-controller |
| **`K8S-007`** | `9` | `T1562` | Modifikasi `ValidatingWebhookConfiguration` / `MutatingWebhookConfiguration` |
| **`SLS-001`** | `11` | `T1098` | Tampering konfigurasi, IAM policy, atau kode fungsi (`UpdateFunctionCode`, `SetIamPolicy`) |
| **`SLS-002`** | `11` | `T1059` | Akses IMDS (`169.254.169.254` / `metadata.google.internal`) atau `/bin/sh` / `/tmp/` drop |
| **`SLS-003`** | `9` | `T1496` | Indikasi OOM, timeout burst, atau cryptomining (`xmrig`, `stratum+tcp`) |
| **`SLS-004`** | `10` | `T1071` | Pola reverse shell / unauthorized egress trace |
| **`SLS-005`** | `8` | `T1190` | Lonjakan HTTP 401/403 atau WAF block pada endpoint serverless |

=== "Contoh Header & Env Serverless Extension"
    ```bash
    RASTRO_SERVER_URL=https://10.100.31.111
    RASTRO_INGEST_TOKEN=<CLOUD_INGEST_TOKEN>
    RASTRO_PROVIDER=aws_lambda   # atau gcp_cloudrun
    RASTRO_INSECURE=true
    ```
