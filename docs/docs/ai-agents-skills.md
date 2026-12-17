# AI Studio, Dynamic Model Discovery, L1–L3 Agents, RAG & Integrations

RastroSOC combines **L1–L3 Multi-Agent Orchestration**, **Custom Agent Studio**, **`SKILL.md` SOP Playbooks**, **RAG Knowledge Base**, **Live Web Intelligence Fallback**, **Bounded Deep Hunt**, and **FinOps Token Guard** — with automatic `/v1/models` discovery and modular REST/MCP authentication.

---

## L1–L3 Orchestration, Policy Gate & Knowledge Flow

```mermaid
flowchart LR
  IN["Alert / Case Question / Hunt"] --> RAG["[1] Internal RAG Knowledge Base<br/>Upload Runbooks / Advisories (Chroma/ClickHouse)"]
  RAG -->|"Gap in Internal Docs"| WEB["[2] Optional Web Intel Fallback<br/>NVD API v2 · OSV.dev · GitHub Advisories"]
  IN --> L1["L1 Triage Slot (Fast/Low-Cost)<br/>Verdict + Confidence + Dedup 900s"]
  L1 -->|"Escalate / High Risk"| L2["L2 Specialist Agents<br/>EDR · NDR · Exposure · Scoped MCP Tools"]
  L2 --> L3["L3 Lead Investigation / Manager<br/>Hypothesis · Would Settle It · HITL Proposal"]
  L3 --> FIN{"FinOps Budget Guard<br/>USD & Token Cap"}
  FIN -->|"Safe"| GATE["Policy Gate & HITL Approval<br/>Protected Assets · Safe-Stop"]
```

---

## Dynamic Model Discovery & Split Integration Forms

### 1. Automatic Endpoint Model Discovery (`Settings → AI & Model Portfolio`)
**What it can do:** Automatically queries `/v1/models` (OpenAI-compatible providers such as OpenRouter, vLLM, Groq, OpenAI, Gemini OpenAI-compat) or `/api/tags` (local Ollama) so operators select verified models from dropdowns without typing model slugs manually. Custom AI Agents reference connected endpoints as a single source of truth.

**How to configure:**
1. Open **Platform → Settings → AI & Model Portfolio**.
2. Fill in **Default AI Base URL** and **API Key** (or **Frontier** / **Local Private Ollama** slots).
3. Click **Discover Models** or **Test AI Connection** — the model dropdowns across Settings and **Playbooks & Agents** immediately populate with all discovered models.

### 2. Split Connector Forms & Dynamic Auth (`Platform → Settings` & `Integrations & Seams`)
**What it can do:** Separates **REST API**, **MCP Server**, **SIEM / NDR**, and **Containment / Webhook** configurations into purpose-built forms with modular authentication:
- **OAuth 2.0 Client Credentials**: automatic token acquisition, caching, and expiry refresh.
- **Static Token / API Key / Basic Auth**: Bearer tokens or custom headers (`X-API-Key`).
- **Session / Rotating Tokens**: short-TTL login endpoints with automatic token refresh and single transparent retry on `HTTP 401 Unauthorized`.

**How to use it:**
1. Open **Platform → Integrations & Seams** (or **Settings → Connectors & Automation**).
2. Choose connector type (`REST API (Pull)` or `MCP (JSON-RPC)`), configure the **Authentication Mode** (`none`, `static_token`, `oauth2`, `rotating_session`), and click **Test Auth** to verify token acquisition before saving.

---

## Custom Agents, `SKILL.md` SOPs, RAG & FinOps Guard

Under **Agentic SOC → Playbooks & Agents**:
1. **L1–L3 Custom AI Agents:** Assign a dedicated **Model Slot** (`triage`, `investigation`, `frontier`, `local_private`), **Tenant Scope**, bound **`SKILL.md` SOPs**, and scoped **Read-Only Tool Allowlists** (e.g., an NDR network engineer agent sees ExtraHop/NDR tools only, while an EDR specialist sees command/syscall/IOA tools).
2. **SKILL.md Playbooks:** Load built-in templates (*Alert Triage SOP*, *EDR & IOA Hunt SOP*, *Ransomware Containment*, *Compliance Audit SOP*) or upload custom company Markdown SOPs.
3. **RAG Knowledge Base:** Ingest internal runbooks, network architecture notes, and whitelist rules into `rastrosoc.rag_chunks` for cited grounding; when knowledge is missing and permitted by policy, Web Intel queries external CVE/advisory feeds.
4. **FinOps Circuit Breaker:** Enforces daily USD and token budgets across auto-triage, `Ask Case Agent`, and bounded **Deep Hunt** sessions, with optional air-gapped **Local Private Ollama** fallback (`local_only` data residency).
