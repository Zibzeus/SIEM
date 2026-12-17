#!/usr/bin/env python3
"""Rastro Agentic SOC: Per-Source MCP Scopes, ClickHouse RAG Knowledge Base & Live Internet Intel Fallback."""
from collections import Counter
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
import ipaddress
import re
import socket
import subprocess
import urllib.parse
import uuid
import xml.etree.ElementTree as ET

import requests

from correlation_engine import utc_str_to_wib

WIB_TZ = timezone(timedelta(hours=7))

# ------------------------------------------------------------------ 1. Per-Source Native MCP Domain Scopes
MCP_DOMAIN_SCOPES = {
    "ndr": {
        "id": "ndr",
        "name": "ExtraHop / NDR MCP Server",
        "category": "NDR",
        "endpoint": "/rastro-mcp/ndr",
        "description": "Scoped strictly to Network Detection & Response (ExtraHop Reveal(x) detections, flow timelines, seam pulls).",
        "tools": ["list_extrahop_detections", "get_host_timeline", "pull_seam_context", "search_alerts"],
    },
    "edr": {
        "id": "edr",
        "name": "EDR & Kernel MCP Server",
        "category": "EDR",
        "endpoint": "/rastro-mcp/edr",
        "description": "Scoped strictly to Endpoint Detection & Response (sensor fleet, process/kernel telemetry, behavioral IOAs).",
        "tools": ["list_edr_agents", "search_process_commands", "scan_behavioral_ioas", "pull_seam_context"],
    },
    "itdr": {
        "id": "itdr",
        "name": "ITDR & Cloud Identity MCP Server",
        "category": "ITDR / Identity",
        "endpoint": "/rastro-mcp/itdr",
        "description": "Scoped strictly to Identity Threat Detection & Response (Entra/GWS/CloudTrail identity telemetry, entity RBA, TI).",
        "tools": ["list_cloud_k8s_alerts", "get_entity_risk_scores", "lookup_threat_intel", "pull_seam_context"],
    },
    "exposure": {
        "id": "exposure",
        "name": "Exposure, CWPP & PQC MCP Server",
        "category": "Exposure / PQC / CWPP",
        "endpoint": "/rastro-mcp/exposure",
        "description": "Scoped to CVE/KEV exposure management, attack surface drifts, CycloneDX PQC CBOM, and Kubernetes/Container CWPP.",
        "tools": ["get_exposure_summary", "list_exposure_findings", "list_exposure_drifts", "get_pqc_audit_summary", "list_cwpp_workloads"],
    },
    "siem": {
        "id": "siem",
        "name": "SIEM, MITRE, Reports & RAG/Web MCP Server",
        "category": "SIEM / Knowledge",
        "endpoint": "/rastro-mcp/siem",
        "description": "Core SIEM search, MITRE ATT&CK matrix, retrospection rules, investigations, compliance, unified reports, RAG & Web intel.",
        "tools": [
            "search_alerts",
            "get_mitre_matrix",
            "run_retrospection",
            "list_cases",
            "run_ioc_sweep",
            "get_compliance_posture",
            "get_unified_platform_report",
            "search_rag_docs",
            "web_search_intel",
        ],
    },
}


def resolve_allowed_tools_for_scopes(mcp_scopes, explicit_tools=None):
    """Return strict tool allowlist constrained by an agent's allowed MCP server scopes."""
    scopes = [str(s).strip().lower() for s in (mcp_scopes or []) if str(s).strip()]
    if not scopes:
        scopes = list(MCP_DOMAIN_SCOPES.keys())
    scope_tools = []
    seen = set()
    for sc in scopes:
        meta = MCP_DOMAIN_SCOPES.get(sc)
        if not meta:
            continue
        for t in meta.get("tools") or []:
            if t not in seen:
                seen.add(t)
                scope_tools.append(t)

    if explicit_tools:
        filtered = [t for t in explicit_tools if t in seen]
        return filtered if filtered else scope_tools[:4]
    return scope_tools


def _is_metadata_blocked(url):
    try:
        u = urllib.parse.urlparse(str(url or "").strip())
        if u.scheme not in ("http", "https"):
            return True
        host = (u.hostname or "").strip().lower()
        if not host:
            return True
        if host in ("169.254.169.254", "metadata.google.internal", "169.254.170.2"):
            return True
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_link_local:
                return True
        except ValueError:
            try:
                resolved = socket.gethostbyname(host)
                if ipaddress.ip_address(resolved).is_link_local:
                    return True
            except Exception:
                pass
        return False
    except Exception:
        return True


def _is_public_web_url(url):
    try:
        u = urllib.parse.urlparse(str(url or "").strip())
        if u.scheme not in ("http", "https"):
            return False
        host = (u.hostname or "").strip().lower()
        if not host or host in ("localhost", "127.0.0.1", "::1"):
            return False
        try:
            ip = ipaddress.ip_address(host)
            return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved)
        except ValueError:
            return True
    except Exception:
        return False


def discover_remote_mcp_tools(server_cfg, timeout=8):
    """Query an external MCP JSON-RPC 2.0 server (`tools/list`), blocking metadata SSRF."""
    from connector_auth import authenticated_request

    url = str((server_cfg or {}).get("url") or "").strip()
    if _is_metadata_blocked(url):
        return {"ok": False, "error": "Invalid or metadata-blocked MCP URL", "tools": []}
    try:
        r, auth_meta = authenticated_request(
            "POST",
            url,
            server_cfg,
            headers={"Content-Type": "application/json"},
            json_body={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            verify=bool((server_cfg or {}).get("verify_tls", True)),
            timeout=timeout,
        )
        if r.status_code >= 400:
            return {"ok": False, "error": f"HTTP {r.status_code}: {r.text[:240]}", "tools": [], "auth_meta": auth_meta}
        body = r.json()
        tools = ((body.get("result") or {}).get("tools")) or []
        return {"ok": True, "tools": tools, "count": len(tools), "auth_meta": auth_meta}
    except Exception as e:
        return {"ok": False, "error": str(e), "tools": []}


def call_remote_mcp_tool(server_cfg, tool_name, arguments=None, timeout=12):
    """Invoke a read-only tool on an external MCP JSON-RPC 2.0 server."""
    from connector_auth import authenticated_request

    url = str((server_cfg or {}).get("url") or "").strip()
    if _is_metadata_blocked(url):
        return {"ok": False, "error": "Blocked MCP URL"}
    try:
        r, auth_meta = authenticated_request(
            "POST",
            url,
            server_cfg,
            headers={"Content-Type": "application/json"},
            json_body={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": arguments or {}},
            },
            verify=bool((server_cfg or {}).get("verify_tls", True)),
            timeout=timeout,
        )
        if r.status_code >= 400:
            return {"ok": False, "error": f"HTTP {r.status_code}: {r.text[:240]}", "auth_meta": auth_meta}
        body = r.json()
        res = body.get("result") or {}
        if res.get("isError"):
            return {"ok": False, "error": str(res.get("content") or "MCP tool error")[:300]}
        content = res.get("content") or []
        txt = "\n".join(str(c.get("text") or "") for c in content if isinstance(c, dict))
        return {"ok": True, "server": server_cfg.get("name") or server_cfg.get("id"), "tool": tool_name, "output": txt[:2000], "auth_meta": auth_meta}
    except Exception as e:
        return {"ok": False, "error": str(e)}


# ------------------------------------------------------------------ 2. RAG Knowledge Base Engine (ClickHouse)
def _utc_ms_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def _sql_str(val):
    s = str(val or "").replace("\\", "\\\\").replace("'", "\\'")
    return f"'{s}'"


def init_rag_tables(ch_query):
    """Create ClickHouse tables for RastroSOC RAG documents and chunks if absent."""
    ddl_docs = """
    CREATE TABLE IF NOT EXISTS rastrosoc.rag_documents
    (
        `doc_id` String,
        `tenant_id` String,
        `title` String,
        `filename` String,
        `category` LowCardinality(String),
        `domain_tags` Array(String),
        `source_type` LowCardinality(String),
        `chunk_count` UInt16,
        `char_count` UInt32,
        `content_preview` String CODEC(ZSTD(3)),
        `uploaded_by` String,
        `created_at` DateTime64(3, 'UTC'),
        `updated_at` DateTime64(3, 'UTC')
    )
    ENGINE = ReplacingMergeTree(updated_at)
    ORDER BY doc_id
    SETTINGS index_granularity = 8192
    """
    ddl_chunks = """
    CREATE TABLE IF NOT EXISTS rastrosoc.rag_chunks
    (
        `chunk_id` String,
        `doc_id` String,
        `tenant_id` String,
        `doc_title` String,
        `category` LowCardinality(String),
        `domain_tags` Array(String),
        `chunk_idx` UInt16,
        `chunk_text` String CODEC(ZSTD(6)),
        `keywords` Array(String),
        `created_at` DateTime64(3, 'UTC')
    )
    ENGINE = MergeTree
    ORDER BY (doc_id, chunk_idx)
    SETTINGS index_granularity = 8192
    """
    ch_query(ddl_docs, fmt=None)
    ch_query(ddl_chunks, fmt=None)


class _TextExtractorHTMLParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []
        self._skip = False

    def handle_starttag(self, tag, attrs):
        if tag.lower() in ("script", "style", "noscript"):
            self._skip = True

    def handle_endtag(self, tag):
        if tag.lower() in ("script", "style", "noscript"):
            self._skip = False

    def handle_data(self, data):
        if not self._skip and data and data.strip():
            self.parts.append(data.strip())


def extract_text_from_upload(filename, raw_bytes):
    """Extract clean readable text from uploaded MD, TXT, JSON, YAML, HTML, or PDF documents."""
    fname = str(filename or "").strip()
    ext = ("." + fname.rsplit(".", 1)[-1].lower()) if "." in fname else ""
    if ext == ".pdf":
        try:
            proc = subprocess.run(
                ["/usr/bin/pdftotext", "-enc", "UTF-8", "-", "-"],
                input=raw_bytes,
                capture_output=True,
                timeout=15,
            )
            if proc.returncode == 0 and proc.stdout:
                txt = proc.stdout.decode("utf-8", errors="replace").strip()
                if txt:
                    return txt, "pdf"
        except Exception:
            pass
        decoded = raw_bytes.decode("utf-8", errors="ignore")
        return re.sub(r"\s+", " ", decoded).strip()[:120000], "pdf"

    text = raw_bytes.decode("utf-8", errors="replace")
    if ext in (".html", ".htm"):
        parser = _TextExtractorHTMLParser()
        parser.feed(text)
        return "\n".join(parser.parts), "html"
    if ext == ".md":
        return text, "markdown"
    if ext in (".yaml", ".yml"):
        return text, "yaml"
    if ext == ".json":
        return text, "json"
    return text, "text"


def chunk_text(text, chunk_size=900, overlap=150):
    """Split document text into overlapping semantic chunks."""
    clean = re.sub(r"\r\n?", "\n", str(text or "")).strip()
    if not clean:
        return []
    clean = re.sub(r"\n{3,}", "\n\n", clean)
    chunks = []
    n = len(clean)
    pos = 0
    step_guard = max(120, chunk_size - overlap)
    while pos < n and len(chunks) < 250:
        end = min(n, pos + chunk_size)
        if end < n:
            br = max(clean.rfind("\n\n", pos + 200, end), clean.rfind("\n", pos + 250, end), clean.rfind(". ", pos + 250, end))
            if br > pos + 150:
                end = br + 1
        piece = clean[pos:end].strip()
        if piece:
            chunks.append(piece)
        if end >= n:
            break
        pos = max(pos + step_guard, end - overlap)
    return chunks


_STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "into", "when", "where", "which",
    "what", "your", "their", "about", "have", "will", "been", "were", "only", "also",
    "dan", "yang", "untuk", "dengan", "dari", "pada", "atau", "jika", "bisa", "adalah",
    "akan", "tidak", "itu", "ini", "ke", "di", "saat", "oleh", "sebagai", "sudah",
}


def _tokenize_terms(text):
    tokens = re.findall(r"[a-z0-9][a-z0-9._:/-]{1,48}", str(text or "").lower())
    out = []
    for t in tokens:
        t = t.strip("._:/-")
        if len(t) >= 2 and t not in _STOPWORDS:
            out.append(t)
    return out


def _extract_keywords(text, limit=28):
    counts = Counter(_tokenize_terms(text))
    return [k for k, _ in counts.most_common(limit)]


def ingest_rag_document(
    ch_query,
    ch_insert,
    title,
    content,
    category="sop_playbook",
    domain_tags=None,
    filename="",
    source_type="markdown",
    tenant_id="rastro-hq",
    uploaded_by="admin",
):
    """Chunk and index a knowledge base document into ClickHouse RAG tables."""
    init_rag_tables(ch_query)
    clean_content = str(content or "").strip()
    if not clean_content:
        raise ValueError("Document content is empty")
    tags = [str(x).strip().lower() for x in (domain_tags or []) if str(x).strip()]
    if not tags:
        tags = ["siem"]
    chunks = chunk_text(clean_content)
    doc_id = "rag-" + uuid.uuid4().hex[:10]
    now_s = _utc_ms_now()

    doc_row = {
        "doc_id": doc_id,
        "tenant_id": str(tenant_id or "rastro-hq"),
        "title": str(title or filename or doc_id).strip()[:180],
        "filename": str(filename or "")[:180],
        "category": str(category or "sop_playbook").strip().lower(),
        "domain_tags": tags,
        "source_type": str(source_type or "markdown").strip().lower(),
        "chunk_count": len(chunks),
        "char_count": len(clean_content),
        "content_preview": clean_content[:600],
        "uploaded_by": str(uploaded_by or "admin"),
        "created_at": now_s,
        "updated_at": now_s,
    }
    chunk_rows = []
    for idx, ck in enumerate(chunks):
        chunk_rows.append({
            "chunk_id": f"{doc_id}-c{idx}",
            "doc_id": doc_id,
            "tenant_id": doc_row["tenant_id"],
            "doc_title": doc_row["title"],
            "category": doc_row["category"],
            "domain_tags": tags,
            "chunk_idx": idx,
            "chunk_text": ck,
            "keywords": _extract_keywords(f"{doc_row['title']} {' '.join(tags)} {ck}"),
            "created_at": now_s,
        })

    ch_insert("rastrosoc.rag_documents", [doc_row])
    if chunk_rows:
        ch_insert("rastrosoc.rag_chunks", chunk_rows)
    doc_row["created_at_wib"] = utc_str_to_wib(now_s)
    return doc_row


def list_rag_documents(ch_query, tenant_id=None, limit=100):
    init_rag_tables(ch_query)
    where = ""
    params = {}
    if tenant_id and tenant_id != "*":
        where = "WHERE (tenant_id = {tid:String} OR tenant_id = '*' OR tenant_id = 'rastro-hq')"
        params["tid"] = tenant_id
    rows = (
        ch_query(
            f"SELECT doc_id, tenant_id, title, filename, category, domain_tags, source_type, "
            f"chunk_count, char_count, content_preview, uploaded_by, "
            f"toString(created_at) AS created_at, toString(updated_at) AS updated_at "
            f"FROM rastrosoc.rag_documents FINAL {where} "
            f"ORDER BY updated_at DESC LIMIT {int(limit)}",
            params,
        ).get("data")
        or []
    )
    for r in rows:
        r["created_at_wib"] = utc_str_to_wib(r.get("created_at"))
        r["updated_at_wib"] = utc_str_to_wib(r.get("updated_at"))
    return rows


def get_rag_document(ch_query, doc_id):
    init_rag_tables(ch_query)
    rows = (
        ch_query(
            "SELECT doc_id, tenant_id, title, filename, category, domain_tags, source_type, "
            "chunk_count, char_count, content_preview, uploaded_by, toString(created_at) AS created_at "
            "FROM rastrosoc.rag_documents FINAL WHERE doc_id = {did:String} LIMIT 1",
            {"did": str(doc_id)},
        ).get("data")
        or []
    )
    if not rows:
        return None
    doc = rows[0]
    doc["created_at_wib"] = utc_str_to_wib(doc.get("created_at"))
    chunks = (
        ch_query(
            "SELECT chunk_idx, chunk_text FROM rastrosoc.rag_chunks "
            "WHERE doc_id = {did:String} ORDER BY chunk_idx ASC LIMIT 250",
            {"did": str(doc_id)},
        ).get("data")
        or []
    )
    doc["chunks"] = chunks
    return doc


def delete_rag_document(ch_query, doc_id):
    init_rag_tables(ch_query)
    ch_query("ALTER TABLE rastrosoc.rag_chunks DELETE WHERE doc_id = {did:String} SETTINGS mutations_sync = 1", {"did": str(doc_id)}, fmt=None)
    ch_query("ALTER TABLE rastrosoc.rag_documents DELETE WHERE doc_id = {did:String} SETTINGS mutations_sync = 1", {"did": str(doc_id)}, fmt=None)
    return True


def search_rag_chunks(ch_query, query, tenant_id=None, domain_tags=None, top_k=5):
    """Hybrid lexical + keyword + domain-tag RAG retrieval over ClickHouse rag_chunks."""
    init_rag_tables(ch_query)
    q = str(query or "").strip()
    q_terms = _tokenize_terms(q)
    if not q_terms:
        return {"query": q, "total_docs_searched": 0, "best_score": 0.0, "hits": []}

    clauses = []
    params = {}
    if tenant_id and tenant_id != "*":
        clauses.append("(tenant_id = {tid:String} OR tenant_id = '*' OR tenant_id = 'rastro-hq')")
        params["tid"] = tenant_id
    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""

    rows = (
        ch_query(
            f"SELECT chunk_id, doc_id, doc_title, category, domain_tags, chunk_idx, chunk_text, keywords "
            f"FROM rastrosoc.rag_chunks {where_sql} LIMIT 2500",
            params,
        ).get("data")
        or []
    )
    if not rows:
        return {"query": q, "total_docs_searched": 0, "best_score": 0.0, "hits": []}

    req_tags = {str(t).strip().lower() for t in (domain_tags or []) if str(t).strip()}
    q_set = set(q_terms)
    q_lower = q.lower()
    cve_ids = [m.lower() for m in re.findall(r"\bCVE-\d{4}-\d{4,7}\b", q, re.I)]
    mitre_ids = [m.lower() for m in re.findall(r"\bT\d{4}(?:\.\d{3})?\b", q, re.I)]

    doc_ids = set()
    scored = []
    for r in rows:
        doc_ids.add(r.get("doc_id"))
        text_l = str(r.get("chunk_text") or "").lower()
        title_l = str(r.get("doc_title") or "").lower()
        kw_set = set(str(x).lower() for x in (r.get("keywords") or []))
        row_tags = set(str(x).lower() for x in (r.get("domain_tags") or []))

        hay_terms = set(_tokenize_terms(f"{title_l} {text_l}"))
        overlap = len(q_set & (hay_terms | kw_set))
        if overlap == 0 and not any(c in text_l for c in cve_ids):
            continue

        cov = overlap / max(1.0, min(6.0, float(len(q_set))))
        title_hits = sum(1 for t in q_set if t in title_l) / max(1.0, min(4.0, float(len(q_set))))
        phrase_bonus = 0.28 if len(q_lower) >= 6 and q_lower in text_l else 0.0
        exact_id_bonus = 0.35 if (any(c in text_l for c in cve_ids) or any(m in text_l for m in mitre_ids)) else 0.0
        tag_bonus = 0.15 if (req_tags and (req_tags & row_tags)) else 0.0
        tf_boost = sum(min(3, text_l.count(t)) for t in q_set) / (max(1.0, len(q_set)) * 3.0)

        score = round(min(1.0, cov * 0.45 + tf_boost * 0.20 + title_hits * 0.20 + phrase_bonus + exact_id_bonus + tag_bonus), 3)
        if score >= 0.14:
            scored.append({
                "doc_id": r.get("doc_id") or "",
                "doc_title": r.get("doc_title") or "",
                "category": r.get("category") or "",
                "domain_tags": r.get("domain_tags") or [],
                "chunk_idx": int(r.get("chunk_idx") or 0),
                "score": score,
                "snippet": str(r.get("chunk_text") or "")[:550],
            })

    scored.sort(key=lambda x: x["score"], reverse=True)
    # Deduplicate multiple adjacent chunks from the same doc only after top-2 per doc
    per_doc = {}
    final_hits = []
    for h in scored:
        cnt = per_doc.get(h["doc_id"], 0)
        if cnt >= 2:
            continue
        per_doc[h["doc_id"]] = cnt + 1
        final_hits.append(h)
        if len(final_hits) >= int(top_k or 5):
            break

    best_score = final_hits[0]["score"] if final_hits else 0.0
    return {
        "query": q,
        "total_docs_searched": len(doc_ids),
        "best_score": best_score,
        "hits": final_hits,
    }


# ------------------------------------------------------------------ 3. Live Internet Search Fallback
def should_trigger_web_fallback(query, rag_result=None, mode="auto"):
    """Decide whether to query live Internet intel sources to supplement static LLM + RAG knowledge."""
    m = str(mode or "auto").strip().lower()
    if m == "off":
        return False, "disabled"
    if m == "always":
        return True, "forced_by_operator"

    q = str(query or "")
    if re.search(r"\bCVE-20(2[3-9]|3\d)-\d{4,7}\b", q, re.I):
        return True, "recent_cve_lookup"
    if re.search(r"\b(latest|terbaru|recent|2025|2026|zero[- ]?day|0-?day|advisory|patch|exploit|cisa\s+kev)\b", q, re.I):
        return True, "fresh_threat_intel_keyword"
    hits = (rag_result or {}).get("hits") or []
    best = float((rag_result or {}).get("best_score") or 0.0)
    if not hits or best < 0.30:
        return True, "rag_coverage_low"
    return False, "covered_by_rag"


def _domain_allowed(url, allowed_domains, blocked_domains):
    try:
        host = (urllib.parse.urlparse(url).hostname or "").lower()
    except Exception:
        return False
    if not host:
        return False
    for bd in blocked_domains or []:
        b = str(bd).strip().lower()
        if b and (host == b or host.endswith("." + b)):
            return False
    if allowed_domains:
        for ad in allowed_domains:
            a = str(ad).strip().lower()
            if a and (host == a or host.endswith("." + a)):
                return True
        return False
    return True


def web_search_intel(query, cfg=None, max_results=5):
    """Query public live Internet security advisories & search results safely with SSRF + Policy domain filtering."""
    cfg = cfg or {}
    wcfg = cfg.get("web_intel") or {}
    if wcfg.get("enabled") is False:
        return {"ok": False, "blocked": True, "reason": "Live Internet search disabled in Policy/Settings", "query": query, "sources_queried": [], "results": []}

    allowed_doms = [str(x).strip().lower() for x in (wcfg.get("allowed_domains") or []) if str(x).strip()]
    blocked_doms = [str(x).strip().lower() for x in (wcfg.get("blocked_domains") or []) if str(x).strip()]
    q = str(query or "").strip()
    if not q:
        return {"ok": False, "query": q, "sources_queried": [], "results": []}

    results = []
    sources_queried = []
    seen_urls = set()

    def add_item(title, url, snippet, source, published=""):
        u = str(url or "").strip()
        if not u or u in seen_urls:
            return
        if not _is_public_web_url(u):
            return
        if not _domain_allowed(u, allowed_doms, blocked_doms):
            return
        seen_urls.add(u)
        results.append({
            "title": str(title or u)[:160],
            "url": u,
            "snippet": re.sub(r"<[^>]+>", " ", str(snippet or "")).strip()[:420],
            "source": source,
            "published": str(published or "")[:32],
        })

    # Optional provider: Tavily API or SearXNG if user configured it
    prov = str(wcfg.get("provider") or "builtin").strip().lower()
    if prov == "tavily" and wcfg.get("api_key"):
        try:
            sources_queried.append("Tavily Search")
            r = requests.post(
                "https://api.tavily.com/search",
                json={"api_key": wcfg["api_key"], "query": q, "max_results": max_results, "search_depth": "basic"},
                timeout=8,
            )
            if r.status_code == 200:
                for it in (r.json().get("results") or []):
                    add_item(it.get("title"), it.get("url"), it.get("content"), "Tavily")
        except Exception:
            pass
    elif prov == "searxng" and wcfg.get("searxng_url"):
        sx_url = str(wcfg["searxng_url"]).rstrip("/")
        if not _is_metadata_blocked(sx_url):
            try:
                sources_queried.append("SearXNG")
                r = requests.get(f"{sx_url}/search", params={"q": q, "format": "json"}, timeout=8)
                if r.status_code == 200:
                    for it in (r.json().get("results") or [])[:max_results]:
                        add_item(it.get("title"), it.get("url"), it.get("content"), "SearXNG")
            except Exception:
                pass

    # Authoritative CVE lookup via NVD API v2 & OSV.dev when a CVE ID is present
    cves = re.findall(r"\bCVE-\d{4}-\d{4,7}\b", q, re.I)
    for cve_id in cves[:2]:
        cve_u = cve_id.upper()
        try:
            sources_queried.append("NVD API v2")
            r = requests.get(f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_u}", headers={"User-Agent": "RastroSOC/1.4"}, timeout=7)
            if r.status_code == 200:
                vulns = r.json().get("vulnerabilities") or []
                if vulns:
                    cobj = vulns[0].get("cve") or {}
                    descs = cobj.get("descriptions") or []
                    en_desc = next((d.get("value") for d in descs if d.get("lang") == "en"), (descs[0].get("value") if descs else ""))
                    pub = cobj.get("published") or ""
                    add_item(f"{cve_u} — NVD Advisory", f"https://nvd.nist.gov/vuln/detail/{cve_u}", en_desc, "NVD", pub)
        except Exception:
            pass
        try:
            sources_queried.append("OSV.dev")
            r = requests.get(f"https://api.osv.dev/v1/vulns/{cve_u}", timeout=6)
            if r.status_code == 200:
                ov = r.json()
                add_item(
                    f"{cve_u} — {ov.get('summary') or 'OSV.dev Vulnerability'}",
                    f"https://osv.dev/vulnerability/{cve_u}",
                    ov.get("details") or ov.get("summary") or "",
                    "OSV.dev",
                    ov.get("published") or "",
                )
        except Exception:
            pass

    # Live general security web search via Bing RSS (fast, unauthenticated, reliable)
    if len(results) < max_results:
        try:
            sources_queried.append("Web Search (Bing)")
            r = requests.get(
                "https://www.bing.com/search",
                params={"q": q, "format": "rss"},
                headers={"User-Agent": "Mozilla/5.0 RastroSOC/1.4"},
                timeout=7,
            )
            if r.status_code == 200 and r.text.strip().startswith("<"):
                raw_xml = r.text
                if "<!DOCTYPE" in raw_xml.upper() or "<!ENTITY" in raw_xml.upper():
                    raw_xml = ""
                # DOCTYPE/ENTITY rejected above before parsing RSS XML
                root = ET.fromstring(raw_xml) if raw_xml else ET.Element("empty")  # nosec B314
                for item in root.findall(".//item")[: max_results * 2]:
                    t = (item.findtext("title") or "").strip()
                    lk = (item.findtext("link") or "").strip()
                    desc = (item.findtext("description") or "").strip()
                    pub = (item.findtext("pubDate") or "").strip()
                    add_item(t, lk, desc, "Bing Web", pub)
                    if len(results) >= max_results:
                        break
        except Exception:
            pass

    # GitHub Advisories supplement for CVE/exploit/vulnerability queries when still below max_results
    if len(results) < max_results and (cves or re.search(r"\b(cve|exploit|advisory|patch|vulnerability|malware|ransomware)\b", q, re.I)):
        try:
            sources_queried.append("GitHub Advisories")
            r = requests.get(
                "https://api.github.com/advisories",
                params={"per_page": 5, **({"cve_id": cves[0].upper()} if cves else {})},
                headers={"User-Agent": "RastroSOC/1.4", "Accept": "application/vnd.github+json"},
                timeout=6,
            )
            if r.status_code == 200 and isinstance(r.json(), list):
                for adv in r.json():
                    add_item(
                        f"{adv.get('cve_id') or adv.get('ghsa_id')} — {adv.get('summary')}",
                        adv.get("html_url"),
                        adv.get("description") or adv.get("summary") or "",
                        "GitHub Advisory",
                        adv.get("published_at") or "",
                    )
                    if len(results) >= max_results:
                        break
        except Exception:
            pass

    return {
        "ok": True,
        "query": q,
        "sources_queried": list(dict.fromkeys(sources_queried)),
        "results": results[: int(max_results or 5)],
    }
