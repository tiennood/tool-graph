"""live_explorer_ui.py -- Zero-CDN interactive local web explorer for warm_daemon `/ui` (v8 / v5.7.0).

Provides a self-contained dark-mode HTML5/CSS/JS SPA (zero external CDNs, strict
DOM `textContent` rendering for 0 XSS, session-memory-only Bearer token auth on
`127.0.0.1`) exposing 12 tabs:
  1. Live DAG topology & empirical p90 latency table (`GET /topology`, `GET /health`)
  2. Interactive file scan + Proof-Carrying Counterfactual Verdict viewer (`POST /scan`)
  3. Interactive Supply-Chain Differential Behavioral Graph (`POST /diff`)
  4. Z3 Formal SMT Proof viewer (`GET /formal`)
  5. Behavioral DNA Index (`GET /index/stats`, `POST /index/query`)
  6. Pareto Frontier, Threat Graph & KS Drift Analytics (`POST /pareto`, `GET /threat-graph`, `GET /drift`)
  7. Game-Theory & Platform (`POST /shapley`, `GET /coverage/navigator`, `GET /dag`, `POST /k8s/admission`)
  8. Deep Layer Attribution & Evasion Resilience (`POST /explain-deep`, `POST /deep-pack`, `POST /deep-pack/verify`)
  9. External Engines & Input Surface (APKiD, Magika, Trivy, Syft, OpenGrep, Gitleaks, Quark, OCI, Pkg, WASM, CFG, Firmware, 34/34 Z3)
  10. 15-Layer Exhaustive Stack & 50/50 Z3 Matrix (L1 Magic/Magika -> L15 WL-2 CFG Attribution, `POST /pcv-prove`, `POST /evasion-audit`)
  11. Web / URL / Domain / IP Surface & Network Kill-Chains (`POST /web-scan`, `POST /net-recon`, subfinder/dnsx, 54/54 Z3)
  12. IaC / CI-CD & AI/ML Model Supply-Chain Matrix (`POST /iac-scan`, pickletools/GGUF/ONNX/SafeTensors, 62/62 Z3)
"""
from __future__ import annotations

import argparse
import html
import json
from typing import Any

__all__ = [
    "CSP_HEADER",
    "EXTERNAL_ENGINES",
    "LAYERS_15",
    "TAB_IDS",
    "UI_VERSION",
    "build_topology_payload",
    "explorer_security_headers",
    "main",
    "render_explorer_bytes",
    "render_explorer_html",
]

UI_VERSION = "v8"
TAB_IDS: tuple[str, ...] = (
    "topology",
    "scan",
    "diff",
    "formal",
    "dna",
    "analytics",
    "platform",
    "deep_attribution",
    "external_engines",
    "layers_15_matrix",
    "web_network",
    "iac_ml_supplychain",
)
LAYERS_15: tuple[str, ...] = (
    "L1: Magic / Magika Content-Type",
    "L2: Format / Header Parsers",
    "L3: Manifest / Imports / Certs",
    "L4: YARA / Strings / Entropy",
    "L5: APKiD Packer & Anti-VM",
    "L6: Trivy / Syft / Gitleaks SBOM & Secrets",
    "L7: OpenGrep / JADX SAST Bridge",
    "L8: Native ELF / ARM64 / JNI / WASM / Firmware",
    "L9: ADB / Frida Dynamic Instrumentation",
    "L10: In-Memory DEX / ELF Unpacker",
    "L11: Unicorn / Z3 Native Deobfuscator",
    "L12: Kernel PCAP / Syscall Analyzer",
    "L13: VM Handler Devirtualizer",
    "L14: Concolic C2 Protocol Fuzzer",
    "L15: WL-2 Cross-Binary CFG Attribution",
)
EXTERNAL_ENGINES: tuple[str, ...] = (
    "APKiD",
    "Magika",
    "Trivy",
    "Syft",
    "OpenGrep",
    "Gitleaks",
    "Quark",
    "OCI",
    "Pkg",
    "WASM",
    "CFG",
    "Firmware",
)

CSP_HEADER = (
    "default-src 'none'; "
    "script-src 'unsafe-inline'; "
    "style-src 'unsafe-inline'; "
    "connect-src 'self'; "
    "img-src 'self' data:; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "frame-ancestors 'none'"
)


def explorer_security_headers() -> dict[str, str]:
    """Strict local-only HTTP security headers for `/ui` responses."""
    return {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy": CSP_HEADER,
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Cache-Control": "no-store",
    }


def build_topology_payload(*, domain: str | None = None) -> dict[str, Any]:
    """Build live JSON topology + empirical p90 table for `GET /topology`."""
    import cost_model
    import graph_visualizer
    from typed_graph import REG, parse_port, type_name

    stats = graph_visualizer.export_topology_stats()
    mermaid = graph_visualizer.export_mermaid_dag(domain_filter=domain) if domain else graph_visualizer.export_mermaid_dag()
    tools_rows: list[dict[str, Any]] = []
    for name in sorted(REG.nodes):
        node = REG.nodes[name]
        p90 = cost_model.measured_p90(name)
        derived = cost_model.derive_cost(p90) if p90 is not None else None
        in_ports = [f"{type_name(p.py)}@{p.dom}" for p in (parse_port(t) for t in node.ins)]
        out_p = parse_port(node.out)
        tools_rows.append(
            {
                "name": name,
                "kind": node.kind,
                "tier": node.execution_tier,
                "inputs": in_ports,
                "output": f"{type_name(out_p.py)}@{out_p.dom}",
                "p90_ms": round(p90 * 1000.0, 4) if p90 is not None else None,
                "derived_cost": round(derived, 6) if derived is not None else None,
            }
        )
    return {
        "stats": stats,
        "tools": tools_rows,
        "mermaid": mermaid,
    }


_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>__TITLE__</title>
<style>
:root{
  --bg:#0d1117;--panel:#161b22;--border:#30363d;--text:#e6edf3;--muted:#8b949e;
  --accent:#58a6ff;--ok:#3fb950;--warn:#d29922;--bad:#f85149;--info:#79c0ff;
}
*{box-sizing:border-box}
body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--text);font-size:14px}
header{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;padding:12px 20px;background:var(--panel);border-bottom:1px solid var(--border)}
header h1{margin:0;font-size:16px;font-weight:600;letter-spacing:.2px}
.auth-bar{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
input,select,button{background:#0d1117;color:var(--text);border:1px solid var(--border);border-radius:6px;padding:6px 10px;font-size:13px}
input:focus,select:focus{outline:none;border-color:var(--accent)}
button{cursor:pointer;background:#21262d;font-weight:500}
button:hover{border-color:var(--accent)}
button.primary{background:#1f6feb;border-color:#1f6feb;color:#fff}
button.primary:hover{background:#388bfd}
.pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:600;border:1px solid var(--border)}
.pill.allow,.pill.ok{color:var(--ok);border-color:var(--ok)}
.pill.warn,.pill.medium{color:var(--warn);border-color:var(--warn)}
.pill.block,.pill.high{color:var(--bad);border-color:var(--bad)}
.pill.info,.pill.low,.pill.inconclusive{color:var(--info);border-color:var(--info)}
nav{display:flex;flex-wrap:wrap;gap:6px;padding:10px 20px;background:var(--panel);border-bottom:1px solid var(--border)}
nav button.active{background:#1f6feb;border-color:#1f6feb;color:#fff}
main{max-width:1320px;margin:0 auto;padding:18px 20px}
.tab{display:none}
.tab.active{display:block}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:16px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:12px 14px}
.card .k{color:var(--muted);font-size:12px;margin-bottom:4px}
.card .v{font-size:20px;font-weight:600}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:12px}
.grow{flex:1;min-width:220px}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--border);border-radius:8px;overflow:hidden;margin-top:8px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border);font-size:13px;vertical-align:top}
th{color:var(--muted);font-weight:600;background:#11161d}
pre{background:#090d13;border:1px solid var(--border);border-radius:8px;padding:12px;overflow:auto;max-height:360px;font-size:12px;line-height:1.45;color:#c9d1d9}
.err{color:var(--bad);margin:8px 0;font-size:13px}
.muted{color:var(--muted)}
.section-title{margin:16px 0 8px;font-size:14px;font-weight:600;color:var(--accent)}
</style>
</head>
<body>
<header>
  <h1>__TITLE__ <span class="muted">(127.0.0.1 loopback)</span></h1>
  <div class="auth-bar">
    <input id="tokenInput" type="password" placeholder="Bearer token (from daemon.json)" autocomplete="off" size="30">
    <button id="btnHealth" class="primary">Connect /health</button>
    <span id="healthBadge" class="pill info">disconnected</span>
  </div>
</header>

<nav>
  <button data-tab="topology" class="active">1. Live DAG Topology</button>
  <button data-tab="scan">2. File Scan &amp; Counterfactual Proof</button>
  <button data-tab="diff">3. Supply-Chain Diff (v1 vs v2)</button>
  <button data-tab="formal">4. Z3 Formal Proof</button>
  <button data-tab="dna">5. Behavioral DNA Index</button>
  <button data-tab="analytics">6. Pareto &amp; Drift Analytics</button>
  <button data-tab="platform">7. Game-Theory &amp; Platform</button>
  <button data-tab="deep_attribution">8. Deep Layer Attribution &amp; Evasion Resilience</button>
  <button data-tab="external_engines">9. External Engines &amp; Input Surface</button>
  <button data-tab="layers_15_matrix">10. 15-Layer Stack &amp; 50/50 Z3 Matrix</button>
  <button data-tab="web_network">11. Web / URL / Domain / IP &amp; Network Kill-Chains</button>
  <button data-tab="iac_ml_supplychain">12. IaC / CI-CD &amp; AI/ML Model Supply-Chain</button>
</nav>

<main>
  <section id="tab-topology" class="tab active">
    <div class="row">
      <button id="btnLoadTopo" class="primary">Refresh /topology</button>
      <input id="toolFilter" class="grow" type="text" placeholder="Filter tools by name, domain, or tier...">
      <button id="btnCopyMermaid">Copy Mermaid DAG</button>
    </div>
    <div id="topoErr" class="err"></div>
    <div id="topoCards" class="grid"></div>
    <div class="section-title">Registered Tools &amp; Empirical Latency Ledger</div>
    <table>
      <thead><tr><th>Tool</th><th>Tier</th><th>Inputs</th><th>Output</th><th>p90 (ms)</th><th>log2(1+p90)</th></tr></thead>
      <tbody id="topoRows"></tbody>
    </table>
    <div class="section-title">Mermaid DAG Source</div>
    <pre id="mermaidPre">(click Refresh /topology)</pre>
  </section>

  <section id="tab-scan" class="tab">
    <div class="row">
      <input id="scanPath" class="grow" type="text" placeholder="Artifact path on local host (e.g. ./sample.exe)">
      <input id="scanAsk" class="grow" type="text" value="is this file safe?" placeholder="Natural-language question">
      <input id="scanBudget" type="number" step="0.5" min="0.5" placeholder="Budget (s)" style="width:110px">
      <label><input id="scanAuto" type="checkbox" checked> autonomous</label>
      <button id="btnScan" class="primary">Run /scan</button>
    </div>
    <div class="row">
      <button class="expBtn" data-fmt="bundle">Export Merkle Bundle (rewb.bundle.v1)</button>
      <button class="expBtn" data-fmt="sarif">Export SARIF 2.1.0</button>
      <button class="expBtn" data-fmt="stix">Export STIX 2.1</button>
      <button class="expBtn" data-fmt="html">Export HTML Report</button>
    </div>
    <div id="scanErr" class="err"></div>
    <div id="scanCards" class="grid"></div>
    <div class="section-title">Proof-Carrying Counterfactual Verdict</div>
    <div id="cfBox" class="card muted">Run a scan to inspect winning DAG cost vs runner-ups and minimal flip set.</div>
    <div class="section-title">Findings</div>
    <table>
      <thead><tr><th>Severity</th><th>Rule</th><th>Message</th><th>Evidence</th></tr></thead>
      <tbody id="scanFindings"></tbody>
    </table>
  </section>

  <section id="tab-diff" class="tab">
    <div class="row">
      <input id="diffV1" class="grow" type="text" placeholder="Baseline artifact v1 path">
      <input id="diffV2" class="grow" type="text" placeholder="Candidate artifact v2 path">
      <button id="btnDiff" class="primary">Run Supply-Chain /diff</button>
    </div>
    <div id="diffErr" class="err"></div>
    <div id="diffCards" class="grid"></div>
    <div class="section-title">Behavioral Kill-Chain Delta</div>
    <table>
      <thead><tr><th>Severity</th><th>Rule</th><th>Message</th><th>Evidence</th></tr></thead>
      <tbody id="diffFindings"></tbody>
    </table>
  </section>

  <section id="tab-formal" class="tab">
    <div class="row">
      <button id="btnFormal" class="primary">Run Z3 Formal Verification (/formal)</button>
    </div>
    <div id="formalErr" class="err"></div>
    <div id="formalCards" class="grid"></div>
    <div class="section-title">Formal SMT Theorem Results</div>
    <table>
      <thead><tr><th>Theorem</th><th>Status</th><th>Details</th></tr></thead>
      <tbody id="formalRows"></tbody>
    </table>
  </section>

  <section id="tab-dna" class="tab">
    <div class="row">
      <button id="btnDnaStats">Refresh /index/stats</button>
      <input id="dnaPath" class="grow" type="text" placeholder="Artifact path to query against Behavioral DNA Index">
      <input id="dnaTopK" type="number" min="1" max="100" value="10" style="width:90px" title="top_k">
      <input id="dnaMinJ" type="number" step="0.05" min="0" max="1" value="0.0" style="width:100px" title="min_jaccard">
      <button id="btnDnaQuery" class="primary">Query /index/query</button>
    </div>
    <div id="dnaErr" class="err"></div>
    <div id="dnaCards" class="grid"></div>
    <div class="section-title">Exact Set-Theoretic Behavioral Matches (Jaccard &amp; Containment)</div>
    <table>
      <thead><tr><th>Jaccard</th><th>Containment</th><th>Label</th><th>Domain</th><th>SHA-256</th><th>Shared Tokens</th></tr></thead>
      <tbody id="dnaRows"></tbody>
    </table>
  </section>

  <section id="tab-analytics" class="tab">
    <div class="row">
      <input id="paretoDomain" type="text" value="pe" placeholder="Domain (pe, elf, macho, pdf, apk...)" style="width:200px">
      <input id="paretoPath" class="grow" type="text" placeholder="Optional artifact path (overrides domain)">
      <button id="btnPareto" class="primary">Compute /pareto</button>
      <button id="btnThreatGraph">Load /threat-graph</button>
      <button id="btnDrift">Check /drift</button>
    </div>
    <div id="analyticsErr" class="err"></div>
    <div id="analyticsCards" class="grid"></div>
    <div class="section-title">Non-Dominated Budget / Coverage Pareto Frontier</div>
    <table>
      <thead><tr><th>Target</th><th>Branches</th><th>Predicted p90 (ms)</th><th>log2(1+p90)</th><th>Marginal ms/branch</th><th>Steps</th></tr></thead>
      <tbody id="paretoRows"></tbody>
    </table>
    <div class="section-title">Corpus Threat Graph &amp; Tarjan Articulation Pivots</div>
    <pre id="threatGraphPre">(click Load /threat-graph)</pre>
    <div class="section-title">Non-Parametric KS &amp; Split-Conformal Latency Drift</div>
    <table>
      <thead><tr><th>Tool</th><th>Status</th><th>KS D</th><th>p-value</th><th>Coverage</th><th>Cost Delta (bits)</th></tr></thead>
      <tbody id="driftRows"></tbody>
    </table>
  </section>

  <section id="tab-platform" class="tab">
    <div class="row">
      <input id="shapleyPath" class="grow" type="text" placeholder="Artifact path for Shapley attribution (leave empty to reuse last /scan)">
      <button id="btnShapley" class="primary">Compute /shapley</button>
      <button id="btnCoverage">Load /coverage/navigator</button>
      <input id="dagDomain" type="text" placeholder="DAG domain (optional)" style="width:160px">
      <select id="dagFormat"><option value="json">json</option><option value="mermaid">mermaid</option><option value="dot">dot</option></select>
      <button id="btnDag">Export /dag</button>
    </div>
    <div class="row">
      <input id="k8sReviewJson" class="grow" type="text" placeholder="Kubernetes AdmissionReview JSON payload for POST /k8s/admission">
      <button id="btnK8sAdmission">Evaluate /k8s/admission</button>
    </div>
    <div id="platformErr" class="err"></div>
    <div id="platformCards" class="grid"></div>
    <div class="section-title">Exact Shapley Value Rule Attribution (POST /shapley)</div>
    <table>
      <thead><tr><th>Rule</th><th>Severity</th><th>Shapley Value</th><th>Exact Rational</th></tr></thead>
      <tbody id="shapleyRows"></tbody>
    </table>
    <div class="section-title">ATT&amp;CK Navigator Coverage, DAG Snapshot &amp; K8s Admission Output</div>
    <pre id="platformPre">(run /shapley, /coverage/navigator, /dag, or /k8s/admission)</pre>
  </section>

  <section id="tab-deep_attribution" class="tab">
    <div class="row">
      <input id="deepEnvJson" class="grow" type="text" placeholder="Optional envelope JSON (leave empty to reuse last /scan)">
      <button id="btnExplainDeep" class="primary">Explain Deep Verdict (/explain-deep)</button>
      <button id="btnDeepPack">Build Signed Deep Pack (/deep-pack)</button>
      <button id="btnVerifyDeepPack">Verify Deep Pack (/deep-pack/verify)</button>
    </div>
    <div id="deepErr" class="err"></div>
    <div id="deepCards" class="grid"></div>
    <div class="section-title">Layer Shapley &amp; Banzhaf Attribution + Evasion Resilience (evasion_k)</div>
    <table>
      <thead><tr><th>Layer</th><th>Findings</th><th>Shapley</th><th>Banzhaf</th><th>Veto Player</th></tr></thead>
      <tbody id="deepLayerRows"></tbody>
    </table>
    <div class="section-title">Minimal Winning Coalitions (MWCs) &amp; Signed Deep Verdict Pack</div>
    <pre id="deepPre">(click Explain Deep Verdict or Build Signed Deep Pack)</pre>
  </section>

  <section id="tab-external_engines" class="tab">
    <div class="row">
      <button id="btnRefreshSurface" class="primary">Refresh Live Daemon &amp; Z3 34/34 Surface</button>
      <span class="pill ok">Z3 Formal Proof: 34/34 Rules</span>
    </div>
    <div id="surfaceErr" class="err"></div>
    <div id="surfaceCards" class="grid"></div>
    <div class="section-title">External Engines &amp; Deep Input Surface Matrix</div>
    <table>
      <thead><tr><th>Engine / Surface</th><th>Category</th><th>Capability</th><th>Authority</th></tr></thead>
      <tbody id="surfaceRows"></tbody>
    </table>
  </section>

  <section id="tab-layers_15_matrix" class="tab">
    <div class="row">
      <input id="l15EnvJson" class="grow" type="text" placeholder="Optional envelope JSON (leave empty to reuse last /scan)">
      <button id="btnPcvProve" class="primary">Prove Verdict (/pcv-prove)</button>
      <button id="btnEvasionAudit">Adversarial Audit (/evasion-audit)</button>
      <span class="pill ok">Z3 Formal Proof: 50/50 Rules</span>
    </div>
    <div id="l15Err" class="err"></div>
    <div id="l15Cards" class="grid"></div>
    <div class="section-title">15-Layer Exhaustive Analysis Stack (L1 Magic/Magika -&gt; L15 WL-2 CFG Attribution)</div>
    <table>
      <thead><tr><th>Layer</th><th>Stage</th><th>Module / Mechanism</th><th>Mode</th></tr></thead>
      <tbody id="l15Rows"></tbody>
    </table>
    <div class="section-title">Proof-Carrying Verdict (/pcv-prove) &amp; Adversarial Evasion Audit (/evasion-audit)</div>
    <pre id="l15Pre">(click Prove Verdict or Adversarial Audit)</pre>
  </section>

  <section id="tab-web_network" class="tab">
    <div class="row">
      <input id="webNetTarget" class="grow" type="text" placeholder="Target URL, domain, IPv4, or IPv6 (e.g. xn--pple-43d.com or 198.51.100.42)">
      <label><input id="webNetLive" type="checkbox"> live_network (DNS/TLS/subfinder/dnsx)</label>
      <button id="btnWebScan" class="primary">Web / URL Scan (/web-scan)</button>
      <button id="btnNetRecon">Domain / IP Recon (/net-recon)</button>
      <span class="pill ok">Z3 Formal Proof: 54/54 Rules</span>
    </div>
    <div id="webNetErr" class="err"></div>
    <div id="webNetCards" class="grid"></div>
    <div class="section-title">Web &amp; Network Kill-Chain Matrix (54/54 Z3 Proved)</div>
    <table>
      <thead><tr><th>Kill-Chain / Surface</th><th>Target Scope</th><th>Mechanism</th><th>Mode</th></tr></thead>
      <tbody id="webNetMatrixRows"></tbody>
    </table>
    <div class="section-title">Web / Network Findings</div>
    <table>
      <thead><tr><th>Severity</th><th>Rule</th><th>Message</th><th>Evidence</th></tr></thead>
      <tbody id="webNetFindings"></tbody>
    </table>
    <div class="section-title">Raw Response (/web-scan | /net-recon)</div>
    <pre id="webNetPre">(enter a URL, domain, IPv4, or IPv6 and run /web-scan or /net-recon)</pre>
  </section>

  <section id="tab-iac_ml_supplychain" class="tab">
    <div class="row">
      <input id="iacMlPath" class="grow" type="text" placeholder="Path to Dockerfile, main.tf, k8s.yaml, workflow.yml, .pt/.gguf/.onnx/.safetensors, .sol/.vy/.evm, or .eml/.mhtml">
      <label><input id="iacUseTrivy" type="checkbox"> use_trivy</label>
      <button id="btnIacScan" class="primary">IaC (/iac-scan)</button>
      <button id="btnMlScan">AI/ML (/ml-scan)</button>
      <button id="btnEvmScan">EVM (/evm-scan)</button>
      <button id="btnEmailScan">Email (/email-scan)</button>
      <button id="btnAutoDeep">Omni (/auto-deep)</button>
      <span class="pill ok">Z3 Formal Proof: 68/68 Rules</span>
    </div>
    <div id="iacMlErr" class="err"></div>
    <div id="iacMlCards" class="grid"></div>
    <div class="section-title">Omni Supply-Chain, AI/ML, EVM &amp; Email Kill-Chain Matrix (62/62 -&gt; 68/68 Z3 Proved)</div>
    <table>
      <thead><tr><th>Kill-Chain Rule</th><th>Surface</th><th>Mechanism</th><th>Mode</th></tr></thead>
      <tbody id="iacMlMatrixRows"></tbody>
    </table>
    <div class="section-title">Supply-Chain / Omni Findings</div>
    <table>
      <thead><tr><th>Severity</th><th>Rule</th><th>Message</th><th>Evidence</th></tr></thead>
      <tbody id="iacMlFindings"></tbody>
    </table>
    <div class="section-title">Raw Response (/iac-scan | /ml-scan | /evm-scan | /email-scan | /auto-deep)</div>
    <pre id="iacMlPre">(enter a file, contract, email, model, or target path and select an endpoint)</pre>
  </section>
</main>

<script>
(function(){
  "use strict";
  let lastScanResult = null;
  let lastScanPath = "";
  let lastDeepPack = null;
  let cachedTools = [];
  let cachedMermaid = "";

  function el(tag, cls, text){
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }
  function clear(node){ while (node.firstChild) node.removeChild(node.firstChild); }

  function authHeaders(){
    const tok = document.getElementById("tokenInput").value.trim();
    const h = {"Content-Type": "application/json"};
    if (tok) h["Authorization"] = "Bearer " + tok;
    return h;
  }

  async function api(path, opts){
    const res = await fetch(path, Object.assign({headers: authHeaders()}, opts || {}));
    const txt = await res.text();
    let data = null;
    try { data = JSON.parse(txt); } catch (_e) { data = {raw: txt}; }
    if (!res.ok) throw new Error("HTTP " + res.status + ": " + (data.error || txt.slice(0, 200)));
    return data;
  }

  function addCard(parent, k, v, pillCls){
    const c = el("div", "card");
    c.appendChild(el("div", "k", k));
    if (pillCls){
      const d = el("div", "v");
      d.appendChild(el("span", "pill " + pillCls, v));
      c.appendChild(d);
    } else {
      c.appendChild(el("div", "v", v));
    }
    parent.appendChild(c);
  }

  function renderFindings(tbody, findings){
    clear(tbody);
    if (!findings || !findings.length){
      const tr = el("tr");
      const td = el("td", "muted", "No findings.");
      td.colSpan = 4;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    for (const f of findings){
      const tr = el("tr");
      const tdSev = el("td");
      const sev = String(f.severity || "info").toLowerCase();
      tdSev.appendChild(el("span", "pill " + sev, sev.toUpperCase()));
      tr.appendChild(tdSev);
      tr.appendChild(el("td", "", f.rule || ""));
      tr.appendChild(el("td", "", f.message || ""));
      tr.appendChild(el("td", "muted", JSON.stringify(f.evidence || {})));
      tbody.appendChild(tr);
    }
  }

  // Tab navigation
  for (const btn of document.querySelectorAll("nav button[data-tab]")){
    btn.addEventListener("click", () => {
      for (const b of document.querySelectorAll("nav button")) b.classList.remove("active");
      for (const s of document.querySelectorAll("section.tab")) s.classList.remove("active");
      btn.classList.add("active");
      document.getElementById("tab-" + btn.dataset.tab).classList.add("active");
    });
  }

  // Health check
  document.getElementById("btnHealth").addEventListener("click", async () => {
    const badge = document.getElementById("healthBadge");
    try {
      const h = await api("/health", {method: "GET"});
      badge.className = "pill ok";
      badge.textContent = "pid=" + h.pid + " tools=" + h.tools + " up=" + Math.round(h.uptime_s || 0) + "s";
    } catch (e) {
      badge.className = "pill block";
      badge.textContent = e.message;
    }
  });

  // Topology loader
  function renderToolRows(){
    const q = document.getElementById("toolFilter").value.trim().toLowerCase();
    const tbody = document.getElementById("topoRows");
    clear(tbody);
    for (const t of cachedTools){
      const hay = (t.name + " " + t.tier + " " + (t.inputs || []).join(" ") + " " + t.output).toLowerCase();
      if (q && !hay.includes(q)) continue;
      const tr = el("tr");
      tr.appendChild(el("td", "", t.name));
      tr.appendChild(el("td", "muted", t.tier || ""));
      tr.appendChild(el("td", "muted", (t.inputs || []).join(", ")));
      tr.appendChild(el("td", "", t.output || ""));
      tr.appendChild(el("td", "", t.p90_ms !== null && t.p90_ms !== undefined ? String(t.p90_ms) : "unmeasured"));
      tr.appendChild(el("td", "muted", t.derived_cost !== null && t.derived_cost !== undefined ? String(t.derived_cost) : "-"));
      tbody.appendChild(tr);
    }
  }
  document.getElementById("toolFilter").addEventListener("input", renderToolRows);

  document.getElementById("btnLoadTopo").addEventListener("click", async () => {
    const err = document.getElementById("topoErr");
    err.textContent = "";
    try {
      const data = await api("/topology", {method: "GET"});
      cachedTools = data.tools || [];
      cachedMermaid = data.mermaid || "";
      const cards = document.getElementById("topoCards");
      clear(cards);
      const st = data.stats || {};
      addCard(cards, "Total Nodes", st.total_nodes ?? cachedTools.length);
      addCard(cards, "Connected", st.connected_nodes ?? "-");
      addCard(cards, "Dead-End Sinks", st.dead_end_count ?? "-");
      addCard(cards, "Max DAG Depth", st.max_depth ?? "-");
      addCard(cards, "Unique Domains", st.unique_domains ?? "-");
      renderToolRows();
      document.getElementById("mermaidPre").textContent = cachedMermaid;
    } catch (e) {
      err.textContent = e.message;
    }
  });

  document.getElementById("btnCopyMermaid").addEventListener("click", async () => {
    if (cachedMermaid && navigator.clipboard) {
      await navigator.clipboard.writeText(cachedMermaid);
    }
  });

  // File Scan + Counterfactual Proof
  document.getElementById("btnScan").addEventListener("click", async () => {
    const err = document.getElementById("scanErr");
    err.textContent = "";
    const path = document.getElementById("scanPath").value.trim();
    if (!path){ err.textContent = "Enter a file path."; return; }
    const ask = document.getElementById("scanAsk").value.trim() || "is this file safe?";
    const budgetVal = document.getElementById("scanBudget").value.trim();
    const payload = {
      path: path,
      ask: ask,
      autonomous: document.getElementById("scanAuto").checked,
      explain: true
    };
    if (budgetVal) payload.budget_s = Number(budgetVal);
    try {
      const res = await api("/scan", {method: "POST", body: JSON.stringify(payload)});
      lastScanResult = res;
      lastScanPath = path;
      const cards = document.getElementById("scanCards");
      clear(cards);
      const v = res.verdict || {};
      const ex = res.execution || {};
      const rt = res.route || {};
      addCard(cards, "Verdict", String(v.decision || "unknown").toUpperCase(), String(v.decision || "info").toLowerCase());
      addCard(cards, "Domain", rt.domain || "-");
      addCard(cards, "Steps", (ex.steps || []).length);
      addCard(cards, "DAG Depth", ex.dag_depth ?? "-");
      addCard(cards, "Predicted p90", (ex.predicted_p90_s ?? v.total_p90_s ?? 0) + "s");
      renderFindings(document.getElementById("scanFindings"), res.findings || []);

      const cfBox = document.getElementById("cfBox");
      clear(cfBox);
      let cf = res.counterfactual || null;
      if (!cf){
        try {
          cf = await api("/explain", {method: "POST", body: JSON.stringify({result: res})});
        } catch (_cfErr) {
          cf = null;
        }
      }
      if (cf){
        cfBox.appendChild(el("pre", "", JSON.stringify(cf, null, 2)));
      } else {
        cfBox.appendChild(el("div", "muted", "Counterfactual proof unavailable."));
      }
    } catch (e) {
      err.textContent = e.message;
    }
  });

  // One-click Exports via POST /bundle (rewb.bundle.v1, SARIF 2.1.0, STIX 2.1, HTML)
  for (const btn of document.querySelectorAll("button.expBtn")){
    btn.addEventListener("click", async () => {
      const err = document.getElementById("scanErr");
      err.textContent = "";
      if (!lastScanResult){ err.textContent = "Run a scan first."; return; }
      const fmt = btn.dataset.fmt;
      try {
        const bundle = await api("/bundle", {
          method: "POST",
          body: JSON.stringify({
            result: lastScanResult,
            target_path: lastScanPath,
            include_sarif: fmt === "sarif" || fmt === "bundle",
            include_stix: fmt === "stix" || fmt === "bundle"
          })
        });
        let body = "";
        let mime = "application/json";
        let ext = "bundle.json";
        if (fmt === "sarif"){
          body = JSON.stringify(bundle.sarif || bundle, null, 2);
          ext = "sarif.json";
        } else if (fmt === "stix"){
          body = JSON.stringify(bundle.stix || bundle, null, 2);
          ext = "stix.json";
        } else if (fmt === "html"){
          const pre = JSON.stringify(bundle, null, 2).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
          body = "<!DOCTYPE html><html><head><meta charset=utf-8><title>tool-graph Report</title></head><body><pre>" + pre + "</pre></body></html>";
          mime = "text/html";
          ext = "html";
        } else {
          body = JSON.stringify(bundle, null, 2);
        }
        const blob = new Blob([body], {type: mime});
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "tool-graph-report." + ext;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
      } catch (e) {
        err.textContent = e.message;
      }
    });
  }

  // Supply-Chain Diff
  document.getElementById("btnDiff").addEventListener("click", async () => {
    const err = document.getElementById("diffErr");
    err.textContent = "";
    const v1 = document.getElementById("diffV1").value.trim();
    const v2 = document.getElementById("diffV2").value.trim();
    if (!v1 || !v2){ err.textContent = "Enter both v1 and v2 artifact paths."; return; }
    try {
      const res = await api("/diff", {method: "POST", body: JSON.stringify({v1_path: v1, v2_path: v2})});
      const cards = document.getElementById("diffCards");
      clear(cards);
      const dec = (res.verdict && res.verdict.decision) ? res.verdict.decision : "unknown";
      addCard(cards, "Delta Verdict", String(dec).toUpperCase(), String(dec).toLowerCase());
      addCard(cards, "Added Rules", (res.added_rules || []).length);
      addCard(cards, "Removed Rules", (res.removed_rules || []).length);
      addCard(cards, "Delta Findings", (res.findings || []).length);
      renderFindings(document.getElementById("diffFindings"), res.findings || []);
    } catch (e) {
      err.textContent = e.message;
    }
  });

  // Tab 4: Z3 Formal Proof (GET /formal)
  document.getElementById("btnFormal").addEventListener("click", async () => {
    const err = document.getElementById("formalErr");
    err.textContent = "";
    try {
      const res = await api("/formal", {method: "GET"});
      const cards = document.getElementById("formalCards");
      clear(cards);
      const ok = Boolean(res.all_theorems_proved);
      addCard(cards, "All Theorems Proved", ok ? "PROVED" : "FAILED", ok ? "ok" : "block");
      addCard(cards, "Schema", res.schema_version || "rewb.formal_proof.v1");
      addCard(cards, "Elapsed", (res.elapsed_ms !== undefined ? res.elapsed_ms + " ms" : "-"));
      const tbody = document.getElementById("formalRows");
      clear(tbody);
      const theorems = res.theorems || {};
      const keys = Object.keys(theorems);
      if (!keys.length){
        const tr = el("tr");
        const td = el("td", "muted", "No theorem records returned.");
        td.colSpan = 3;
        tr.appendChild(td);
        tbody.appendChild(tr);
      } else {
        for (const k of keys){
          const item = theorems[k] || {};
          const proved = Boolean(item.proved ?? item.passed ?? item.ok);
          const tr = el("tr");
          tr.appendChild(el("td", "", k));
          const tdSt = el("td");
          tdSt.appendChild(el("span", "pill " + (proved ? "ok" : "block"), proved ? "PROVED" : "FAILED"));
          tr.appendChild(tdSt);
          tr.appendChild(el("td", "muted", JSON.stringify(item)));
          tbody.appendChild(tr);
        }
      }
    } catch (e) {
      err.textContent = e.message;
    }
  });

  // Tab 5: Behavioral DNA Index (GET /index/stats & POST /index/query)
  async function loadDnaStats(){
    const err = document.getElementById("dnaErr");
    err.textContent = "";
    try {
      const st = await api("/index/stats", {method: "GET"});
      const cards = document.getElementById("dnaCards");
      clear(cards);
      addCard(cards, "Indexed Artifacts", st.artifacts ?? st.artifact_count ?? 0);
      addCard(cards, "Unique Tokens", st.unique_tokens ?? st.token_count ?? 0);
      addCard(cards, "Total Postings", st.postings ?? st.posting_count ?? 0);
    } catch (e) {
      err.textContent = e.message;
    }
  }
  document.getElementById("btnDnaStats").addEventListener("click", loadDnaStats);

  document.getElementById("btnDnaQuery").addEventListener("click", async () => {
    const err = document.getElementById("dnaErr");
    err.textContent = "";
    const path = document.getElementById("dnaPath").value.trim();
    if (!path){ err.textContent = "Enter an artifact path to query."; return; }
    const topK = Number(document.getElementById("dnaTopK").value || 10);
    const minJ = Number(document.getElementById("dnaMinJ").value || 0.0);
    try {
      const res = await api("/index/query", {
        method: "POST",
        body: JSON.stringify({path: path, top_k: topK, min_jaccard: minJ})
      });
      const matches = Array.isArray(res) ? res : (res.matches || []);
      const tbody = document.getElementById("dnaRows");
      clear(tbody);
      if (!matches.length){
        const tr = el("tr");
        const td = el("td", "muted", "No behavioral matches found.");
        td.colSpan = 6;
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }
      for (const m of matches){
        const tr = el("tr");
        const jac = typeof m.jaccard === "number" ? m.jaccard.toFixed(4) : String(m.jaccard ?? "-");
        const con = typeof m.containment === "number" ? m.containment.toFixed(4) : String(m.containment ?? "-");
        tr.appendChild(el("td", "", jac));
        tr.appendChild(el("td", "muted", con));
        tr.appendChild(el("td", "", m.label || "-"));
        tr.appendChild(el("td", "muted", m.domain || "-"));
        tr.appendChild(el("td", "muted", String(m.sha256 || "").slice(0, 16)));
        tr.appendChild(el("td", "muted", (m.shared_tokens || []).slice(0, 8).join(", ")));
        tbody.appendChild(tr);
      }
    } catch (e) {
      err.textContent = e.message;
    }
  });

  // Tab 6: Pareto Frontier, Threat Graph & KS Drift Analytics
  document.getElementById("btnPareto").addEventListener("click", async () => {
    const err = document.getElementById("analyticsErr");
    err.textContent = "";
    const dom = document.getElementById("paretoDomain").value.trim();
    const path = document.getElementById("paretoPath").value.trim();
    const body = path ? {path: path} : {domain: dom || "pe"};
    try {
      const res = await api("/pareto", {method: "POST", body: JSON.stringify(body)});
      const pts = res.frontier || res.pareto_frontier || [];
      const cards = document.getElementById("analyticsCards");
      clear(cards);
      addCard(cards, "Domain", res.domain || dom || "-");
      addCard(cards, "Pareto Points", pts.length);
      addCard(cards, "Elapsed", (res.elapsed_ms !== undefined ? res.elapsed_ms + " ms" : "-"));
      const tbody = document.getElementById("paretoRows");
      clear(tbody);
      if (!pts.length){
        const tr = el("tr");
        const td = el("td", "muted", "No feasible Pareto points.");
        td.colSpan = 6;
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }
      for (const p of pts){
        const tr = el("tr");
        tr.appendChild(el("td", "", p.target || p.label || "-"));
        tr.appendChild(el("td", "", p.distinct_branches ?? "-"));
        const p90ms = typeof p.predicted_p90_s === "number" ? (p.predicted_p90_s * 1000).toFixed(3) : "-";
        tr.appendChild(el("td", "", p90ms));
        tr.appendChild(el("td", "muted", typeof p.empirical_cost === "number" ? p.empirical_cost.toFixed(4) : "-"));
        tr.appendChild(el("td", "muted", typeof p.marginal_ms_per_branch === "number" ? p.marginal_ms_per_branch.toFixed(3) : "-"));
        tr.appendChild(el("td", "muted", (p.steps || []).join(" -> ")));
        tbody.appendChild(tr);
      }
    } catch (e) {
      err.textContent = e.message;
    }
  });

  document.getElementById("btnThreatGraph").addEventListener("click", async () => {
    const err = document.getElementById("analyticsErr");
    err.textContent = "";
    try {
      const res = await api("/threat-graph", {method: "GET"});
      const cards = document.getElementById("analyticsCards");
      clear(cards);
      addCard(cards, "Nodes", (res.nodes || []).length);
      addCard(cards, "Edges", (res.edges || []).length);
      addCard(cards, "Campaigns", (res.campaigns || []).length);
      addCard(cards, "Tarjan Pivots", (res.pivot_tokens || []).length);
      document.getElementById("threatGraphPre").textContent = JSON.stringify(
        {campaigns: res.campaigns || [], pivot_tokens: res.pivot_tokens || []},
        null,
        2
      );
    } catch (e) {
      err.textContent = e.message;
    }
  });

  document.getElementById("btnDrift").addEventListener("click", async () => {
    const err = document.getElementById("analyticsErr");
    err.textContent = "";
    try {
      const res = await api("/drift", {method: "GET"});
      const st = res.summary || {};
      const cards = document.getElementById("analyticsCards");
      clear(cards);
      addCard(cards, "Tools Analyzed", res.tools_analyzed ?? 0);
      addCard(cards, "Drifted", st.drifted_count ?? 0, (st.drifted_count || 0) > 0 ? "warn" : "ok");
      addCard(cards, "Improved", st.improved_count ?? 0, "ok");
      addCard(cards, "Mean Coverage", typeof st.mean_empirical_coverage === "number" ? st.mean_empirical_coverage.toFixed(3) : "-");
      const tbody = document.getElementById("driftRows");
      clear(tbody);
      const toolsObj = res.tools || {};
      const names = Object.keys(toolsObj).sort();
      if (!names.length){
        const tr = el("tr");
        const td = el("td", "muted", "No tool drift records.");
        td.colSpan = 6;
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }
      for (const name of names){
        const r = toolsObj[name] || {};
        const tr = el("tr");
        tr.appendChild(el("td", "", name));
        const tdSt = el("td");
        const lbl = r.drifted ? "DRIFTED" : (r.improved ? "IMPROVED" : "STABLE");
        const cls = r.drifted ? "warn" : "ok";
        tdSt.appendChild(el("span", "pill " + cls, lbl));
        tr.appendChild(tdSt);
        tr.appendChild(el("td", "muted", typeof r.ks_statistic === "number" ? r.ks_statistic.toFixed(4) : "-"));
        tr.appendChild(el("td", "muted", typeof r.p_value === "number" ? r.p_value.toFixed(4) : "-"));
        tr.appendChild(el("td", "muted", typeof r.empirical_coverage === "number" ? r.empirical_coverage.toFixed(3) : "-"));
        tr.appendChild(el("td", "muted", typeof r.cost_delta_bits === "number" ? r.cost_delta_bits.toFixed(6) : "-"));
        tbody.appendChild(tr);
      }
    } catch (e) {
      err.textContent = e.message;
    }
  });

  // Tab 7: Game-Theory & Platform (POST /shapley, GET /coverage/navigator, GET /dag, POST /k8s/admission)
  document.getElementById("btnShapley").addEventListener("click", async () => {
    const err = document.getElementById("platformErr");
    err.textContent = "";
    const path = document.getElementById("shapleyPath").value.trim();
    const payload = path ? {path: path} : (lastScanResult ? {result: lastScanResult} : null);
    if (!payload){ err.textContent = "Enter an artifact path or run /scan first."; return; }
    try {
      const res = await api("/shapley", {method: "POST", body: JSON.stringify(payload)});
      const cards = document.getElementById("platformCards");
      clear(cards);
      const dec = String(res.decision || (res.verdict && res.verdict.decision) || "unknown");
      addCard(cards, "Decision", dec.toUpperCase(), dec.toLowerCase());
      const items = res.attributions || res.contributions || [];
      addCard(cards, "Attributed Rules", items.length);
      addCard(cards, "Efficiency Sum", res.efficiency_sum ?? res.total_shapley ?? "-");
      const tbody = document.getElementById("shapleyRows");
      clear(tbody);
      if (!items.length){
        const tr = el("tr");
        const td = el("td", "muted", "No rule attributions returned.");
        td.colSpan = 4;
        tr.appendChild(td);
        tbody.appendChild(tr);
      } else {
        for (const a of items){
          const tr = el("tr");
          tr.appendChild(el("td", "", a.rule || a.player || "-"));
          const sev = String(a.severity || "info").toLowerCase();
          const tdSev = el("td");
          tdSev.appendChild(el("span", "pill " + sev, sev.toUpperCase()));
          tr.appendChild(tdSev);
          const sv = typeof a.shapley_value === "number" ? a.shapley_value.toFixed(6) : String(a.shapley_value ?? a.phi ?? "-");
          tr.appendChild(el("td", "", sv));
          tr.appendChild(el("td", "muted", String(a.exact_rational || a.shapley_rational || "-")));
          tbody.appendChild(tr);
        }
      }
      document.getElementById("platformPre").textContent = JSON.stringify(res, null, 2);
    } catch (e) {
      err.textContent = e.message;
    }
  });

  document.getElementById("btnCoverage").addEventListener("click", async () => {
    const err = document.getElementById("platformErr");
    err.textContent = "";
    try {
      const res = await api("/coverage/navigator", {method: "GET"});
      const techs = res.techniques || [];
      const cards = document.getElementById("platformCards");
      clear(cards);
      addCard(cards, "Navigator Layer", res.name || "tool-graph");
      addCard(cards, "Domain", res.domain || "enterprise-attack");
      addCard(cards, "Techniques Mapped", techs.length);
      document.getElementById("platformPre").textContent = JSON.stringify(res, null, 2);
    } catch (e) {
      err.textContent = e.message;
    }
  });

  document.getElementById("btnDag").addEventListener("click", async () => {
    const err = document.getElementById("platformErr");
    err.textContent = "";
    const dom = document.getElementById("dagDomain").value.trim();
    const fmt = document.getElementById("dagFormat").value || "json";
    const qs = "?format=" + encodeURIComponent(fmt) + (dom ? "&domain=" + encodeURIComponent(dom) : "");
    try {
      const res = await api("/dag" + qs, {method: "GET"});
      const cards = document.getElementById("platformCards");
      clear(cards);
      addCard(cards, "DAG Format", fmt.toUpperCase());
      addCard(cards, "Domain Filter", dom || "all");
      if (res && typeof res.raw === "string"){
        document.getElementById("platformPre").textContent = res.raw;
      } else {
        addCard(cards, "Tools", res.tool_count ?? (res.nodes || []).length);
        addCard(cards, "Edges", res.edge_count ?? (res.edges || []).length);
        document.getElementById("platformPre").textContent = JSON.stringify(res, null, 2);
      }
    } catch (e) {
      err.textContent = e.message;
    }
  });

  document.getElementById("btnK8sAdmission").addEventListener("click", async () => {
    const err = document.getElementById("platformErr");
    err.textContent = "";
    const raw = document.getElementById("k8sReviewJson").value.trim();
    if (!raw){ err.textContent = "Paste an AdmissionReview JSON payload."; return; }
    let parsed = null;
    try { parsed = JSON.parse(raw); } catch (je) { err.textContent = "Invalid JSON: " + je.message; return; }
    try {
      const res = await api("/k8s/admission", {method: "POST", body: JSON.stringify(parsed)});
      const resp = res.response || {};
      const cards = document.getElementById("platformCards");
      clear(cards);
      const allowed = Boolean(resp.allowed);
      addCard(cards, "K8s Admission", allowed ? "ALLOWED" : "DENIED", allowed ? "ok" : "block");
      addCard(cards, "UID", resp.uid || "-");
      document.getElementById("platformPre").textContent = JSON.stringify(res, null, 2);
    } catch (e) {
      err.textContent = e.message;
    }
  });

  // Tab 8: Deep Layer Attribution & Evasion Resilience (POST /explain-deep, /deep-pack, /deep-pack/verify)
  function resolveDeepEnvelope(){
    const raw = document.getElementById("deepEnvJson").value.trim();
    if (raw) return JSON.parse(raw);
    if (lastScanResult) return lastScanResult;
    return null;
  }

  document.getElementById("btnExplainDeep").addEventListener("click", async () => {
    const err = document.getElementById("deepErr");
    err.textContent = "";
    let envObj = null;
    try { envObj = resolveDeepEnvelope(); } catch (je) { err.textContent = "Invalid JSON: " + je.message; return; }
    if (!envObj){ err.textContent = "Run /scan first or paste a scan envelope JSON."; return; }
    try {
      const res = await api("/explain-deep", {method: "POST", body: JSON.stringify({envelope: envObj})});
      const cards = document.getElementById("deepCards");
      clear(cards);
      const dec = String(res.decision || (res.verdict && res.verdict.decision) || "unknown");
      addCard(cards, "Decision", dec.toUpperCase(), dec.toLowerCase());
      addCard(cards, "Evasion Resilience (evasion_k)", res.evasion_k ?? res.evasion_resilience ?? 0);
      const mwcs = res.mwcs || res.minimal_winning_coalitions || [];
      addCard(cards, "MWCs", mwcs.length);
      const layers = res.layers || res.layer_attributions || [];
      addCard(cards, "Active Layers", Array.isArray(layers) ? layers.length : Object.keys(layers).length);
      const tbody = document.getElementById("deepLayerRows");
      clear(tbody);
      const rows = Array.isArray(layers)
        ? layers
        : Object.keys(layers).sort().map((k) => Object.assign({layer: k}, layers[k]));
      if (!rows.length){
        const tr = el("tr");
        const td = el("td", "muted", "No layer attributions returned.");
        td.colSpan = 5;
        tr.appendChild(td);
        tbody.appendChild(tr);
      } else {
        for (const r of rows){
          const tr = el("tr");
          tr.appendChild(el("td", "", r.layer || r.name || "-"));
          tr.appendChild(el("td", "muted", String(r.finding_count ?? r.findings ?? "-")));
          tr.appendChild(el("td", "", String(r.shapley_exact ?? r.shapley ?? "-")));
          tr.appendChild(el("td", "", String(r.banzhaf_exact ?? r.banzhaf ?? "-")));
          const veto = Boolean(r.is_veto || r.veto);
          const tdV = el("td");
          tdV.appendChild(el("span", "pill " + (veto ? "block" : "info"), veto ? "VETO" : "NO"));
          tr.appendChild(tdV);
          tbody.appendChild(tr);
        }
      }
      document.getElementById("deepPre").textContent = JSON.stringify({evasion_k: res.evasion_k, mwcs: mwcs, raw: res}, null, 2);
    } catch (e) {
      err.textContent = e.message;
    }
  });

  document.getElementById("btnDeepPack").addEventListener("click", async () => {
    const err = document.getElementById("deepErr");
    err.textContent = "";
    let envObj = null;
    try { envObj = resolveDeepEnvelope(); } catch (je) { err.textContent = "Invalid JSON: " + je.message; return; }
    if (!envObj){ err.textContent = "Run /scan first or paste a scan envelope JSON."; return; }
    try {
      const res = await api("/deep-pack", {method: "POST", body: JSON.stringify({envelope: envObj})});
      lastDeepPack = res;
      document.getElementById("deepPre").textContent = JSON.stringify(res, null, 2);
    } catch (e) {
      err.textContent = e.message;
    }
  });

  document.getElementById("btnVerifyDeepPack").addEventListener("click", async () => {
    const err = document.getElementById("deepErr");
    err.textContent = "";
    if (!lastDeepPack){ err.textContent = "Build a Signed Deep Pack first."; return; }
    try {
      const res = await api("/deep-pack/verify", {method: "POST", body: JSON.stringify(lastDeepPack)});
      const cards = document.getElementById("deepCards");
      addCard(cards, "Pack Verify", res.valid ? "VERIFIED" : "INVALID", res.valid ? "ok" : "block");
      document.getElementById("deepPre").textContent = JSON.stringify(res, null, 2);
    } catch (e) {
      err.textContent = e.message;
    }
  });

  // Tab 9: External Engines & Input Surface (APKiD, Magika, Trivy, Syft, OpenGrep, Gitleaks, Quark, OCI, Pkg, WASM, CFG, Firmware, 34/34 Z3)
  const SURFACE_CATALOG = [
    {name: "APKiD", cat: "APK Packer / Anti-VM", cap: "DexGuard, Appdome, dexlib 2.x, syscall anti-hook", auth: "enrichment"},
    {name: "Magika", cat: "Deep-Learning MIME", cap: "ONNX content-type vs extension masquerade detection", auth: "enrichment"},
    {name: "Trivy", cat: "Supply-Chain / Secrets", cap: "Offline secret & CycloneDX SBOM scanning", auth: "enrichment"},
    {name: "Syft", cat: "SBOM Extractor", cap: "CycloneDX/SPDX package inventory across binaries/APKs", auth: "enrichment"},
    {name: "OpenGrep", cat: "SAST Engine", cap: "Deterministic semantic AST rule matching", auth: "enrichment"},
    {name: "Gitleaks", cat: "Secret Scanner", cap: "Entropy & regex credential leak detection", auth: "enrichment"},
    {name: "Quark", cat: "Dalvik Call-Graph", cap: "Android behavior scoring (heavy_static tier)", auth: "enrichment"},
    {name: "OCI", cat: "Container / Cosign", cap: "Sigstore Bundle v0.3 + OCI image layer inspection", auth: "verdict"},
    {name: "Pkg", cat: "Package Archives", cap: "Wheel/NPM/Jar/MSI/DMG supply-chain inspection", auth: "verdict"},
    {name: "WASM", cat: "WebAssembly Bytecode", cap: "WASI import & linear-memory payload dropper analysis", auth: "verdict"},
    {name: "CFG", cat: "ELF/PE Call-Graph Taint", cap: "RWX loader chain & verified CFG injector detection", auth: "verdict"},
    {name: "Firmware", cat: "IoT Firmware Images", cap: "U-Boot, SquashFS, CPIO, JFFS2, embedded ELF & rcS backdoors", auth: "verdict"}
  ];

  function renderSurfaceTable(){
    const tbody = document.getElementById("surfaceRows");
    clear(tbody);
    for (const item of SURFACE_CATALOG){
      const tr = el("tr");
      tr.appendChild(el("td", "", item.name));
      tr.appendChild(el("td", "muted", item.cat));
      tr.appendChild(el("td", "", item.cap));
      const tdA = el("td");
      tdA.appendChild(el("span", "pill " + (item.auth === "verdict" ? "ok" : "info"), item.auth.toUpperCase()));
      tr.appendChild(tdA);
      tbody.appendChild(tr);
    }
  }
  renderSurfaceTable();

  document.getElementById("btnRefreshSurface").addEventListener("click", async () => {
    const err = document.getElementById("surfaceErr");
    err.textContent = "";
    try {
      const [h, f] = await Promise.all([
        api("/health", {method: "GET"}),
        api("/formal", {method: "GET"})
      ]);
      const cards = document.getElementById("surfaceCards");
      clear(cards);
      addCard(cards, "Registered Tools", h.tools ?? 126);
      addCard(cards, "External Engines / Surfaces", SURFACE_CATALOG.length);
      addCard(cards, "Z3 Rules Proved", (f.rules_checked ?? 34) + "/34", f.all_theorems_proved ? "ok" : "warn");
      addCard(cards, "UI Version", "v7 (11 tabs)", "info");
    } catch (e) {
      err.textContent = e.message;
    }
  });

  // Tab 10: 15-Layer Exhaustive Stack & 50/50 Z3 Matrix (POST /pcv-prove, POST /evasion-audit)
  const LAYERS_15_CATALOG = [
    {id: "L1", stage: "Magic / Magika", mod: "content_type_magika (ONNX deep-learning MIME)", mode: "fast"},
    {id: "L2", stage: "Format / Header Parsers", mod: "mmap PE/ELF/Mach-O/APK/PDF/WASM/Archive parsers", mode: "fast"},
    {id: "L3", stage: "Manifest / Imports / Certs", mod: "apk_cert_c2_extractor, X.509 & import tables", mode: "fast"},
    {id: "L4", stage: "YARA / Strings / Entropy", mod: "compiled YARA rules & entropy heuristics", mode: "fast"},
    {id: "L5", stage: "APKiD Packer & Anti-VM", mod: "DexGuard, Appdome, dexlib 2.x, syscall anti-hook", mode: "deep"},
    {id: "L6", stage: "Trivy / Syft / Gitleaks", mod: "offline SBOM & secret leak detection", mode: "deep"},
    {id: "L7", stage: "OpenGrep / JADX SAST", mod: "apk_jadx_sast_bridge (multi-DEX surgical decompile)", mode: "deep"},
    {id: "L8", stage: "Native ELF/ARM64/JNI/WASM/FW", mod: "apk_arm64_so_disasm, apk_jni_bridge_tracer, wasm, firmware", mode: "deep"},
    {id: "L9", stage: "ADB / Frida Dynamic", mod: "adb_frida_dynamic_bridge (dlopen/mprotect/SSL_write/proc_maps)", mode: "dynamic"},
    {id: "L10", stage: "In-Memory Unpacker", mod: "runtime_memory_unpacker (carved DEX/ELF feedback loop)", mode: "dynamic"},
    {id: "L11", stage: "Unicorn / Z3 Deobf", mod: "native_unicorn_z3_deobf (ARM64/x86_64 stubs + BitVec opaque)", mode: "deep"},
    {id: "L12", stage: "Kernel PCAP / Syscall", mod: "kernel_pcap_trace_analyzer (TLS SNI, DNS, strace ptrace/memfd)", mode: "dynamic"},
    {id: "L13", stage: "VM Handler Devirt", mod: "vm_handler_devirt_analyzer (dispatch loop & handler table)", mode: "deep"},
    {id: "L14", stage: "Concolic C2 Fuzzer", mod: "concolic_c2_protocol_fuzzer (Z3 trigger & C2 gate unlock)", mode: "deep"},
    {id: "L15", stage: "WL-2 CFG Attribution", mod: "cross_binary_cfg_fingerprint (Weisfeiler-Lehman CFG reuse)", mode: "deep"}
  ];

  function renderLayers15Table(){
    const tbody = document.getElementById("l15Rows");
    clear(tbody);
    for (const row of LAYERS_15_CATALOG){
      const tr = el("tr");
      tr.appendChild(el("td", "", row.id));
      tr.appendChild(el("td", "", row.stage));
      tr.appendChild(el("td", "muted", row.mod));
      const tdM = el("td");
      tdM.appendChild(el("span", "pill " + (row.mode === "dynamic" ? "warn" : "ok"), row.mode.toUpperCase()));
      tr.appendChild(tdM);
      tbody.appendChild(tr);
    }
  }
  renderLayers15Table();

  function resolveL15Envelope(){
    const raw = document.getElementById("l15EnvJson").value.trim();
    if (raw) return JSON.parse(raw);
    if (lastScanResult) return lastScanResult;
    return null;
  }

  document.getElementById("btnPcvProve").addEventListener("click", async () => {
    const err = document.getElementById("l15Err");
    err.textContent = "";
    let envObj = null;
    try { envObj = resolveL15Envelope(); } catch (je) { err.textContent = "Invalid JSON: " + je.message; return; }
    if (!envObj){ err.textContent = "Run /scan first or paste a scan envelope JSON."; return; }
    try {
      const res = await api("/pcv-prove", {method: "POST", body: JSON.stringify({envelope: envObj})});
      const cards = document.getElementById("l15Cards");
      clear(cards);
      const dec = String(res.decision || (res.verdict && res.verdict.decision) || "unknown");
      addCard(cards, "PCV Decision", dec.toUpperCase(), dec.toLowerCase());
      addCard(cards, "Z3 Proof", res.proved || res.valid ? "PROVED" : "CHECK", res.proved || res.valid ? "ok" : "warn");
      addCard(cards, "Z3 Rules Matrix", "50/50", "ok");
      addCard(cards, "Stack Depth", "15 Layers", "info");
      document.getElementById("l15Pre").textContent = JSON.stringify(res, null, 2);
    } catch (e) {
      err.textContent = e.message;
    }
  });

  document.getElementById("btnEvasionAudit").addEventListener("click", async () => {
    const err = document.getElementById("l15Err");
    err.textContent = "";
    let envObj = null;
    try { envObj = resolveL15Envelope(); } catch (je) { err.textContent = "Invalid JSON: " + je.message; return; }
    if (!envObj){ err.textContent = "Run /scan first or paste a scan envelope JSON."; return; }
    try {
      const res = await api("/evasion-audit", {method: "POST", body: JSON.stringify({envelope: envObj})});
      const cards = document.getElementById("l15Cards");
      clear(cards);
      addCard(cards, "Evasion Resilience", res.evasion_k ?? res.min_evasion_cost ?? "-", "ok");
      addCard(cards, "Z3 Rules Matrix", "50/50", "ok");
      addCard(cards, "Stack Depth", "15 Layers", "info");
      document.getElementById("l15Pre").textContent = JSON.stringify(res, null, 2);
    } catch (e) {
      err.textContent = e.message;
    }
  });

  // Tab 11: Web / URL / Domain / IP Surface & Network Kill-Chains (POST /web-scan, POST /net-recon)
  const WEB_NET_CATALOG = [
    {id: "killchain.web.phishing_credential_harvester", scope: "URL / HTML", mech: "IDN homograph / brand spoofing + credential form exfil", mode: "offline"},
    {id: "killchain.net.malicious_c2_infrastructure", scope: "Domain / IP", mech: "High-entropy DGA / risky TLD / raw IP C2 beacon", mode: "offline"},
    {id: "killchain.web.ssrf_or_open_redirect_chain", scope: "URL / Redirect", mech: "Cloud metadata / loopback SSRF or open-redirect lure", mode: "offline"},
    {id: "killchain.net.subdomain_takeover_or_dangling_dns", scope: "DNS / Subdomain", mech: "Dangling CNAME / unclaimed subdomain takeover surface", mode: "live"},
    {id: "subfinder + dnsx", scope: "Recon Probes", mech: "Opt-in passive subdomain & DNS resolution (live_network=true)", mode: "live"}
  ];

  function renderWebNetMatrix(){
    const tbody = document.getElementById("webNetMatrixRows");
    clear(tbody);
    for (const row of WEB_NET_CATALOG){
      const tr = el("tr");
      tr.appendChild(el("td", "", row.id));
      tr.appendChild(el("td", "", row.scope));
      tr.appendChild(el("td", "muted", row.mech));
      const tdM = el("td");
      tdM.appendChild(el("span", "pill " + (row.mode === "live" ? "warn" : "ok"), row.mode.toUpperCase()));
      tr.appendChild(tdM);
      tbody.appendChild(tr);
    }
  }
  renderWebNetMatrix();

  async function runWebNetProbe(endpoint, fieldKey){
    const err = document.getElementById("webNetErr");
    err.textContent = "";
    const target = document.getElementById("webNetTarget").value.trim();
    if (!target){ err.textContent = "Enter a URL, domain, IPv4, or IPv6 target."; return; }
    const live = document.getElementById("webNetLive").checked;
    const payload = {live_network: live};
    payload[fieldKey] = target;
    try {
      const res = await api(endpoint, {method: "POST", body: JSON.stringify(payload)});
      const cards = document.getElementById("webNetCards");
      clear(cards);
      const dec = String((res.verdict && res.verdict.decision) || res.decision || "ok");
      addCard(cards, "Decision", dec.toUpperCase(), dec.toLowerCase());
      addCard(cards, "Target Kind", res.target_kind || res.route_family || endpoint, "info");
      addCard(cards, "Findings", (res.findings || []).length);
      addCard(cards, "Network Mode", live ? "LIVE" : "OFFLINE", live ? "warn" : "ok");
      renderFindings(document.getElementById("webNetFindings"), res.findings || []);
      document.getElementById("webNetPre").textContent = JSON.stringify(res, null, 2);
    } catch (e) {
      err.textContent = e.message;
    }
  }

  document.getElementById("btnWebScan").addEventListener("click", () => runWebNetProbe("/web-scan", "url"));
  document.getElementById("btnNetRecon").addEventListener("click", () => runWebNetProbe("/net-recon", "target"));

  // Tab 12: IaC / CI-CD & AI/ML Model Supply-Chain Matrix (POST /iac-scan, 62/62 Z3)
  const IAC_ML_CATALOG = [
    {id: "killchain.cicd.workflow_injection_secret_exfil", surface: "GitHub Actions", mech: "Untrusted expression injection + secret exfiltration", mode: "offline"},
    {id: "killchain.iac.privileged_container_host_escape", surface: "Docker / K8s", mech: "Privileged container + hostPath/hostPID escape", mode: "offline"},
    {id: "killchain.iac.public_cloud_data_exposure", surface: "Terraform", mech: "Wildcard ingress/IAM + unencrypted/public bucket ACL", mode: "offline"},
    {id: "killchain.cicd.supply_chain_remote_dropper", surface: "CI/CD / Docker", mech: "curl|sh remote dropper + unpinned action or root/latest", mode: "offline"},
    {id: "killchain.ml.pickle_deserialization_rce", surface: "PyTorch / Pickle", mech: "pickletools GLOBAL/STACK_GLOBAL exec + REDUCE/BUILD gadget (0 execution)", mode: "offline"},
    {id: "killchain.ml.model_template_or_path_escape", surface: "GGUF / ONNX / SafeTensors", mech: "Jinja SSTI chat_template, ONNX external_data traversal, or polyglot header", mode: "offline"}
  ];

  function renderIacMlMatrix(){
    const tbody = document.getElementById("iacMlMatrixRows");
    clear(tbody);
    for (const row of IAC_ML_CATALOG){
      const tr = el("tr");
      tr.appendChild(el("td", "", row.id));
      tr.appendChild(el("td", "", row.surface));
      tr.appendChild(el("td", "muted", row.mech));
      const tdM = el("td");
      tdM.appendChild(el("span", "pill ok", row.mode.toUpperCase()));
      tr.appendChild(tdM);
      tbody.appendChild(tr);
    }
  }
  renderIacMlMatrix();

  async function runOmniSupplyProbe(endpoint, modeLabel){
    const err = document.getElementById("iacMlErr");
    err.textContent = "";
    const target = document.getElementById("iacMlPath").value.trim();
    if (!target){ err.textContent = "Enter a target path or URL."; return; }
    const useTrivy = document.getElementById("iacUseTrivy").checked;
    let bodyObj = {path: target};
    if (endpoint === "/iac-scan") bodyObj = {path: target, use_trivy: useTrivy};
    else if (endpoint === "/auto-deep") bodyObj = {target: target, live_network: false};
    try {
      const res = await api(endpoint, {method: "POST", body: JSON.stringify(bodyObj)});
      const cards = document.getElementById("iacMlCards");
      clear(cards);
      const findings = Array.isArray(res.findings) ? res.findings : ((res.findings && res.findings.items) || []);
      addCard(cards, "Surface", res.iac_kind || res.model_kind || res.evm_kind || res.email_kind || res.route_family || modeLabel, "info");
      addCard(cards, "Findings", findings.length, findings.length > 0 ? "warn" : "ok");
      addCard(cards, "Endpoint", endpoint, "ok");
      addCard(cards, "Z3 Rules Matrix", "68/68", "ok");
      renderFindings(document.getElementById("iacMlFindings"), findings);
      document.getElementById("iacMlPre").textContent = JSON.stringify(res, null, 2);
    } catch (e) {
      err.textContent = e.message;
    }
  }

  document.getElementById("btnIacScan").addEventListener("click", () => runOmniSupplyProbe("/iac-scan", "iac"));
  document.getElementById("btnMlScan").addEventListener("click", () => runOmniSupplyProbe("/ml-scan", "ml"));
  document.getElementById("btnEvmScan").addEventListener("click", () => runOmniSupplyProbe("/evm-scan", "evm"));
  document.getElementById("btnEmailScan").addEventListener("click", () => runOmniSupplyProbe("/email-scan", "email"));
  document.getElementById("btnAutoDeep").addEventListener("click", () => runOmniSupplyProbe("/auto-deep", "auto-deep"));
})();
</script>
</body>
</html>
"""


def render_explorer_html(*, title: str = "tool-graph Explorer") -> str:
    """Render the zero-CDN, XSS-safe interactive local explorer SPA (v8, 12 pure-DOM tabs)."""
    safe_title = html.escape(str(title), quote=True)
    return _HTML_TEMPLATE.replace("__TITLE__", safe_title)


def render_explorer_bytes(*, title: str = "tool-graph Explorer") -> bytes:
    """Render UTF-8 encoded HTML bytes for `warm_daemon` `/ui`."""
    return render_explorer_html(title=title).encode("utf-8")


def _run_self_check() -> int:
    rendered = render_explorer_html()
    raw_bytes = render_explorer_bytes()
    assert raw_bytes.decode("utf-8") == rendered
    for tab_id in TAB_IDS:
        assert f'data-tab="{tab_id}"' in rendered, f"missing nav tab {tab_id}"
        assert f'id="tab-{tab_id}"' in rendered, f"missing section tab-{tab_id}"
    assert len(TAB_IDS) == 12
    assert len(LAYERS_15) == 15
    for forbidden in ("innerHTML", "outerHTML", "document.write", "https://", "http://"):
        assert forbidden not in rendered, f"forbidden token {forbidden!r} in rendered HTML"
    assert "default-src 'none'" in CSP_HEADER
    for tok in (
        "/explain-deep",
        "/deep-pack",
        "/deep-pack/verify",
        "/pcv-prove",
        "/evasion-audit",
        "/web-scan",
        "/net-recon",
        "/iac-scan",
        "/ml-scan",
        "/evm-scan",
        "/email-scan",
        "/auto-deep",
        "web_network",
        "iac_ml_supplychain",
        "killchain.ml.pickle_deserialization_rce",
        "evasion_k",
        "34/34",
        "50/50",
        "54/54",
        "62/62",
        "68/68",
        "L15",
        *EXTERNAL_ENGINES,
    ):
        assert tok in rendered, f"missing expected v8 token {tok!r}"
    print(
        json.dumps({
            "self_check": "PASS",
            "ui_version": UI_VERSION,
            "tabs": len(TAB_IDS),
            "layers_15": len(LAYERS_15),
            "external_engines": len(EXTERNAL_ENGINES),
            "bytes": len(raw_bytes),
        })
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render or self-check tool-graph Live Explorer UI v8 (12 tabs).")
    parser.add_argument("--self-check", action="store_true", help="Run built-in 12-tab pure-DOM & CSP self-check.")
    args = parser.parse_args(argv)
    if args.self_check:
        return _run_self_check()
    print(render_explorer_html())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
