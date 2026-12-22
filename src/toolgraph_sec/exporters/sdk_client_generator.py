"""sdk_client_generator.py -- Zero-dependency Python & TypeScript SDK v3 generator from OpenAPI 3.1.0.

Consumes `openapi_spec.build_openapi_spec()` and deterministically generates:
  * `generate_python_sdk(spec)`     -- Python 3.12+ Keep-Alive `ToolGraphClient`
    (with `RewbClient` alias) using stdlib `http.client` + `urllib.parse` + `json`
    with context manager and typed methods for all 34 `warm_daemon` routes.
  * `generate_typescript_sdk(spec)` -- Zero-dependency TypeScript `ToolGraphClient`
    (with `RewbClient` subclass alias) using `fetch`, strict interfaces for all
    OpenAPI component schemas, and typed async methods for all 34 routes.
  * `generate_sdk(lang, ...)`       -- Unified entrypoint + CLI (`--self-check`).

Pure Python stdlib + `openapi_spec`, zero weights, zero PII, deterministic sorted output.

CLI:
    python sdk_client_generator.py --lang python
    python sdk_client_generator.py --lang typescript --version 6.0.0
    python sdk_client_generator.py --self-check
"""
import argparse
import ast
import json
import re
import time
from pathlib import Path
from typing import Any

import openapi_spec

SDK_GENERATOR_VERSION = "3.0.0"

_CAMEL_RE = re.compile(r"(?<!^)(?=[A-Z])")
_IDENT_RE = re.compile(r"[^a-zA-Z0-9_]")


def _to_snake(name: str) -> str:
    s = _CAMEL_RE.sub("_", name).lower()
    s = _IDENT_RE.sub("_", s).strip("_")
    return s or "call"


def _to_camel(name: str) -> str:
    clean = _IDENT_RE.sub("_", name).strip("_")
    if "_" not in clean:
        return clean[:1].lower() + clean[1:] if clean else "call"
    parts = [p for p in clean.split("_") if p]
    return parts[0].lower() + "".join(p[:1].upper() + p[1:] for p in parts[1:])


def _schema_to_ts(schema: dict[str, Any]) -> str:
    if "$ref" in schema:
        return str(schema["$ref"]).rsplit("/", 1)[-1]
    if "enum" in schema:
        vals = [v for v in schema["enum"] if v is not None]
        lits = " | ".join(f'"{v}"' if isinstance(v, str) else str(v).lower() for v in vals)
        if any(v is None for v in schema["enum"]):
            return f"{lits} | null" if lits else "null"
        return lits or "unknown"
    raw_type = schema.get("type")
    if isinstance(raw_type, list):
        mapped = [_schema_to_ts({**schema, "type": t}) for t in raw_type]
        return " | ".join(dict.fromkeys(mapped))
    if raw_type == "null":
        return "null"
    if raw_type == "string":
        return "string"
    if raw_type in ("integer", "number"):
        return "number"
    if raw_type == "boolean":
        return "boolean"
    if raw_type == "array":
        item_ts = _schema_to_ts(schema.get("items") or {})
        return f"Array<{item_ts}>"
    if raw_type == "object":
        props = schema.get("properties")
        if isinstance(props, dict) and props:
            req = set(schema.get("required") or ())
            fields = []
            for key in sorted(props):
                opt = "" if key in req else "?"
                fields.append(f"{key}{opt}: {_schema_to_ts(props[key])}")
            return "{ " + "; ".join(fields) + " }"
        addl = schema.get("additionalProperties")
        if isinstance(addl, dict):
            return f"Record<string, {_schema_to_ts(addl)}>"
        return "Record<string, unknown>"
    return "unknown"


def _response_kind(op: dict[str, Any]) -> tuple[str, str]:
    """Return (kind, ts_return_type) where kind in {'json', 'text', 'ndjson'}."""
    resp_200 = (op.get("responses") or {}).get("200") or {}
    content = resp_200.get("content") or {}
    if "application/x-ndjson" in content:
        return "ndjson", "Array<Record<string, unknown>>"
    if "application/json" in content and "text/plain; version=0.0.4; charset=utf-8" not in content:
        schema = (content["application/json"] or {}).get("schema") or {}
        return "json", _schema_to_ts(schema)
    if "text/plain; version=0.0.4; charset=utf-8" in content:
        return "text", "string"
    if "text/html; charset=utf-8" in content:
        return "text", "string"
    return "json", "Record<string, unknown>"


def _request_schema(op: dict[str, Any]) -> dict[str, Any] | None:
    body = op.get("requestBody")
    if not isinstance(body, dict):
        return None
    content = body.get("content") or {}
    if "application/json" in content:
        return (content["application/json"] or {}).get("schema") or {}
    return None


def _iter_operations(spec: dict[str, Any]) -> list[tuple[str, str, dict[str, Any]]]:
    ops: list[tuple[str, str, dict[str, Any]]] = []
    paths = spec.get("paths") or {}
    for route in sorted(paths):
        methods = paths[route] or {}
        for method in sorted(methods):
            op = methods[method]
            if isinstance(op, dict):
                ops.append((route, method.upper(), op))
    return ops


def generate_python_sdk(spec: dict[str, Any] | None = None) -> str:
    """Generate a deterministic, zero-dependency Python 3.12+ Keep-Alive SDK."""
    doc = spec if spec is not None else openapi_spec.build_openapi_spec()
    version = str((doc.get("info") or {}).get("version") or openapi_spec.DEFAULT_API_VERSION)
    servers = doc.get("servers") or []
    default_url = str((servers[0] or {}).get("url") if servers else openapi_spec.DEFAULT_SERVER_URL)
    default_auth = bool(doc.get("security"))

    lines: list[str] = [
        f'"""Auto-generated tool-graph Python SDK (OpenAPI {doc.get("openapi", "3.1.0")}, API v{version})."""',
        "from __future__ import annotations",
        "",
        "import http.client",
        "import json",
        "from typing import Any",
        "from urllib.parse import urlencode, urlparse",
        "",
        f'SDK_API_VERSION = "{version}"',
        "",
        "",
        "class ToolGraphClientError(RuntimeError):",
        '    """Raised when the warm_daemon returns an HTTP error status."""',
        "",
        "    def __init__(self, status: int, detail: str) -> None:",
        '        super().__init__(f"HTTP {status}: {detail}")',
        "        self.status = status",
        "        self.detail = detail",
        "",
        "",
        "class ToolGraphClient:",
        '    """Zero-dependency HTTP/1.1 Keep-Alive client for tool-graph warm_daemon."""',
        "",
        "    def __init__(",
        "        self,",
        f'        base_url: str = "{default_url}",',
        "        token: str | None = None,",
        "        timeout_s: int = 300,",
        "    ) -> None:",
        "        parsed = urlparse(base_url)",
        '        self.scheme = parsed.scheme or "http"',
        '        self.host = parsed.hostname or "127.0.0.1"',
        '        self.port = parsed.port or (443 if self.scheme == "https" else 80)',
        '        self.base_path = parsed.path.rstrip("/")',
        "        self.token = token",
        "        self.timeout_s = timeout_s",
        "        self._conn: http.client.HTTPConnection | None = None",
        "",
        "    def __enter__(self) -> ToolGraphClient:",
        "        return self",
        "",
        "    def __exit__(self, *_exc: object) -> None:",
        "        self.close()",
        "",
        "    def close(self) -> None:",
        "        if self._conn is not None:",
        "            try:",
        "                self._conn.close()",
        "            finally:",
        "                self._conn = None",
        "",
        "    def _get_conn(self) -> http.client.HTTPConnection:",
        "        if self._conn is None:",
        '            if self.scheme == "https":',
        "                self._conn = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout_s)",
        "            else:",
        "                self._conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout_s)",
        "        return self._conn",
        "",
        "    def _request(",
        "        self,",
        "        method: str,",
        "        path: str,",
        "        *,",
        "        payload: dict[str, Any] | None = None,",
        "        params: dict[str, Any] | None = None,",
        "        auth: bool = True,",
        '        expect: str = "json",',
        "    ) -> Any:",
        "        target = f\"{self.base_path}{path}\"",
        "        if params:",
        "            filtered = {k: v for k, v in sorted(params.items()) if v is not None}",
        "            if filtered:",
        '                target = f"{target}?{urlencode(filtered)}"',
        '        headers: dict[str, str] = {"Connection": "keep-alive"}',
        "        if auth and self.token:",
        '            headers["Authorization"] = f"Bearer {self.token}"',
        "        body: bytes | None = None",
        "        if payload is not None:",
        '            headers["Content-Type"] = "application/json"',
        '            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")',
        "",
        "        raw = b\"\"",
        "        status = 0",
        "        for attempt in range(2):",
        "            conn = self._get_conn()",
        "            try:",
        "                conn.request(method, target, body=body, headers=headers)",
        "                resp = conn.getresponse()",
        "                status = resp.status",
        "                raw = resp.read()",
        "                break",
        "            except (http.client.HTTPException, ConnectionResetError, BrokenPipeError):",
        "                self.close()",
        "                if attempt == 1:",
        "                    raise",
        "",
        '        text = raw.decode("utf-8", errors="replace")',
        "        if status >= 400:",
        "            raise ToolGraphClientError(status, text[:240])",
        '        if expect == "text":',
        "            return text",
        '        if expect == "ndjson":',
        "            return [json.loads(line) for line in text.splitlines() if line.strip()]",
        "        return json.loads(text) if text.strip() else {}",
    ]

    for route, method, op in _iter_operations(doc):
        op_id = str(op.get("operationId") or f"{method.lower()}_{route.strip('/').replace('/', '_')}")
        fn_name = _to_snake(op_id)
        summary = str(op.get("summary") or f"{method} {route}").replace('"', "'")
        req_schema = _request_schema(op)
        query_params = [p for p in (op.get("parameters") or []) if isinstance(p, dict) and p.get("in") == "query"]
        op_sec = op.get("security")
        needs_auth = default_auth if op_sec is None else bool(op_sec)
        resp_kind, _ts_ret = _response_kind(op)
        py_ret = "str" if resp_kind == "text" else ("list[dict[str, Any]]" if resp_kind == "ndjson" else "dict[str, Any]")

        sig_parts = ["self"]
        if req_schema is not None:
            sig_parts.append("payload: dict[str, Any]")
        if query_params:
            sig_parts.append("*")
            for qp in sorted(query_params, key=lambda p: str(p.get("name") or "")):
                qname = _to_snake(str(qp.get("name") or "param"))
                sig_parts.append(f"{qname}: str | None = None")

        lines.append("")
        lines.append(f"    def {fn_name}({', '.join(sig_parts)}) -> {py_ret}:")
        lines.append(f'        """{summary}"""')
        call_args = [f'"{method}"', f'"{route}"']
        if req_schema is not None:
            call_args.append("payload=payload")
        if query_params:
            pmap = ", ".join(
                f'"{qp.get("name")}": {_to_snake(str(qp.get("name") or "param"))}'
                for qp in sorted(query_params, key=lambda p: str(p.get("name") or ""))
            )
            call_args.append(f"params={{{pmap}}}")
        call_args.append(f"auth={needs_auth}")
        call_args.append(f'expect="{resp_kind}"')
        lines.append(f"        return self._request({', '.join(call_args)})")

    paths = doc.get("paths") or {}
    if "/scan" in paths:
        lines.extend([
            "",
            "    def scan(",
            "        self,",
            "        path: str,",
            "        *,",
            "        deep: bool = False,",
            "        budget_s: float | None = None,",
            "        ask: str | None = None,",
            "        approve: bool = False,",
            "        autonomous: bool = False,",
            "        defer_persist: bool = True,",
            "        parallel_waves: bool = True,",
            "        solver: str | None = None,",
            "    ) -> dict[str, Any]:",
            '        """Ergonomic typed helper for POST /scan with deep & budget_s options."""',
            "        payload: dict[str, Any] = {",
            '            "path": path,',
            '            "deep": deep,',
            '            "approve": approve,',
            '            "autonomous": autonomous,',
            '            "defer_persist": defer_persist,',
            '            "parallel_waves": parallel_waves,',
            "        }",
            "        if budget_s is not None:",
            '            payload["budget_s"] = budget_s',
            "        if ask is not None:",
            '            payload["ask"] = ask',
            "        if solver is not None:",
            '            payload["solver"] = solver',
            "        return self.post_scan(payload)",
        ])
    if "/explain-deep" in paths:
        lines.extend([
            "",
            "    def explain_deep(self, payload: dict[str, Any]) -> dict[str, Any]:",
            '        """Ergonomic typed helper for POST /explain-deep."""',
            "        return self.post_explain_deep(payload)",
        ])
    if "/deep-pack" in paths:
        lines.extend([
            "",
            "    def deep_pack(self, payload: dict[str, Any]) -> dict[str, Any]:",
            '        """Ergonomic typed helper for POST /deep-pack."""',
            "        return self.post_deep_pack(payload)",
        ])
    if "/deep-pack/verify" in paths:
        lines.extend([
            "",
            "    def verify_deep_pack(self, payload: dict[str, Any]) -> dict[str, Any]:",
            '        """Ergonomic typed helper for POST /deep-pack/verify."""',
            "        return self.post_deep_pack_verify(payload)",
        ])

    lines.extend([
        "",
        "",
        "RewbClientError = ToolGraphClientError",
        "RewbClient = ToolGraphClient",
        "",
    ])
    return "\n".join(lines)


def generate_typescript_sdk(spec: dict[str, Any] | None = None) -> str:
    """Generate a deterministic, zero-dependency TypeScript fetch SDK."""
    doc = spec if spec is not None else openapi_spec.build_openapi_spec()
    version = str((doc.get("info") or {}).get("version") or openapi_spec.DEFAULT_API_VERSION)
    servers = doc.get("servers") or []
    default_url = str((servers[0] or {}).get("url") if servers else openapi_spec.DEFAULT_SERVER_URL)
    default_auth = bool(doc.get("security"))

    lines: list[str] = [
        f"// Auto-generated tool-graph TypeScript SDK (OpenAPI {doc.get('openapi', '3.1.0')}, API v{version})",
        f'export const SDK_API_VERSION = "{version}";',
        "",
        "export interface ToolGraphClientOptions {",
        "  baseUrl?: string;",
        "  token?: string;",
        "  fetchImpl?: typeof fetch;",
        "}",
        "",
        "export type RewbClientOptions = ToolGraphClientOptions;",
        "",
        "export interface ScanOptions {",
        "  deep?: boolean;",
        "  budget_s?: number | null;",
        "  ask?: string | null;",
        "  approve?: boolean;",
        "  autonomous?: boolean;",
        "  defer_persist?: boolean;",
        "  parallel_waves?: boolean;",
        '  solver?: "hypergraph" | "astar" | "best_first" | null;',
        "}",
        "",
    ]

    schemas = (doc.get("components") or {}).get("schemas") or {}
    for sname in sorted(schemas):
        schema = schemas[sname] or {}
        props = schema.get("properties")
        if isinstance(props, dict) and props:
            req = set(schema.get("required") or ())
            lines.append(f"export interface {sname} {{")
            for prop_name in sorted(props):
                opt = "" if prop_name in req else "?"
                ts_type = _schema_to_ts(props[prop_name] or {})
                lines.append(f"  {prop_name}{opt}: {ts_type};")
            lines.append("}")
        else:
            lines.append(f"export type {sname} = {_schema_to_ts(schema)};")
        lines.append("")

    lines.extend([
        "export class ToolGraphClient {",
        "  private readonly baseUrl: string;",
        "  private readonly token?: string;",
        "  private readonly fetchImpl: typeof fetch;",
        "",
        "  constructor(options: ToolGraphClientOptions = {}) {",
        f'    this.baseUrl = (options.baseUrl ?? "{default_url}").replace(/\\/+$/, "");',
        "    this.token = options.token;",
        "    this.fetchImpl = options.fetchImpl ?? fetch;",
        "  }",
        "",
        "  private async request<T>(",
        "    method: string,",
        "    path: string,",
        "    opts: { payload?: unknown; params?: Record<string, string | undefined>; auth?: boolean; expect?: 'json' | 'text' | 'ndjson' } = {},",
        "  ): Promise<T> {",
        "    let url = `${this.baseUrl}${path}`;",
        "    if (opts.params) {",
        "      const qs = new URLSearchParams();",
        "      for (const [k, v] of Object.entries(opts.params)) {",
        "        if (v !== undefined) qs.set(k, v);",
        "      }",
        "      const s = qs.toString();",
        "      if (s) url = `${url}?${s}`;",
        "    }",
        "    const headers: Record<string, string> = {};",
        "    if (opts.auth !== false && this.token) {",
        "      headers['Authorization'] = `Bearer ${this.token}`;",
        "    }",
        "    let body: string | undefined;",
        "    if (opts.payload !== undefined) {",
        "      headers['Content-Type'] = 'application/json';",
        "      body = JSON.stringify(opts.payload);",
        "    }",
        "    const resp = await this.fetchImpl(url, { method, headers, body });",
        "    const text = await resp.text();",
        "    if (!resp.ok) {",
        "      throw new Error(`HTTP ${resp.status}: ${text.slice(0, 240)}`);",
        "    }",
        "    if (opts.expect === 'text') return text as unknown as T;",
        "    if (opts.expect === 'ndjson') {",
        "      return text.split(/\\r?\\n/).filter((l) => l.trim().length > 0).map((l) => JSON.parse(l)) as unknown as T;",
        "    }",
        "    return (text.trim() ? JSON.parse(text) : {}) as T;",
        "  }",
    ])

    for route, method, op in _iter_operations(doc):
        op_id = str(op.get("operationId") or f"{method.lower()}_{route.strip('/').replace('/', '_')}")
        fn_name = _to_camel(op_id)
        req_schema = _request_schema(op)
        query_params = [p for p in (op.get("parameters") or []) if isinstance(p, dict) and p.get("in") == "query"]
        op_sec = op.get("security")
        needs_auth = default_auth if op_sec is None else bool(op_sec)
        resp_kind, ts_ret = _response_kind(op)

        params_ts: list[str] = []
        opts_fields: list[str] = [f"auth: {'true' if needs_auth else 'false'}", f"expect: '{resp_kind}'"]
        if req_schema is not None:
            req_ts = _schema_to_ts(req_schema)
            params_ts.append(f"payload: {req_ts}")
            opts_fields.insert(0, "payload")
        if query_params:
            q_fields = "; ".join(
                f"{qp.get('name')}?: string"
                for qp in sorted(query_params, key=lambda p: str(p.get("name") or ""))
            )
            params_ts.append(f"params?: {{ {q_fields} }}")
            opts_fields.insert(0, "params")

        lines.append("")
        lines.append(f"  async {fn_name}({', '.join(params_ts)}): Promise<{ts_ret}> {{")
        lines.append(
            f'    return this.request<{ts_ret}>("{method}", "{route}", {{ {", ".join(opts_fields)} }});'
        )
        lines.append("  }")

    paths = doc.get("paths") or {}
    if "/scan" in paths:
        lines.extend([
            "",
            "  async scan(path: string, options: ScanOptions = {}): Promise<ScanEnvelope> {",
            "    return this.postScan({ path, ...options } as ScanRequest);",
            "  }",
        ])
    if "/explain-deep" in paths:
        lines.extend([
            "",
            "  async explainDeep(payload: ExplainDeepRequest): Promise<GenericObject> {",
            "    return this.postExplainDeep(payload);",
            "  }",
        ])
    if "/deep-pack" in paths:
        lines.extend([
            "",
            "  async deepPack(payload: DeepPackRequest): Promise<GenericObject> {",
            "    return this.postDeepPack(payload);",
            "  }",
        ])
    if "/deep-pack/verify" in paths:
        lines.extend([
            "",
            "  async verifyDeepPack(payload: DeepPackVerifyRequest): Promise<GenericObject> {",
            "    return this.postDeepPackVerify(payload);",
            "  }",
        ])

    lines.extend([
        "}",
        "",
        "export class RewbClient extends ToolGraphClient {}",
        "",
    ])
    return "\n".join(lines)


def generate_sdk(
    lang: str,
    *,
    version: str = openapi_spec.DEFAULT_API_VERSION,
    server_url: str = openapi_spec.DEFAULT_SERVER_URL,
    spec: dict[str, Any] | None = None,
) -> str:
    """Unified SDK generator dispatching to Python or TypeScript."""
    norm = lang.strip().lower()
    resolved_spec = spec if spec is not None else openapi_spec.build_openapi_spec(version=version, server_url=server_url)
    if norm in ("python", "py"):
        return generate_python_sdk(resolved_spec)
    if norm in ("typescript", "ts"):
        return generate_typescript_sdk(resolved_spec)
    raise ValueError(f"unsupported SDK language {lang!r}: expected 'python' or 'typescript'")


def _balanced_ts_delimiters(code: str) -> bool:
    """Verify balanced {}, (), [] in TypeScript code while ignoring comments & strings."""
    pairs = {"}": "{", ")": "(", "]": "["}
    stack: list[str] = []
    i = 0
    n = len(code)
    in_str: str | None = None
    in_line_comment = False
    in_block_comment = False

    while i < n:
        ch = code[i]
        nxt = code[i + 1] if i + 1 < n else ""
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        if in_str is not None:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch == "/" and nxt == "/":
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch in ("'", '"', "`"):
            in_str = ch
            i += 1
            continue
        if ch in "{([":
            stack.append(ch)
        elif ch in "})]":
            if not stack or stack[-1] != pairs[ch]:
                return False
            stack.pop()
        i += 1
    return not stack and in_str is None and not in_block_comment


def _self_check() -> dict[str, Any]:
    """Validate 35-route Python & TypeScript SDK v3 generation, AST/compile, TS balance, and determinism."""
    spec = openapi_spec.build_openapi_spec()
    routes = sorted((spec.get("paths") or {}).keys())
    schemas = sorted(((spec.get("components") or {}).get("schemas") or {}).keys())

    t0 = time.perf_counter()
    py_code = generate_sdk("python", spec=spec)
    ts_code = generate_sdk("typescript", spec=spec)
    gen_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    py_det = py_code == generate_sdk("python", spec=spec)
    ts_det = ts_code == generate_sdk("typescript", spec=spec)

    py_ast_ok = False
    py_compile_ok = False
    try:
        ast.parse(py_code)
        py_ast_ok = True
        compile(py_code, "<rewb_sdk.py>", "exec")
        py_compile_ok = True
    except SyntaxError:
        pass

    missing_py_routes = [r for r in routes if f'"{r}"' not in py_code]
    missing_ts_routes = [r for r in routes if f'"{r}"' not in ts_code]
    missing_ts_schemas = [
        s for s in schemas if f"export interface {s} " not in ts_code and f"export type {s} =" not in ts_code
    ]

    py_required = (
        "class ToolGraphClient:",
        "RewbClient = ToolGraphClient",
        "def scan(",
        "deep: bool = False",
        "budget_s: float | None = None",
        "def explain_deep(",
        "def deep_pack(",
        "def verify_deep_pack(",
        '"/web-scan"',
        '"/net-recon"',
        '"/iac-scan"',
        '"/ml-scan"',
        '"/evm-scan"',
        '"/auto-deep"',
        '"/email-scan"',
    )
    ts_required = (
        "export class ToolGraphClient {",
        "export class RewbClient extends ToolGraphClient {}",
        "async scan(",
        "deep?: boolean;",
        "budget_s?: number | null;",
        "async explainDeep(",
        "async deepPack(",
        "async verifyDeepPack(",
        '"/web-scan"',
        '"/net-recon"',
        '"/iac-scan"',
        '"/ml-scan"',
        '"/evm-scan"',
        '"/auto-deep"',
        '"/email-scan"',
    )
    missing_py_symbols = [tok for tok in py_required if tok not in py_code]
    missing_ts_symbols = [tok for tok in ts_required if tok not in ts_code]
    ts_balanced = _balanced_ts_delimiters(ts_code)
    pii_clean = re.search(r"[A-Za-z]:[/\\]Users[/\\]", py_code + ts_code) is None

    passed = (
        len(routes) >= 35
        and py_det
        and ts_det
        and py_ast_ok
        and py_compile_ok
        and ts_balanced
        and pii_clean
        and not missing_py_routes
        and not missing_ts_routes
        and not missing_ts_schemas
        and not missing_py_symbols
        and not missing_ts_symbols
    )
    return {
        "pass": passed,
        "generator_version": SDK_GENERATOR_VERSION,
        "api_version": (spec.get("info") or {}).get("version"),
        "route_count": len(routes),
        "py_route_parity": f"{len(routes) - len(missing_py_routes)}/{len(routes)}",
        "ts_route_parity": f"{len(routes) - len(missing_ts_routes)}/{len(routes)}",
        "schema_count": len(schemas),
        "py_bytes": len(py_code.encode()),
        "ts_bytes": len(ts_code.encode()),
        "gen_ms": gen_ms,
        "py_ast_ok": py_ast_ok,
        "py_compile_ok": py_compile_ok,
        "ts_balanced": ts_balanced,
        "pii_clean": pii_clean,
        "deterministic": py_det and ts_det,
        "missing_py_routes": missing_py_routes,
        "missing_ts_routes": missing_ts_routes,
        "missing_ts_schemas": missing_ts_schemas,
        "missing_py_symbols": missing_py_symbols,
        "missing_ts_symbols": missing_ts_symbols,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate zero-dependency Python or TypeScript SDK from OpenAPI 3.1.0.")
    parser.add_argument("--lang", choices=("python", "typescript", "py", "ts"), default=None)
    parser.add_argument("--version", default=openapi_spec.DEFAULT_API_VERSION)
    parser.add_argument("--server-url", default=openapi_spec.DEFAULT_SERVER_URL)
    parser.add_argument("--out", type=Path, default=None, help="Optional output file path")
    parser.add_argument("--self-check", action="store_true", help="Run built-in 34-route SDK v3 self-check")
    args = parser.parse_args(argv)
    if args.self_check:
        report = _self_check()
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if report["pass"] else 1
    if args.lang is None:
        parser.error("--lang is required unless --self-check is specified")
    code = generate_sdk(args.lang, version=args.version, server_url=args.server_url)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(code, encoding="utf-8")
    else:
        print(code, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
