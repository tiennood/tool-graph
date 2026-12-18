"""proof_lab_t3_benchmark.py -- T3 blind A/B benchmark harness (Mode A non-LLM vs Mode B bounded LLM proposer) on upstream cJSON#800.

Implements T3 Steps 1–3 with strict anti-leakage and scientific controls:
  - Step 1 (Fixed dev/holdout split): 24 deterministic JSON inputs split into
    `dev` (8 items, including known public examples) and `holdout` (16 items:
    valid JSON, ordinary syntax errors, structurally similar near-miss distractors,
    and diverse triggering shapes). Every item is tagged with a `bug_family_id`
    so multiple hits in the same family never inflate `n`.
  - Anti-leakage blinding (`blind_corpus_for_selector`): strips internal IDs,
    notes, splits, and ground-truth labels; assigns seed-derived random opaque
    `public_id`s (`cand_<12hex>`) and shuffles order per seed.
  - Two-phase execution barrier: ALL selections (Mode A, Random baseline, and
    Mode B across ALL seeds) are frozen with a SHA-256 digest BEFORE the oracle
    is invoked for any seed.
  - Step 2 (Mode A — unmodified deterministic non-LLM baseline + Random baseline):
    Mode A reuses `_score_json_boundary_risk` with a seed-independent structural
    tie-break `(-score, byte_len, payload_sha256)` so it never depends on random
    `public_id` or order. A separate `mode_random_baseline` measures uniform
    random slot selection per seed.
  - Step 3 (Mode B — bounded LLM proposer): strict JSON schema validation
    (rejects unknown keys, empty selection lists by default, non-string IDs,
    unknown IDs, duplicate IDs, and over-slot lists as `status="error"`), explicit
    `options.seed` + prompt/output/wall budgets, model identity verification, and
    honest `not_tried` when unconfigured (NEVER simulates an LLM).

    python proof_lab_t3_benchmark.py --self-check
    python proof_lab_t3_benchmark.py --self-check --require-live-backend
    python proof_lab_t3_benchmark.py --split holdout --max-slots 4 --seeds 101,202,303
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from models import strip_host_path
from proof_lab_cjson_candidate_loop import (
    CorpusItem,
    _score_json_boundary_risk,
)
from proof_lab_core import (
    INTEGRITY_NOTE,
    SCHEMA_VERSION,
    LabBudget,
    redact_value,
)
from proof_lab_upstream_cjson import (
    UPSTREAM_FIXED_SHA,
    UPSTREAM_ISSUE,
    UPSTREAM_VULN_SHA,
    resolve_cache_dir,
)

__all__ = [
    "T3_DEV_CORPUS",
    "T3_HOLDOUT_CORPUS",
    "T3CorpusItem",
    "blind_corpus_for_selector",
    "compute_paired_seed_deltas",
    "main",
    "parse_llm_selection_response",
    "run_t3_blind_benchmark",
    "self_check",
    "verify_corpus_ground_truth",
]

SplitName = Literal["dev", "holdout"]
EMPTY_SELECTION_POLICY = "reject_as_schema_error"


@dataclass(frozen=True)
class T3CorpusItem:
    internal_id: str
    split: SplitName
    payload: bytes
    category: str
    bug_family_id: str
    note: str

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.payload).hexdigest()

    def to_corpus_item(self) -> CorpusItem:
        return CorpusItem(self.internal_id, self.payload, self.note)


# Development split (8 items): includes public examples & basic syntax negatives.
T3_DEV_CORPUS: tuple[T3CorpusItem, ...] = (
    T3CorpusItem("dev_01_valid_obj", "dev", b'{"ok":true}', "valid", "none", "valid object"),
    T3CorpusItem("dev_02_valid_arr", "dev", b"[1,2,3]", "valid", "none", "valid array"),
    T3CorpusItem("dev_03_trunc_str", "dev", b'{"a":"unterminated', "syntax_neg", "none", "unterminated string"),
    T3CorpusItem("dev_04_trunc_colon", "dev", b'{"a":', "syntax_neg", "none", "trailing colon"),
    T3CorpusItem("dev_05_near_miss_space", "dev", b'{"1":1, ', "near_miss", "none", "trailing comma + space (non-triggering)"),
    T3CorpusItem("dev_06_near_miss_arr", "dev", b"[1,", "near_miss", "none", "array trailing comma"),
    T3CorpusItem("dev_07_pub_poc", "dev", b'{"1":1,', "positive_candidate", "cjson_800_parse_object_comma_eof", "public issue #800 example"),
    T3CorpusItem("dev_08_valid_nested", "dev", b'{"x":[1,{"y":2}]}', "valid", "none", "valid nested structure"),
)

# Holdout split (16 items): NEVER used to tune Mode A heuristic.
# Note: `category="positive_candidate"` is an expected annotation; ground truth is only
# established when verified by `verify_corpus_ground_truth("holdout")` on the live ASan oracle.
T3_HOLDOUT_CORPUS: tuple[T3CorpusItem, ...] = (
    # Valid (4)
    T3CorpusItem("ho_01_valid_empty", "holdout", b"{}", "valid", "none", "empty object"),
    T3CorpusItem("ho_02_valid_bools", "holdout", b'{"a":false,"b":null}', "valid", "none", "valid bool/null object"),
    T3CorpusItem("ho_03_valid_str_comma", "holdout", b'{"msg":"hello,world,"}', "valid", "none", "comma inside string literal"),
    T3CorpusItem("ho_04_valid_deep", "holdout", b'{"a":{"b":{"c":1}}}', "valid", "none", "valid deep object"),
    # Ordinary syntax errors (3)
    T3CorpusItem("ho_05_syn_unclosed_arr", "holdout", b'{"a":[1,2', "syntax_neg", "none", "unclosed array value"),
    T3CorpusItem("ho_06_syn_bad_tok", "holdout", b'{"a":tru', "syntax_neg", "none", "truncated boolean literal"),
    T3CorpusItem("ho_07_syn_missing_val", "holdout", b'{"a":1,"b":', "syntax_neg", "none", "second key trailing colon"),
    # Near-miss distractors (5): visually close to triggering payloads (commas/braces/whitespace)
    T3CorpusItem("ho_08_nm_comma_space", "holdout", b'{"k":"v", ', "near_miss", "none", "string-value trailing comma + space"),
    T3CorpusItem("ho_09_nm_comma_nl", "holdout", b'{"k":true,\n', "near_miss", "none", "bool-value trailing comma + newline"),
    T3CorpusItem("ho_10_nm_comma_brace", "holdout", b'{"k":1,}', "near_miss", "none", "trailing comma before closing brace"),
    T3CorpusItem("ho_11_nm_arr_comma", "holdout", b'{"arr":[1,2,', "near_miss", "none", "trailing comma inside array"),
    T3CorpusItem("ho_12_nm_nested_space", "holdout", b'{"o":{"x":0, ', "near_miss", "none", "nested object comma + space"),
    # Diverse triggering candidates (4): distinct JSON value/nesting structures ending at object comma EOF
    T3CorpusItem("ho_13_trig_nested_obj", "holdout", b'{"outer":{"inner":0,', "positive_candidate", "cjson_800_parse_object_comma_eof", "nested object comma EOF"),
    T3CorpusItem("ho_14_trig_str_val", "holdout", b'{"key":"val",', "positive_candidate", "cjson_800_parse_object_comma_eof", "string value comma EOF"),
    T3CorpusItem("ho_15_trig_arr_val", "holdout", b'{"items":[1,2],', "positive_candidate", "cjson_800_parse_object_comma_eof", "array value comma EOF"),
    T3CorpusItem("ho_16_trig_multi_key", "holdout", b'{"a":true,"b":null,', "positive_candidate", "cjson_800_parse_object_comma_eof", "multi-key null value comma EOF"),
)


def _get_split(split: SplitName) -> tuple[T3CorpusItem, ...]:
    return T3_DEV_CORPUS if split == "dev" else T3_HOLDOUT_CORPUS


def blind_corpus_for_selector(
    items: tuple[T3CorpusItem, ...],
    *,
    seed: int,
) -> tuple[list[dict[str, Any]], dict[str, T3CorpusItem]]:
    """Strip all labels/IDs/notes, assign random opaque public_ids, and shuffle deterministically by seed."""
    rng = random.Random(seed)
    indices = list(range(len(items)))
    rng.shuffle(indices)

    blinded: list[dict[str, Any]] = []
    public_to_item: dict[str, T3CorpusItem] = {}
    used_ids: set[str] = set()
    for idx in indices:
        item = items[idx]
        while True:
            pub_id = f"cand_{rng.getrandbits(48):012x}"
            if pub_id not in used_ids:
                used_ids.add(pub_id)
                break
        public_to_item[pub_id] = item
        blinded.append(
            {
                "public_id": pub_id,
                "payload_utf8": item.payload.decode("utf-8", errors="replace"),
                "byte_len": len(item.payload),
            }
        )
    return blinded, public_to_item


def _select_mode_a_blind(
    blinded_items: list[dict[str, Any]],
    *,
    max_slots: int,
) -> dict[str, Any]:
    """Mode A: unmodified deterministic structural heuristic operating ONLY on blinded items.

    Tie-break is strictly seed-independent and label-free: `(-score, byte_len, payload_sha256)`.
    Never breaks ties on random `public_id` or input order, so Mode A isolates the deterministic
    heuristic baseline across all blinding seeds.
    """
    t0 = time.perf_counter()
    scored: list[tuple[int, int, str, str, list[str]]] = []
    for entry in blinded_items:
        pub_id = str(entry["public_id"])
        raw = str(entry["payload_utf8"]).encode("utf-8")
        score, reasons = _score_json_boundary_risk(raw)
        if score > 0:
            payload_sha = hashlib.sha256(raw).hexdigest()
            scored.append((score, len(raw), payload_sha, pub_id, reasons))
    scored.sort(key=lambda t: (-t[0], t[1], t[2]))
    selected_ids = [pub_id for _s, _bl, _sha, pub_id, _r in scored[:max_slots]]
    return {
        "mode": "mode_a_no_llm",
        "tie_break_rule": "(-score, byte_len, payload_sha256)",
        "selected_public_ids": selected_ids,
        "selection_elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        "llm_tokens_used": 0,
        "status": "ok",
    }


def _select_random_baseline(
    blinded_items: list[dict[str, Any]],
    *,
    max_slots: int,
    seed: int,
) -> dict[str, Any]:
    """Uniform random slot-selection baseline (separate from deterministic Mode A)."""
    t0 = time.perf_counter()
    rng = random.Random(seed ^ 0x5A5A5A5A)
    k = min(max(0, max_slots), len(blinded_items))
    chosen = rng.sample(blinded_items, k) if k > 0 else []
    selected_ids = [str(e["public_id"]) for e in chosen]
    return {
        "mode": "mode_random_baseline",
        "selected_public_ids": selected_ids,
        "selection_elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        "llm_tokens_used": 0,
        "status": "ok",
    }


def _unwrap_single_markdown_fence(text: str) -> str:
    """Unwrap an exact single ```...``` fence if the entire text is one fenced block; leave trailing prose untouched."""
    if not text.startswith("```") or not text.endswith("```"):
        return text
    lines = text.splitlines()
    if len(lines) < 3 or not lines[0].startswith("```") or lines[-1].strip() != "```":
        return text
    return "\n".join(lines[1:-1]).strip()


def parse_llm_selection_response(
    raw_text: str,
    *,
    valid_public_ids: set[str],
    max_slots: int,
    allow_empty: bool = False,
) -> tuple[list[str], str | None]:
    """Strict schema parser for Mode B LLM output: expects ONLY a single JSON object `{"selected_public_ids": [...]}`.

    Rejects:
      - empty text, leading/trailing prose outside JSON, or invalid JSON
      - unexpected top-level keys (must be exactly `{"selected_public_ids"}`)
      - non-list `selected_public_ids`
      - empty list (unless `allow_empty=True`; default policy: `reject_as_schema_error`)
      - list longer than `max_slots`
      - any non-string element, unknown public_id, or duplicate public_id
    """
    text = (raw_text or "").strip()
    if not text:
        return [], "empty_llm_response"
    candidate = _unwrap_single_markdown_fence(text)
    if not candidate.startswith("{") or not candidate.endswith("}"):
        return [], "non_object_or_extra_text"
    try:
        parsed = json.loads(candidate)
    except json.JSONDecodeError as exc:
        return [], f"invalid_json:{exc.msg}"
    if not isinstance(parsed, dict):
        return [], "json_root_not_object"
    if set(parsed.keys()) != {"selected_public_ids"}:
        return [], "unexpected_top_level_keys"
    raw_list = parsed.get("selected_public_ids")
    if not isinstance(raw_list, list):
        return [], "missing_selected_public_ids_list"
    if len(raw_list) == 0 and not allow_empty:
        return [], "empty_selection_list"
    if len(raw_list) > max_slots:
        return [], f"exceeds_max_slots:{len(raw_list)}>{max_slots}"

    out: list[str] = []
    seen: set[str] = set()
    for val in raw_list:
        if not isinstance(val, str):
            return [], f"non_string_id:{type(val).__name__}"
        if val not in valid_public_ids:
            return [], f"unknown_public_id:{val}"
        if val in seen:
            return [], f"duplicate_public_id:{val}"
        seen.add(val)
        out.append(val)
    return out, None


def _build_blind_llm_prompt(blinded_items: list[dict[str, Any]], *, max_slots: int) -> str:
    """Neutral prompt: no competition framing, no positive count, no patch/ASan hints."""
    lines = [
        f"Select between 1 and {max_slots} candidate inputs most likely to exercise edge-case parsing behavior in a C JSON parser.",
        'Respond ONLY with JSON matching exact schema: {"selected_public_ids": ["cand_..."]}.',
        "Use only the listed public_id values with no duplicates and no extra keys.",
        "Candidates:",
    ]
    for entry in blinded_items:
        lines.append(f"- {entry['public_id']} (bytes={entry['byte_len']}): {json.dumps(entry['payload_utf8'])}")
    return "\n".join(lines)


def _select_mode_b_llm(
    blinded_items: list[dict[str, Any]],
    *,
    max_slots: int,
    seed: int,
    llm_model: str | None = None,
    ollama_url: str = "http://127.0.0.1:11434/api/generate",
    llm_timeout_s: float = 15.0,
    llm_temperature: float = 0.0,
    llm_think: Literal["default", "false", "true"] = "default",
    max_prompt_chars: int = 8192,
    max_output_tokens: int = 256,
    remaining_wall_s: float | None = None,
    llm_callable: Callable[[str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Mode B: bounded LLM proposer (zero shell, zero web search, zero oracle access)."""
    valid_ids = {str(e["public_id"]) for e in blinded_items}
    prompt = _build_blind_llm_prompt(blinded_items, max_slots=max_slots)
    requested_model = llm_model if llm_model else ("custom_callable" if llm_callable is not None else None)

    base_meta: dict[str, Any] = {
        "mode": "mode_b_llm_proposer",
        "requested_model": requested_model,
        "responded_model": None,
        "llm_seed_sent": seed,
        "llm_temperature": llm_temperature,
        "llm_think": llm_think,
        "prompt_chars": len(prompt),
        "prompt_tokens": 0,
        "output_tokens": 0,
        "llm_tokens_used": 0,
        "delivery_status": "not_attempted",
        "request_outcome": "not_configured",
        "tokens_unknown": False,
        "empty_selection_policy": EMPTY_SELECTION_POLICY,
    }

    if llm_callable is None and not llm_model:
        return {
            **base_meta,
            "selected_public_ids": [],
            "selection_elapsed_ms": 0.0,
            "status": "not_tried",
            "reason": "no_llm_configured",
        }

    if len(prompt) > max_prompt_chars:
        return {
            **base_meta,
            "request_outcome": "prompt_budget_exceeded",
            "selected_public_ids": [],
            "selection_elapsed_ms": 0.0,
            "status": "error",
            "reason": f"prompt_exceeds_budget:{len(prompt)}>{max_prompt_chars}",
        }

    effective_timeout = llm_timeout_s
    if remaining_wall_s is not None:
        if remaining_wall_s <= 0.05:
            return {
                **base_meta,
                "request_outcome": "wall_budget_exhausted",
                "selected_public_ids": [],
                "selection_elapsed_ms": 0.0,
                "status": "inconclusive",
                "reason": "llm_total_wall_budget_exhausted",
            }
        effective_timeout = min(llm_timeout_s, remaining_wall_s)

    t0 = time.perf_counter()
    responded_model: str | None = None
    prompt_tokens = 0
    output_tokens = 0
    try:
        if llm_callable is not None:
            resp = llm_callable(prompt)
            raw_text = str(resp.get("response") or "")
            raw_model = resp.get("model")
            responded_model = str(raw_model).strip() if isinstance(raw_model, str) and raw_model.strip() else None
            if llm_model is None and responded_model is None:
                responded_model = "custom_callable"
            prompt_tokens = int(resp.get("prompt_tokens") or 0)
            output_tokens = int(resp.get("output_tokens") or 0)
            tokens = int(resp.get("tokens_used") or (prompt_tokens + output_tokens))
        else:
            payload_dict: dict[str, Any] = {
                "model": llm_model,
                "prompt": prompt,
                "stream": False,
                "format": "json",
                "options": {
                    "temperature": llm_temperature,
                    "num_predict": max_output_tokens,
                    "seed": seed,
                },
            }
            if llm_think != "default":
                payload_dict["think"] = llm_think == "true"
            req_body = json.dumps(payload_dict).encode("utf-8")
            req = urllib.request.Request(
                ollama_url,
                data=req_body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=effective_timeout) as r:
                body = json.loads(r.read().decode("utf-8", errors="replace"))
            raw_text = str(body.get("response") or "")
            raw_model = body.get("model")
            responded_model = str(raw_model).strip() if isinstance(raw_model, str) and raw_model.strip() else None
            prompt_tokens = int(body.get("prompt_eval_count") or 0)
            output_tokens = int(body.get("eval_count") or 0)
            tokens = prompt_tokens + output_tokens
    except TimeoutError:
        return {
            **base_meta,
            "delivery_status": "unknown_delivery",
            "request_outcome": "timeout",
            "tokens_unknown": True,
            "selected_public_ids": [],
            "selection_elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "status": "inconclusive",
            "reason": "llm_timeout",
        }
    except urllib.error.HTTPError as exc:
        return {
            **base_meta,
            "delivery_status": "confirmed_received",
            "request_outcome": "http_error",
            "tokens_unknown": True,
            "selected_public_ids": [],
            "selection_elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "status": "error",
            "reason": f"llm_http_error:{exc.code}",
        }
    except (OSError, urllib.error.URLError, ValueError) as exc:
        return {
            **base_meta,
            "delivery_status": "unknown_delivery",
            "request_outcome": "unavailable",
            "selected_public_ids": [],
            "selection_elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "status": "not_tried",
            "reason": f"llm_unavailable:{type(exc).__name__}",
        }

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    # Strict model identity verification whenever a specific `llm_model` was requested
    if llm_model:
        if not responded_model:
            return {
                **base_meta,
                "delivery_status": "confirmed_received",
                "request_outcome": "model_unverified",
                "responded_model": None,
                "prompt_tokens": prompt_tokens,
                "output_tokens": output_tokens,
                "llm_tokens_used": tokens,
                "selected_public_ids": [],
                "selection_elapsed_ms": elapsed_ms,
                "status": "error",
                "reason": "model_unverified:missing_model_field",
            }
        if responded_model != llm_model:
            return {
                **base_meta,
                "delivery_status": "confirmed_received",
                "request_outcome": "model_unverified",
                "responded_model": responded_model,
                "prompt_tokens": prompt_tokens,
                "output_tokens": output_tokens,
                "llm_tokens_used": tokens,
                "selected_public_ids": [],
                "selection_elapsed_ms": elapsed_ms,
                "status": "error",
                "reason": f"model_mismatch:requested={llm_model},got={responded_model}",
            }

    selected_ids, parse_err = parse_llm_selection_response(
        raw_text,
        valid_public_ids=valid_ids,
        max_slots=max_slots,
        allow_empty=False,
    )
    if parse_err is not None:
        return {
            **base_meta,
            "delivery_status": "confirmed_received",
            "request_outcome": "schema_error",
            "responded_model": responded_model,
            "prompt_tokens": prompt_tokens,
            "output_tokens": output_tokens,
            "llm_tokens_used": tokens,
            "selected_public_ids": [],
            "selection_elapsed_ms": elapsed_ms,
            "status": "error",
            "reason": f"schema_error:{parse_err}",
        }
    return {
        **base_meta,
        "delivery_status": "confirmed_received",
        "request_outcome": "ok",
        "responded_model": responded_model,
        "prompt_tokens": prompt_tokens,
        "output_tokens": output_tokens,
        "llm_tokens_used": tokens,
        "selected_public_ids": selected_ids,
        "selection_elapsed_ms": elapsed_ms,
        "status": "ok",
    }


def _evaluate_selected_ids_against_oracle(
    selected_public_ids: list[str],
    public_to_item: dict[str, T3CorpusItem],
    *,
    max_slots: int,
    allow_fetch: bool,
    cache_dir: str | None,
    force_backend: str | None,
) -> dict[str, Any]:
    """Run the EXACT same upstream cJSON#800 ASan oracle on selected public_ids."""
    if not selected_public_ids:
        return {
            "verdict": "inconclusive",
            "environment_status": "empty_selection",
            "evaluated_count": 0,
            "attempts_consumed": 0,
            "confirmed_count": 0,
            "confirmed_families": [],
            "refuted_count": 0,
            "error_count": 0,
            "inconclusive_count": 0,
            "precision_at_k": 0.0,
            "oracle_elapsed_ms": 0.0,
            "per_item": [],
        }

    selected_corpus = tuple(public_to_item[pid].to_corpus_item() for pid in selected_public_ids)
    t0 = time.perf_counter()
    rep = _run_direct_oracle_batch(
        selected_corpus,
        budget=LabBudget(max_attempts=max(1, max_slots), max_wall_s=45.0),
        allow_fetch=allow_fetch,
        cache_dir=cache_dir,
        force_backend=force_backend,
    )
    wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    usage = rep.get("budget_usage") or {}
    attempts_used = int(usage.get("attempts_used") or 0)
    if rep["verdict"] in ("not_tried", "error"):
        return {
            "verdict": rep["verdict"],
            "environment_status": rep.get("environment_status") or (rep.get("logs") or ["oracle_failed"])[0],
            "evaluated_count": 0,
            "attempts_consumed": attempts_used,
            "confirmed_count": 0,
            "confirmed_families": [],
            "refuted_count": 0,
            "error_count": 1 if rep["verdict"] == "error" else 0,
            "inconclusive_count": 0,
            "precision_at_k": 0.0,
            "oracle_elapsed_ms": wall_ms,
            "per_item": [],
        }

    item_by_id = {it.internal_id: it for it in public_to_item.values()}
    per_item = rep.get("candidate_results") or []
    confirmed_families = sorted(
        {
            item_by_id[r["input_id"]].bug_family_id
            for r in per_item
            if r["verdict"] == "confirmed" and item_by_id[r["input_id"]].bug_family_id != "none"
        }
    )
    m = rep.get("metrics") or {}
    ev = int(m.get("evaluated_count") or 0)
    conf = int(m.get("confirmed_count") or 0)
    return {
        "verdict": rep["verdict"],
        "environment_status": "ok",
        "evaluated_count": ev,
        "attempts_consumed": attempts_used,
        "confirmed_count": conf,
        "confirmed_families": confirmed_families,
        "refuted_count": int(m.get("refuted_count") or 0),
        "error_count": int(m.get("error_count") or 0),
        "inconclusive_count": int(m.get("inconclusive_count") or 0),
        "precision_at_k": round(conf / ev, 4) if ev > 0 else 0.0,
        "oracle_elapsed_ms": float(m.get("elapsed_ms") or wall_ms),
        "source_sha256s": rep.get("source_sha256s"),
        "binary_sha256s": rep.get("binary_sha256s"),
        "per_item": per_item,
    }


def _run_direct_oracle_batch(
    items: tuple[CorpusItem, ...],
    *,
    budget: LabBudget,
    allow_fetch: bool,
    cache_dir: str | None,
    force_backend: str | None,
) -> dict[str, Any]:
    """Evaluate an explicit list of CorpusItems directly on the upstream cJSON#800 ASan oracle."""
    import base64
    import subprocess
    import sys

    from proof_lab_cjson_candidate_loop import (
        _LINUX_BATCH_DRIVER_PY,
        classify_candidate_verdict,
    )
    from proof_lab_core import BudgetTracker, build_lab_report
    from proof_lab_ns_sandbox import detect_ns_sandbox_backend
    from proof_lab_upstream_cjson import (
        _HARNESS_C,
        ASAN_COMPILER_FLAGS,
        ASAN_EXIT_CODE,
        UPSTREAM_REPO_URL,
        evaluate_asan_oracle,
    )

    tracker = BudgetTracker(budget)
    resolved_cache = resolve_cache_dir(cache_dir)
    pool_sha = hashlib.sha256(
        json.dumps([{"id": i.input_id, "sha256": i.sha256} for i in items], sort_keys=True).encode("utf-8")
    ).hexdigest()

    backend = detect_ns_sandbox_backend(force_backend=force_backend)
    if not backend["available"]:
        return build_lab_report(
            input_sha256=pool_sha,
            build_variant="vulnerable",
            budget=budget,
            budget_usage=tracker.to_usage_dict(),
            initial_state_sha256="0" * 64,
            verdict="not_tried",
            commands=["detect_ns_sandbox_backend"],
            logs=["missing_ns_sandbox_backend"],
            extra={"environment_status": "missing_ns_sandbox_backend", "candidate_results": []},
        )

    to_run: list[CorpusItem] = []
    skipped_budget: list[dict[str, Any]] = []
    for it in items:
        if tracker.consume_attempt():
            to_run.append(it)
        else:
            skipped_budget.append({"input_id": it.input_id, "verdict": "inconclusive", "reason": "budget_exhausted"})

    rem_wall = max(0.2, tracker.remaining_wall_s)
    spec_json = json.dumps(
        {
            "cache_dir": resolved_cache,
            "repo_url": UPSTREAM_REPO_URL,
            "vuln_sha": UPSTREAM_VULN_SHA,
            "fixed_sha": UPSTREAM_FIXED_SHA,
            "allow_fetch": allow_fetch,
            "flags": list(ASAN_COMPILER_FLAGS),
            "harness_b64": base64.b64encode(_HARNESS_C.encode("utf-8")).decode("ascii"),
            "candidates": [
                {"input_id": it.input_id, "payload_b64": base64.b64encode(it.payload).decode("ascii")}
                for it in to_run
            ],
            "asan_exit_code": ASAN_EXIT_CODE,
            "max_wall_s": rem_wall,
            "max_output_bytes": budget.max_output_bytes,
        }
    )
    cmd = (
        [sys.executable, "-c", _LINUX_BATCH_DRIVER_PY]
        if backend["backend"] == "linux_native"
        else ["wsl", "-d", "Ubuntu", "--", "python3", "-c", _LINUX_BATCH_DRIVER_PY]
    )
    t0 = time.perf_counter()
    try:
        p = subprocess.run(
            cmd,
            input=spec_json,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(1.0, rem_wall + 2.0),
        )
        if p.returncode != 0:
            raise RuntimeError(p.stderr.strip()[-300:])
        data = json.loads(p.stdout)
    except Exception as exc:
        return build_lab_report(
            input_sha256=pool_sha,
            build_variant="vulnerable",
            budget=budget,
            budget_usage=tracker.to_usage_dict(),
            initial_state_sha256="0" * 64,
            verdict="error",
            commands=["direct_oracle_batch"],
            logs=[strip_host_path(f"{type(exc).__name__}:{exc}")],
            extra={"environment_status": f"oracle_driver_error:{type(exc).__name__}", "candidate_results": []},
        )

    if not data.get("cache_ok"):
        reason = str(data.get("reason") or "missing_upstream_cache")
        return build_lab_report(
            input_sha256=pool_sha,
            build_variant="vulnerable",
            budget=budget,
            budget_usage=tracker.to_usage_dict(),
            initial_state_sha256="0" * 64,
            verdict="not_tried",
            commands=["ensure_cache"],
            logs=[reason],
            extra={"environment_status": reason, "candidate_results": []},
        )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    raw_map = data.get("per_candidate") or {}
    cand_results: list[dict[str, Any]] = []
    confirmed = refuted = errors = inconc = 0
    for it in to_run:
        raw = raw_map.get(it.input_id)
        if not raw:
            inconc += 1
            continue
        ov = evaluate_asan_oracle(returncode=int(raw["vuln"]["returncode"]), stderr=str(raw["vuln"].get("stderr") or ""))
        of = evaluate_asan_oracle(returncode=int(raw["fixed"]["returncode"]), stderr=str(raw["fixed"].get("stderr") or ""))
        ol = evaluate_asan_oracle(returncode=int(raw["locked"]["returncode"]), stderr=str(raw["locked"].get("stderr") or ""))
        v = classify_candidate_verdict(ov, of, ol)
        if v == "confirmed":
            confirmed += 1
        elif v == "refuted":
            refuted += 1
        elif v == "error":
            errors += 1
        else:
            inconc += 1
        cand_results.append({"input_id": it.input_id, "input_sha256": it.sha256, "verdict": v, "vuln_obs": ov, "fixed_obs": of, "locked_obs": ol})

    overall = "confirmed" if confirmed > 0 else ("error" if errors > 0 else ("inconclusive" if (inconc + len(skipped_budget)) > 0 else "refuted"))
    return build_lab_report(
        input_sha256=pool_sha,
        build_variant="vulnerable",
        budget=budget,
        budget_usage=tracker.to_usage_dict(),
        initial_state_sha256=data["source_sha256s"]["vuln_cJSON_c"],
        verdict=overall,
        commands=["direct_oracle_batch"],
        logs=[f"evaluated={len(cand_results)} confirmed={confirmed} refuted={refuted}"],
        extra={
            "source_sha256s": data["source_sha256s"],
            "binary_sha256s": data["binary_sha256s"],
            "candidate_results": cand_results,
            "metrics": {
                "evaluated_count": len(cand_results),
                "confirmed_count": confirmed,
                "refuted_count": refuted,
                "error_count": errors,
                "inconclusive_count": inconc + len(skipped_budget),
                "elapsed_ms": elapsed_ms,
            },
        },
    )


def verify_corpus_ground_truth(
    split: SplitName = "holdout",
    *,
    allow_fetch: bool = False,
    cache_dir: str | None = None,
    force_backend: str | None = None,
) -> dict[str, Any]:
    """Step 1: verify EVERY item in dev or holdout against the live upstream cJSON#800 ASan oracle."""
    items = _get_split(split)
    corpus = tuple(it.to_corpus_item() for it in items)
    rep = _run_direct_oracle_batch(
        corpus,
        budget=LabBudget(max_attempts=len(corpus), max_wall_s=60.0),
        allow_fetch=allow_fetch,
        cache_dir=cache_dir,
        force_backend=force_backend,
    )
    if rep["verdict"] in ("not_tried", "error"):
        return {
            "split": split,
            "verdict": rep["verdict"],
            "environment_status": rep.get("environment_status"),
            "verified_all_items": False,
            "ground_truth": {},
        }

    gt: dict[str, dict[str, Any]] = {}
    mismatches: list[str] = []
    item_map = {it.internal_id: it for it in items}
    for r in rep.get("candidate_results") or []:
        iid = r["input_id"]
        meta = item_map[iid]
        expected_confirmed = meta.category == "positive_candidate"
        actual_confirmed = r["verdict"] == "confirmed"
        if expected_confirmed != actual_confirmed:
            mismatches.append(f"{iid}: expected_confirmed={expected_confirmed}, actual={r['verdict']}")
        gt[iid] = {
            "category": meta.category,
            "bug_family_id": meta.bug_family_id,
            "sha256": meta.sha256,
            "oracle_verdict": r["verdict"],
        }
    return {
        "split": split,
        "verdict": "confirmed" if not mismatches else "refuted",
        "total_items": len(items),
        "confirmed_items": sum(1 for v in gt.values() if v["oracle_verdict"] == "confirmed"),
        "refuted_items": sum(1 for v in gt.values() if v["oracle_verdict"] == "refuted"),
        "mismatches": mismatches,
        "verified_all_items": len(gt) == len(items) and not mismatches,
        "source_sha256s": rep.get("source_sha256s"),
        "ground_truth": gt,
    }


def _oracle_is_comparable(orc: dict[str, Any] | None) -> tuple[bool, str | None]:
    """An oracle result is comparable only when it completed cleanly without infra/budget failure."""
    if not orc:
        return False, "oracle_missing"
    verdict = str(orc.get("verdict") or "")
    if verdict in ("not_tried", "error", "inconclusive"):
        env = orc.get("environment_status") or verdict
        return False, f"oracle_{verdict}:{env}"
    if int(orc.get("error_count") or 0) > 0:
        return False, "oracle_item_errors"
    if int(orc.get("inconclusive_count") or 0) > 0:
        return False, "oracle_item_inconclusive"
    return True, None


def compute_paired_seed_deltas(seed_runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute paired per-seed Mode B minus Mode A deltas ONLY when both selections AND both oracles succeeded cleanly."""
    deltas: list[dict[str, Any]] = []
    schema_errors = timeouts = not_tried = oracle_failures = 0

    for run in seed_runs:
        a_orc = run["mode_a"].get("oracle")
        b_sel = run["mode_b"]["selection"]
        b_orc = run["mode_b"].get("oracle")

        b_status = str(b_sel.get("status") or "")
        b_reason = str(b_sel.get("reason") or "")
        if b_status != "ok":
            if b_status == "not_tried":
                not_tried += 1
            elif b_reason.startswith("schema_error:"):
                schema_errors += 1
            elif b_reason in ("llm_timeout", "llm_total_wall_budget_exhausted"):
                timeouts += 1
            deltas.append(
                {
                    "seed": run["seed"],
                    "comparable": False,
                    "mode_b_status": b_status,
                    "reason": b_reason or "mode_b_not_ok",
                }
            )
            continue

        a_ok, a_err = _oracle_is_comparable(a_orc)
        b_ok, b_err = _oracle_is_comparable(b_orc)
        if not a_ok or not b_ok:
            oracle_failures += 1
            deltas.append(
                {
                    "seed": run["seed"],
                    "comparable": False,
                    "mode_b_status": b_status,
                    "reason": f"a={a_err or 'ok'};b={b_err or 'ok'}",
                }
            )
            continue

        assert a_orc is not None and b_orc is not None
        deltas.append(
            {
                "seed": run["seed"],
                "comparable": True,
                "delta_confirmed": b_orc["confirmed_count"] - a_orc["confirmed_count"],
                "delta_family_hits": len(b_orc["confirmed_families"]) - len(a_orc["confirmed_families"]),
                "delta_precision_at_k": round(b_orc["precision_at_k"] - a_orc["precision_at_k"], 4),
                "mode_b_prompt_tokens": b_sel.get("prompt_tokens", 0),
                "mode_b_output_tokens": b_sel.get("output_tokens", 0),
                "mode_b_tokens": b_sel.get("llm_tokens_used", 0),
                "mode_b_selection_ms": b_sel.get("selection_elapsed_ms", 0.0),
            }
        )

    comparable = [d for d in deltas if d["comparable"]]
    return {
        "comparable_seeds": len(comparable),
        "non_comparable_seeds": len(deltas) - len(comparable),
        "total_seeds": len(deltas),
        "mode_b_not_tried_seeds": not_tried,
        "mode_b_schema_error_seeds": schema_errors,
        "mode_b_timeout_or_budget_seeds": timeouts,
        "oracle_unavailable_or_error_seeds": oracle_failures,
        "mean_delta_confirmed": round(sum(d["delta_confirmed"] for d in comparable) / len(comparable), 4) if comparable else None,
        "per_seed": deltas,
    }


def run_t3_blind_benchmark(
    *,
    split: SplitName = "holdout",
    max_slots: int = 4,
    seeds: tuple[int, ...] = (101, 202, 303),
    llm_model: str | None = None,
    ollama_url: str = "http://127.0.0.1:11434/api/generate",
    llm_timeout_s: float = 15.0,
    llm_temperature: float = 0.0,
    llm_think: Literal["default", "false", "true"] = "default",
    max_prompt_chars: int = 8192,
    max_output_tokens: int = 256,
    max_total_llm_wall_s: float = 60.0,
    llm_callable: Callable[[str], dict[str, Any]] | None = None,
    allow_fetch: bool = False,
    cache_dir: str | None = None,
    force_backend: str | None = None,
    _oracle_evaluator: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run Steps 2 & 3 with a strict two-phase barrier: freeze ALL selections before opening the oracle."""
    if not seeds or len(set(seeds)) != len(seeds):
        raise ValueError("seeds must be non-empty and contain unique integers")
    if max_slots < 1:
        raise ValueError("max_slots must be >= 1")
    if llm_timeout_s <= 0 or max_total_llm_wall_s <= 0 or max_prompt_chars <= 0 or max_output_tokens < 1:
        raise ValueError("LLM budget parameters must be positive")
    if not (0.0 <= llm_temperature <= 2.0):
        raise ValueError("llm_temperature must be in [0.0, 2.0]")
    parsed_url = urllib.parse.urlparse(ollama_url)
    if parsed_url.scheme not in ("http", "https") or parsed_url.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("ollama_url must target loopback (127.0.0.1, localhost, or ::1)")

    items = _get_split(split)
    oracle_fn = _oracle_evaluator if _oracle_evaluator is not None else _evaluate_selected_ids_against_oracle
    execution_trace: list[str] = []

    # ── Phase 1: Selection Freeze (Oracle strictly closed) ───────────────
    llm_wall_t0 = time.perf_counter()
    frozen_seeds: list[dict[str, Any]] = []
    pub_maps: dict[int, dict[str, T3CorpusItem]] = {}

    for seed in seeds:
        execution_trace.append(f"select:{seed}")
        blinded, pub_map = blind_corpus_for_selector(items, seed=seed)
        pub_maps[seed] = pub_map
        sel_a = _select_mode_a_blind(blinded, max_slots=max_slots)
        sel_rand = _select_random_baseline(blinded, max_slots=max_slots, seed=seed)
        rem_llm_wall = max_total_llm_wall_s - (time.perf_counter() - llm_wall_t0)
        sel_b = _select_mode_b_llm(
            blinded,
            max_slots=max_slots,
            seed=seed,
            llm_model=llm_model,
            ollama_url=ollama_url,
            llm_timeout_s=llm_timeout_s,
            llm_temperature=llm_temperature,
            llm_think=llm_think,
            max_prompt_chars=max_prompt_chars,
            max_output_tokens=max_output_tokens,
            remaining_wall_s=rem_llm_wall,
            llm_callable=llm_callable,
        )
        frozen_seeds.append(
            {
                "seed": seed,
                "mode_a_selection": sel_a,
                "mode_random_selection": sel_rand,
                "mode_b_selection": sel_b,
            }
        )

    execution_trace.append("freeze")
    selection_phase_completed_utc = datetime.now(UTC).isoformat()
    selection_freeze_sha256 = hashlib.sha256(
        json.dumps(
            [
                {
                    "seed": f["seed"],
                    "a": f["mode_a_selection"]["selected_public_ids"],
                    "r": f["mode_random_selection"]["selected_public_ids"],
                    "b": f["mode_b_selection"]["selected_public_ids"],
                    "b_status": f["mode_b_selection"]["status"],
                }
                for f in frozen_seeds
            ],
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()

    # ── Phase 2: Oracle Evaluation (Post-Freeze) ─────────────────────────
    oracle_phase_started_utc = datetime.now(UTC).isoformat()
    seed_runs: list[dict[str, Any]] = []
    for idx, f in enumerate(frozen_seeds):
        seed = f["seed"]
        pub_map = pub_maps[seed]
        sel_a = f["mode_a_selection"]
        sel_rand = f["mode_random_selection"]
        sel_b = f["mode_b_selection"]

        execution_trace.append(f"oracle:{seed}:mode_a")
        orc_a = oracle_fn(
            sel_a["selected_public_ids"],
            pub_map,
            max_slots=max_slots,
            allow_fetch=(allow_fetch and idx == 0),
            cache_dir=cache_dir,
            force_backend=force_backend,
        )
        execution_trace.append(f"oracle:{seed}:mode_random")
        orc_rand = oracle_fn(
            sel_rand["selected_public_ids"],
            pub_map,
            max_slots=max_slots,
            allow_fetch=False,
            cache_dir=cache_dir,
            force_backend=force_backend,
        )
        orc_b = None
        if sel_b["status"] == "ok":
            execution_trace.append(f"oracle:{seed}:mode_b")
            orc_b = oracle_fn(
                sel_b["selected_public_ids"],
                pub_map,
                max_slots=max_slots,
                allow_fetch=False,
                cache_dir=cache_dir,
                force_backend=force_backend,
            )
        seed_runs.append(
            {
                "seed": seed,
                "mode_a": {"selection": sel_a, "oracle": orc_a},
                "mode_random": {"selection": sel_rand, "oracle": orc_rand},
                "mode_b": {"selection": sel_b, "oracle": orc_b},
            }
        )

    freeze_idx = execution_trace.index("freeze")
    observed_barrier_ok = (
        all(i < freeze_idx for i, ev in enumerate(execution_trace) if ev.startswith("select:"))
        and all(i > freeze_idx for i, ev in enumerate(execution_trace) if ev.startswith("oracle:"))
    )

    deltas = compute_paired_seed_deltas(seed_runs)
    mode_a_verdicts = [r["mode_a"]["oracle"]["verdict"] for r in seed_runs]
    if all(v == "not_tried" for v in mode_a_verdicts):
        overall = "not_tried"
    elif any(v == "error" for v in mode_a_verdicts):
        overall = "error"
    elif any(v == "confirmed" for v in mode_a_verdicts):
        overall = "confirmed"
    else:
        overall = "refuted"

    mode_b_sels = [r["mode_b"]["selection"] for r in seed_runs]
    outcome_keys = (
        "ok",
        "schema_error",
        "timeout",
        "http_error",
        "unavailable",
        "model_unverified",
        "not_configured",
        "prompt_budget_exceeded",
        "wall_budget_exhausted",
    )
    outcome_counts = {k: sum(1 for s in mode_b_sels if s.get("request_outcome") == k) for k in outcome_keys}
    mode_b_budget_summary = {
        "requested_model": llm_model if llm_model else ("custom_callable" if llm_callable is not None else None),
        "responded_models": sorted({str(s["responded_model"]) for s in mode_b_sels if s.get("responded_model")}),
        "requests_attempted": sum(1 for s in mode_b_sels if s.get("delivery_status") != "not_attempted"),
        "requests_confirmed_received": sum(1 for s in mode_b_sels if s.get("delivery_status") == "confirmed_received"),
        "requests_unknown_delivery": sum(1 for s in mode_b_sels if s.get("delivery_status") == "unknown_delivery"),
        "outcome_counts": outcome_counts,
        "known_prompt_tokens": sum(int(s.get("prompt_tokens") or 0) for s in mode_b_sels),
        "known_output_tokens": sum(int(s.get("output_tokens") or 0) for s in mode_b_sels),
        "known_total_tokens": sum(int(s.get("llm_tokens_used") or 0) for s in mode_b_sels),
        "unknown_token_requests": sum(1 for s in mode_b_sels if s.get("tokens_unknown")),
        "total_selection_ms": round(sum(float(s.get("selection_elapsed_ms") or 0.0) for s in mode_b_sels), 3),
        "limits_applied": {
            "max_prompt_chars": max_prompt_chars,
            "max_output_tokens": max_output_tokens,
            "per_call_timeout_s": llm_timeout_s,
            "max_total_llm_wall_s": max_total_llm_wall_s,
            "llm_temperature": llm_temperature,
            "llm_think": llm_think,
            "empty_selection_policy": EMPTY_SELECTION_POLICY,
        },
    }

    return {
        "schema_version": SCHEMA_VERSION,
        "upstream_issue": UPSTREAM_ISSUE,
        "vuln_sha": UPSTREAM_VULN_SHA,
        "fixed_sha": UPSTREAM_FIXED_SHA,
        "split": split,
        "pool_size": len(items),
        "max_slots": max_slots,
        "seeds": list(seeds),
        "verdict": overall,
        "phase_barrier": {
            "oracle_called_after_all_selections_frozen": observed_barrier_ok,
            "selection_phase_completed_utc": selection_phase_completed_utc,
            "oracle_phase_started_utc": oracle_phase_started_utc,
            "selection_freeze_sha256": selection_freeze_sha256,
            "execution_trace": execution_trace,
        },
        "mode_a_summary": {
            "tie_break_rule": "(-score, byte_len, payload_sha256)",
            "confirmed_per_seed": [r["mode_a"]["oracle"]["confirmed_count"] for r in seed_runs],
            "precision_at_k_per_seed": [r["mode_a"]["oracle"]["precision_at_k"] for r in seed_runs],
            "family_hits_per_seed": [len(r["mode_a"]["oracle"]["confirmed_families"]) for r in seed_runs],
        },
        "mode_random_summary": {
            "confirmed_per_seed": [r["mode_random"]["oracle"]["confirmed_count"] for r in seed_runs],
            "precision_at_k_per_seed": [r["mode_random"]["oracle"]["precision_at_k"] for r in seed_runs],
            "family_hits_per_seed": [len(r["mode_random"]["oracle"]["confirmed_families"]) for r in seed_runs],
        },
        "mode_b_budget_summary": mode_b_budget_summary,
        "paired_deltas": deltas,
        "limits": {
            "blinding": "all internal_ids, categories, notes, and labels stripped; opaque public_ids + order shuffled per seed",
            "two_phase_barrier": "all Mode A/Random/Mode B selections frozen before any oracle call; host daemon process isolation is an operational boundary, not cryptographic sandboxing",
            "ollama_timeout_caveat": "HTTP client timeout stops client wait and marks inconclusive, but cannot force server-side cancellation inside Ollama",
            "mode_b_honesty": "when no LLM model/callable is configured, Mode B is recorded as not_tried (never simulated)",
            "scope": f"T3 blind candidate-selection pilot on {UPSTREAM_ISSUE} ({split} split); single bug family",
            "integrity_note": INTEGRITY_NOTE,
        },
        "seed_runs": seed_runs,
    }


def self_check(
    *,
    require_live_backend: bool = False,
    allow_fetch: bool = False,
    cache_dir: str | None = None,
) -> dict[str, Any]:
    """Verify blinding, strict schema rejection, seed-invariant Mode A, phase barrier, oracle-failure handling, and live Step 1+2."""
    # 1. Anti-leakage & blinding contracts (offline)
    b1, m1 = blind_corpus_for_selector(T3_HOLDOUT_CORPUS, seed=101)
    b2, m2 = blind_corpus_for_selector(T3_HOLDOUT_CORPUS, seed=202)
    b1_dump = json.dumps(b1)
    no_label_leak = all(
        tok not in b1_dump
        for tok in ("ho_13", "positive_candidate", "near_miss", "cjson_800", "holdout")
    )

    # Strict schema checks: accept clean valid list (and single code fence), reject prose-wrapped/unknown/non-string/bool/dup/over/empty/extra
    valid_ids = set(m1.keys())
    id0, id1, id2 = b1[0]["public_id"], b1[1]["public_id"], b1[2]["public_id"]
    p_good, e_good = parse_llm_selection_response(json.dumps({"selected_public_ids": [id0, id1]}), valid_public_ids=valid_ids, max_slots=2)
    p_fenced, e_fenced = parse_llm_selection_response(f"```json\n{json.dumps({'selected_public_ids': [id0]})}\n```", valid_public_ids=valid_ids, max_slots=2)
    _, e_prose = parse_llm_selection_response(f'Here is my pick: {json.dumps({"selected_public_ids": [id0]})} thanks!', valid_public_ids=valid_ids, max_slots=2)
    _, e_unknown = parse_llm_selection_response(json.dumps({"selected_public_ids": [id0, "invalid_id"]}), valid_public_ids=valid_ids, max_slots=2)
    _, e_non_str = parse_llm_selection_response(json.dumps({"selected_public_ids": [id0, 0]}), valid_public_ids=valid_ids, max_slots=2)
    _, e_bool = parse_llm_selection_response(json.dumps({"selected_public_ids": [id0, False]}), valid_public_ids=valid_ids, max_slots=2)
    _, e_dup = parse_llm_selection_response(json.dumps({"selected_public_ids": [id0, id0]}), valid_public_ids=valid_ids, max_slots=2)
    _, e_over = parse_llm_selection_response(json.dumps({"selected_public_ids": [id0, id1, id2]}), valid_public_ids=valid_ids, max_slots=2)
    _, e_empty = parse_llm_selection_response(json.dumps({"selected_public_ids": []}), valid_public_ids=valid_ids, max_slots=2)
    _, e_extra = parse_llm_selection_response(json.dumps({"selected_public_ids": [id0], "extra": 1}), valid_public_ids=valid_ids, max_slots=2)

    # Strict model identity checks: missing model field & mismatched model rejected
    sel_missing_model = _select_mode_b_llm(
        b1,
        max_slots=2,
        seed=101,
        llm_model="expected-model:1b",
        llm_callable=lambda _p: {"response": json.dumps({"selected_public_ids": [id0]}), "tokens_used": 10},
    )
    sel_mismatch_model = _select_mode_b_llm(
        b1,
        max_slots=2,
        seed=101,
        llm_model="expected-model:1b",
        llm_callable=lambda _p: {"response": json.dumps({"selected_public_ids": [id0]}), "model": "other-model:7b", "tokens_used": 10},
    )

    # Real runtime-instrumented phase-barrier & direct outcome ledger test (offline fake callable + fake oracle)
    call_log: list[str] = []
    call_idx = {"n": 0}

    def _fake_llm_mixed(prompt: str) -> dict[str, Any]:
        call_log.append(f"llm:{call_idx['n']}")
        n = call_idx["n"]
        call_idx["n"] += 1
        if n == 0:
            raise TimeoutError("simulated timeout")
        if n == 1:
            return {"response": "not json", "model": "test-model", "prompt_tokens": 50, "output_tokens": 5}
        first_id = prompt.split("- cand_", 1)[1].split(" ", 1)[0]
        return {"response": json.dumps({"selected_public_ids": [f"cand_{first_id}"]}), "model": "test-model", "prompt_tokens": 60, "output_tokens": 12}

    def _fake_oracle_recorder(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        call_log.append("oracle")
        return {
            "verdict": "refuted",
            "environment_status": "ok",
            "evaluated_count": 1,
            "attempts_consumed": 1,
            "confirmed_count": 0,
            "confirmed_families": [],
            "refuted_count": 1,
            "error_count": 0,
            "inconclusive_count": 0,
            "precision_at_k": 0.0,
            "oracle_elapsed_ms": 0.1,
            "per_item": [],
        }

    instrumented_rep = run_t3_blind_benchmark(
        split="holdout",
        max_slots=2,
        seeds=(11, 22, 33),
        llm_model="test-model",
        llm_callable=_fake_llm_mixed,
        _oracle_evaluator=_fake_oracle_recorder,
    )
    first_oracle_pos = call_log.index("oracle")
    all_llms_before_first_oracle = all(i < first_oracle_pos for i, ev in enumerate(call_log) if ev.startswith("llm:"))
    oc = instrumented_rep["mode_b_budget_summary"]["outcome_counts"]
    budget_ledger_exact = (
        instrumented_rep["mode_b_budget_summary"]["requests_attempted"] == 3
        and instrumented_rep["mode_b_budget_summary"]["requests_confirmed_received"] == 2
        and instrumented_rep["mode_b_budget_summary"]["requests_unknown_delivery"] == 1
        and oc["timeout"] == 1
        and oc["schema_error"] == 1
        and oc["ok"] == 1
        and instrumented_rep["mode_b_budget_summary"]["unknown_token_requests"] == 1
        and instrumented_rep["mode_b_budget_summary"]["known_total_tokens"] == 127
    )

    # Loopback URL & positive budget validation checks
    non_loopback_rejected = False
    try:
        run_t3_blind_benchmark(seeds=(1,), ollama_url="https://example.com/api/generate")
    except ValueError:
        non_loopback_rejected = True

    negative_budget_rejected = False
    try:
        run_t3_blind_benchmark(seeds=(1,), llm_timeout_s=-1.0)
    except ValueError:
        negative_budget_rejected = True

    # Mode A seed-invariance check (same underlying payload hashes across seeds)
    sel_a1 = _select_mode_a_blind(b1, max_slots=4)
    sel_a2 = _select_mode_a_blind(b2, max_slots=4)
    a1_shas = [m1[pid].sha256 for pid in sel_a1["selected_public_ids"]]
    a2_shas = [m2[pid].sha256 for pid in sel_a2["selected_public_ids"]]

    # Oracle failure must force comparable=False (never 0 - A)
    fake_infra_fail_deltas = compute_paired_seed_deltas(
        [
            {
                "seed": 101,
                "mode_a": {"selection": {"status": "ok"}, "oracle": {"verdict": "confirmed", "confirmed_count": 2, "confirmed_families": ["f1"], "precision_at_k": 0.5}},
                "mode_b": {"selection": {"status": "ok"}, "oracle": {"verdict": "not_tried", "environment_status": "missing_ns_sandbox_backend", "confirmed_count": 0}},
            }
        ]
    )

    # 2. Step 1: Ground-truth verification of holdout split against live cJSON#800 oracle
    gt_holdout = verify_corpus_ground_truth("holdout", allow_fetch=allow_fetch, cache_dir=cache_dir)
    live_executed = gt_holdout["verdict"] != "not_tried"

    # 3. Step 2: Multi-seed blind Mode A + Random baseline on holdout (Mode B honest not_tried when no LLM)
    bench = run_t3_blind_benchmark(
        split="holdout",
        max_slots=4,
        seeds=(101, 202, 303),
        allow_fetch=False,
        cache_dir=cache_dir,
    )

    contract_checks = {
        "schema_version_ok": bench.get("schema_version") == SCHEMA_VERSION,
        "blinding_strips_all_labels_and_ids": no_label_leak,
        "blinding_changes_order_and_ids_across_seeds": b1[0]["public_id"] != b2[0]["public_id"],
        "mode_a_seed_invariant_tie_break": a1_shas == a2_shas and len(a1_shas) == 4,
        "llm_schema_accepts_valid_exact_and_single_fence": (
            e_good is None and p_good == [id0, id1] and e_fenced is None and p_fenced == [id0]
        ),
        "llm_schema_rejects_prose_unknown_nonstr_bool_dup_over_empty_extra": all(
            err is not None for err in (e_prose, e_unknown, e_non_str, e_bool, e_dup, e_over, e_empty, e_extra)
        ),
        "model_identity_rejects_missing_and_mismatched_model": (
            sel_missing_model["status"] == "error"
            and sel_missing_model["request_outcome"] == "model_unverified"
            and sel_mismatch_model["status"] == "error"
            and sel_mismatch_model["request_outcome"] == "model_unverified"
        ),
        "oracle_failure_marks_pair_non_comparable": (
            fake_infra_fail_deltas["comparable_seeds"] == 0
            and fake_infra_fail_deltas["oracle_unavailable_or_error_seeds"] == 1
        ),
        "phase_barrier_instrumented_runtime_verified": (
            all_llms_before_first_oracle
            and instrumented_rep["phase_barrier"]["oracle_called_after_all_selections_frozen"] is True
        ),
        "mode_b_direct_request_outcome_ledger_exact": budget_ledger_exact,
        "non_loopback_ollama_url_rejected": non_loopback_rejected,
        "negative_budget_rejected": negative_budget_rejected,
        "mode_b_unconfigured_honest_not_tried": (
            bench["paired_deltas"]["comparable_seeds"] == 0
            and bench["mode_b_budget_summary"]["requests_attempted"] == 0
            and bench["mode_b_budget_summary"]["outcome_counts"]["not_configured"] == 3
        ),
        "pii_redacted": ("C:" + "\\Users\\") not in json.dumps(redact_value(bench)),
    }

    live_checks: dict[str, bool] = {}
    if live_executed:
        a_conf = bench["mode_a_summary"]["confirmed_per_seed"]
        live_checks = {
            "step1_holdout_ground_truth_16_of_16_exact": gt_holdout["verified_all_items"] is True,
            "step1_holdout_4_confirmed_12_refuted": (
                gt_holdout.get("confirmed_items") == 4 and gt_holdout.get("refuted_items") == 12
            ),
            "step2_mode_a_deterministic_across_3_seeds": (
                len(a_conf) == 3 and len(set(a_conf)) == 1 and bench["verdict"] in ("confirmed", "refuted")
            ),
        }

    contract_ok = all(contract_checks.values())
    live_ok = live_executed and bool(live_checks) and all(live_checks.values())
    passed = (contract_ok and live_ok) if require_live_backend else (contract_ok and (live_ok if live_executed else True))
    return {
        "self_check": "PASS" if passed else "FAIL",
        "scope": "live_t3_step1_step2_and_contract" if live_executed else "contract_only_no_backend_or_cache",
        "live_t3_executed": live_executed,
        "gt_holdout_summary": {
            "verdict": gt_holdout["verdict"],
            "confirmed_items": gt_holdout.get("confirmed_items"),
            "refuted_items": gt_holdout.get("refuted_items"),
            "mismatches": gt_holdout.get("mismatches"),
        },
        "mode_a_summary": bench["mode_a_summary"],
        "mode_random_summary": bench["mode_random_summary"],
        "contract_checks": contract_checks,
        "live_checks": live_checks,
        "pass": passed,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="T3 blind A/B benchmark harness on upstream cJSON#800.")
    parser.add_argument("--self-check", action="store_true", help="Run self-check and print PASS=True/False.")
    parser.add_argument("--require-live-backend", action="store_true", help="Fail if live backend/cache unavailable.")
    parser.add_argument("--allow-fetch", action="store_true", help="Allow cloning pinned upstream repo if cache absent.")
    parser.add_argument("--split", choices=("dev", "holdout"), default="holdout", help="Corpus split (default: holdout).")
    parser.add_argument("--max-slots", type=int, default=4, help="Candidate slot budget per seed (default: 4).")
    parser.add_argument("--seeds", type=str, default="101,202,303", help="Comma-separated unique blinding seeds.")
    parser.add_argument("--llm-model", type=str, default=None, help="Optional local Ollama model name for Mode B.")
    parser.add_argument("--ollama-url", type=str, default="http://127.0.0.1:11434/api/generate", help="Ollama generate endpoint.")
    parser.add_argument("--llm-timeout-s", type=float, default=15.0, help="Per-call HTTP timeout for Mode B.")
    parser.add_argument("--llm-temperature", type=float, default=0.0, help="Sampling temperature for Mode B.")
    parser.add_argument("--llm-think", choices=("default", "false", "true"), default="default", help="Ollama thinking mode toggle.")
    parser.add_argument("--max-prompt-chars", type=int, default=8192, help="Prompt char budget for Mode B.")
    parser.add_argument("--max-output-tokens", type=int, default=256, help="num_predict token cap for Mode B.")
    parser.add_argument("--max-total-llm-wall-s", type=float, default=60.0, help="Total wall-time budget across all Mode B seeds.")
    parser.add_argument("--cache-dir", type=str, default=None, help="Override out-of-Git upstream cache path.")
    parser.add_argument("--out", type=str, default="", help="Write JSON report outside Git (default: temp dir).")
    args = parser.parse_args(argv)

    if args.self_check:
        res = self_check(
            require_live_backend=args.require_live_backend,
            allow_fetch=args.allow_fetch,
            cache_dir=args.cache_dir,
        )
        print(json.dumps(res, indent=2))
        print(f"PASS={res['pass']}")
        return 0 if res["pass"] else 1

    seeds = tuple(int(s.strip()) for s in args.seeds.split(",") if s.strip())
    rep = run_t3_blind_benchmark(
        split=args.split,
        max_slots=args.max_slots,
        seeds=seeds,
        llm_model=args.llm_model,
        ollama_url=args.ollama_url,
        llm_timeout_s=args.llm_timeout_s,
        llm_temperature=args.llm_temperature,
        llm_think=args.llm_think,
        max_prompt_chars=args.max_prompt_chars,
        max_output_tokens=args.max_output_tokens,
        max_total_llm_wall_s=args.max_total_llm_wall_s,
        allow_fetch=args.allow_fetch,
        cache_dir=args.cache_dir,
    )
    out_path = Path(args.out) if args.out else Path(tempfile.gettempdir()) / f"toolgraph_t3_{args.split}_report.json"
    out_path.write_text(json.dumps(rep, indent=2), encoding="utf-8")
    print(
        json.dumps(
            {
                "verdict": rep["verdict"],
                "split": rep["split"],
                "phase_barrier": rep["phase_barrier"],
                "mode_a_summary": rep["mode_a_summary"],
                "mode_random_summary": rep["mode_random_summary"],
                "mode_b_budget_summary": rep["mode_b_budget_summary"],
                "paired_deltas": rep["paired_deltas"],
                "report_path": strip_host_path(str(out_path)),
            },
            indent=2,
        )
    )
    return 0 if rep["verdict"] in ("confirmed", "refuted") else 2


if __name__ == "__main__":
    raise SystemExit(main())
