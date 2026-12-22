"""inproc_tools.py -- lazy thread-safe in-process library runners for CLI plugins.

Eliminates 160-340ms second-Python .exe wrapper spawns on Windows by caching
already-installed Python libraries (`magika`, `pypdfium2`, `oletools.ftguess`)
as process-wide singletons behind per-library locks.

Zero third-party imports run at module import time: every library loads lazily
on first tool execution (or `prewarm()` in `warm_daemon.py`) and falls back
cleanly to the CLI binary if the Python package is missing.
"""
import importlib
import json
import logging
import shutil
import subprocess
import threading
from pathlib import Path
from typing import Any

import tools_re
from models import JsonDoc

# ponytail: one lock per native/ONNX library serializes same-tool calls across
# wave threads (ceiling: >1 concurrent calls to the same library in analyze_batch;
# upgrade path: thread-local ONNX sessions for magika; PDFium C lib must stay locked).
_MAGIKA_LOCK = threading.Lock()
_MAGIKA_INSTANCE: Any = None

_PDFIUM_LOCK = threading.Lock()
_PDFIUM_MOD: Any = None

_FTGUESS_LOCK = threading.Lock()
_FTGUESS_MOD: Any = None
_LOG = logging.getLogger(__name__)


def _get_magika() -> Any:
    """Return cached Magika singleton. Caller must hold _MAGIKA_LOCK."""
    global _MAGIKA_INSTANCE
    if _MAGIKA_INSTANCE is None:
        mod = importlib.import_module("magika")
        _MAGIKA_INSTANCE = mod.Magika()
    return _MAGIKA_INSTANCE


def _get_pdfium() -> Any:
    """Return cached pypdfium2 module with native DLL loaded. Caller must hold _PDFIUM_LOCK."""
    global _PDFIUM_MOD
    if _PDFIUM_MOD is None:
        mod = importlib.import_module("pypdfium2")
        _ = getattr(mod, "raw", None)
        _PDFIUM_MOD = mod
    return _PDFIUM_MOD


def _get_ftguess() -> Any:
    """Return cached oletools.ftguess module. Caller must hold _FTGUESS_LOCK."""
    global _FTGUESS_MOD
    if _FTGUESS_MOD is None:
        _FTGUESS_MOD = importlib.import_module("oletools.ftguess")
    return _FTGUESS_MOD


def _cli_fallback(command: list[str], tool_name: str, timeout_s: float = 30.0) -> str:
    """Clean subprocess fallback when the in-process Python module is absent."""
    binary = command[0]
    if shutil.which(binary) is None and not Path(binary).exists():
        raise RuntimeError(f"{tool_name}: Python module missing and {binary!r} not on PATH")
    proc = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        stdin=subprocess.DEVNULL,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        raise RuntimeError(f"{tool_name} rc={proc.returncode}: {(proc.stderr or '')[:160]}")
    out = proc.stdout or ""
    if not out.strip():
        raise RuntimeError(f"{tool_name}: empty output")
    return out


def _ct_payload(ct: Any) -> dict[str, Any]:
    return {
        "label": str(getattr(ct, "label", "") or ""),
        "mime_type": str(getattr(ct, "mime_type", "") or ""),
        "group": str(getattr(ct, "group", "") or ""),
        "description": str(getattr(ct, "description", "") or ""),
        "extensions": [str(ext) for ext in (getattr(ct, "extensions", None) or ())],
        "is_text": bool(getattr(ct, "is_text", False)),
    }


def magika_classify_inproc(path: str) -> JsonDoc:
    """In-process equivalent of `magika --json {input}` returning JsonDoc@meta:magika."""
    path_str = str(path)
    target = Path(path_str)
    if not target.exists():
        raise RuntimeError(f"magika_classify: path does not exist: {path_str}")
    try:
        with _MAGIKA_LOCK:
            detector = _get_magika()
            res = detector.identify_path(target)
    except ImportError:
        raw_out = _cli_fallback(["magika", "--json", path_str], "magika_classify")
        payload = json.loads(raw_out.strip())
        if isinstance(payload, dict):
            return JsonDoc(**payload)
        if isinstance(payload, list):
            return JsonDoc(items=payload)
        return JsonDoc(value=payload)

    if not getattr(res, "ok", False):
        raise RuntimeError(f"magika_classify: {getattr(res, 'status', 'failed')} for {path_str}")

    out = res.output
    dl = getattr(res, "dl", None) or out
    pred = getattr(res, "prediction", None)
    score = float(getattr(res, "score", getattr(pred, "score", 0.0)))
    return JsonDoc(
        items=[
            {
                "path": path_str,
                "result": {
                    "status": "ok",
                    "value": {
                        "dl": _ct_payload(dl),
                        "output": _ct_payload(out),
                        "score": score,
                    },
                },
            }
        ]
    )


def pypdfium2_text_inproc(path: str) -> tools_re.TextDoc:
    """In-process equivalent of `pypdfium2 extract-text {input}` returning TextDoc@pdf."""
    path_str = str(path)
    target = Path(path_str)
    if not target.is_file():
        raise RuntimeError(f"pypdfium2_text: file does not exist: {path_str}")
    try:
        with _PDFIUM_LOCK:
            pdfium = _get_pdfium()
            try:
                doc = pdfium.PdfDocument(str(target))
            except Exception as exc:  # noqa: BLE001 -- PDFium raises library-specific PdfiumError
                raise RuntimeError(f"pypdfium2_text: {exc}") from exc
            parts: list[str] = []
            try:
                page_count = len(doc)
                for idx in range(page_count):
                    page = doc[idx]
                    textpage = None
                    try:
                        textpage = page.get_textpage()
                        raw_text = textpage.get_text_range() or ""
                        clean_text = raw_text.replace("\r\n", "\n").replace("\r", "\n")
                        parts.append(f"# Page {idx + 1}\n{clean_text}")
                    finally:
                        if textpage is not None:
                            textpage.close()
                        page.close()
            finally:
                doc.close()
    except ImportError:
        return tools_re.TextDoc(
            _cli_fallback(["pypdfium2", "extract-text", path_str], "pypdfium2_text")
        )

    text = ("\n\n".join(parts) + "\n") if parts else ""
    if not text.strip():
        raise RuntimeError("pypdfium2_text: empty output")
    return tools_re.TextDoc(text)


def ftguess_type_inproc(path: str) -> tools_re.TextDoc:
    """In-process equivalent of `ftguess {input}` returning TextDoc@meta:ftguess."""
    path_str = str(path)
    target = Path(path_str)
    if not target.is_file():
        raise RuntimeError(f"ftguess_type: file does not exist: {path_str}")
    try:
        with _FTGUESS_LOCK:
            ftg_mod = _get_ftguess()
            guesser = ftg_mod.ftype_guess(filepath=str(target))
            try:
                ftype = getattr(guesser, "ftype", None)
                file_type = str(
                    getattr(ftype, "name", None)
                    or getattr(guesser, "filetype", None)
                    or "Unknown file type"
                )
                container = str(
                    getattr(guesser, "container", None)
                    or getattr(ftype, "container", None)
                    or "Unknown Container"
                )
                application = str(
                    getattr(guesser, "application", None)
                    or getattr(ftype, "application", None)
                    or "Unknown Application"
                )
                desc = getattr(ftype, "longname", None)
            finally:
                ole = getattr(guesser, "olefile", None)
                if ole is not None:
                    try:
                        ole.close()
                    except (OSError, AttributeError, ValueError, RuntimeError) as exc:
                        _LOG.debug("ftguess olefile.close skipped: %s", exc)
                zf = getattr(guesser, "zipfile", None)
                if zf is not None:
                    try:
                        zf.close()
                    except (OSError, AttributeError, ValueError, RuntimeError) as exc:
                        _LOG.debug("ftguess zipfile.close skipped: %s", exc)
    except ImportError:
        return tools_re.TextDoc(_cli_fallback(["ftguess", path_str], "ftguess_type"))

    lines = [
        f"FileType: {file_type}",
        f"Container: {container}",
        f"Application: {application}",
    ]
    if desc:
        lines.append(f"Description: {desc}")
    text = "\n".join(lines) + "\n"
    if not text.strip():
        raise RuntimeError("ftguess_type: empty output")
    return tools_re.TextDoc(text)


def prewarm() -> dict[str, bool]:
    """Pre-initialize all in-process singletons (for warm_daemon startup)."""
    status: dict[str, bool] = {}
    with _MAGIKA_LOCK:
        try:
            _get_magika()
            status["magika_classify"] = True
        except (ImportError, OSError, RuntimeError):
            status["magika_classify"] = False
    with _PDFIUM_LOCK:
        try:
            _get_pdfium()
            status["pypdfium2_text"] = True
        except (ImportError, OSError, RuntimeError):
            status["pypdfium2_text"] = False
    with _FTGUESS_LOCK:
        try:
            _get_ftguess()
            status["ftguess_type"] = True
        except (ImportError, OSError, RuntimeError):
            status["ftguess_type"] = False
    return status
