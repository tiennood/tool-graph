"""pdf_ocr_bridge.py -- pymupdf page render + Tesseract OCR fallback for scanned PDFs.

Renders bounded PDF pages to grayscale PNG via lazy-loaded PyMuPDF under a
thread-safety lock, closes the PDF handle immediately, and runs Tesseract OCR
with stdin=subprocess.DEVNULL and strict per-page timeouts.
"""
import importlib
import os
import shutil
import subprocess
import tempfile
import threading
from pathlib import Path
from typing import Annotated, Any

import tools_re
from typed_graph import REG, Domain

_MAX_OCR_PAGES = 5
_DEFAULT_DPI = 150
_PAGE_TIMEOUT_S = 20

_MUPDF_LOCK = threading.Lock()
_MUPDF_MOD: Any = None


def _find_tesseract() -> str | None:
    env_exe = os.environ.get("TESSERACT_EXE")
    if env_exe and Path(env_exe).is_file():
        return env_exe
    found = shutil.which("tesseract")
    if found:
        return found
    for candidate in (
        Path(r"C:\Program Files\Tesseract-OCR\tesseract.exe"),
        Path(r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe"),
    ):
        if candidate.is_file():
            return str(candidate)
    return None


TESSERACT_EXE: str | None = _find_tesseract()


def _load_pymupdf() -> Any:
    global _MUPDF_MOD  # noqa: PLW0603
    if _MUPDF_MOD is not None:
        return _MUPDF_MOD
    with _MUPDF_LOCK:
        if _MUPDF_MOD is None:
            try:
                _MUPDF_MOD = importlib.import_module("pymupdf")
            except ImportError as exc:
                raise RuntimeError("pdf_ocr_bridge: pymupdf is not installed") from exc
    return _MUPDF_MOD


def _resolve_max_pages(max_pages: int) -> int:
    raw = os.environ.get("REWB_PDF_OCR_MAX_PAGES")
    if raw:
        try:
            parsed = int(raw)
            if parsed > 0:
                return parsed if parsed < max_pages else max_pages
        except ValueError:
            pass
    return max_pages if max_pages > 0 else _MAX_OCR_PAGES


def ocr_pdf_pages(
    path: str | Path,
    *,
    max_pages: int = _MAX_OCR_PAGES,
    dpi: int = _DEFAULT_DPI,
    lang: str = "eng",
    timeout_s: int = _PAGE_TIMEOUT_S,
) -> str:
    """Render up to `max_pages` PDF pages with PyMuPDF and OCR each via Tesseract."""
    exe = _find_tesseract()
    if exe is None:
        raise RuntimeError("pdf_ocr_bridge: tesseract executable not found")

    src = Path(str(path))
    if not src.is_file():
        raise RuntimeError(f"pdf_ocr_bridge: PDF file not found: {src}")

    pymupdf = _load_pymupdf()
    page_limit = _resolve_max_pages(max_pages)

    with tempfile.TemporaryDirectory(prefix="pdf_ocr_") as tmp_dir:
        tmp_root = Path(tmp_dir)
        rendered: list[tuple[int, Path]] = []

        # Hold _MUPDF_LOCK only while opening, rendering, and closing the PDF.
        with _MUPDF_LOCK:
            doc = pymupdf.open(os.fspath(src))
            try:
                total_pages = len(doc)
                count = total_pages if total_pages < page_limit else page_limit
                for idx in range(count):
                    page = doc.load_page(idx)
                    pix = page.get_pixmap(dpi=dpi, colorspace=pymupdf.csGRAY)
                    out_png = tmp_root / f"page_{idx + 1}.png"
                    pix.save(os.fspath(out_png))
                    rendered.append((idx + 1, out_png))
            finally:
                doc.close()

        if not rendered:
            return ""

        chunks: list[str] = []
        for page_num, png_path in rendered:
            try:
                proc = subprocess.run(
                    [exe, os.fspath(png_path), "stdout", "-l", lang, "--oem", "1", "--psm", "3"],
                    capture_output=True,
                    stdin=subprocess.DEVNULL,
                    timeout=timeout_s,
                )
            except subprocess.TimeoutExpired as exc:
                raise RuntimeError(
                    f"pdf_ocr_bridge: tesseract timed out after {timeout_s}s on {src.name} page {page_num}"
                ) from exc
            if proc.returncode != 0:
                err = (proc.stderr or proc.stdout).decode("utf-8", "replace").strip()
                raise RuntimeError(
                    f"pdf_ocr_bridge: tesseract rc={proc.returncode} on {src.name} page {page_num}: {err[:200]}"
                )
            text = proc.stdout.decode("utf-8", "replace").strip()
            if text:
                chunks.append(f"# Page {page_num}\n{text}")

        return "\n\n".join(chunks)


@REG.tool
def extract_pdf_ocr_text(
    f: Annotated[tools_re.ArtifactPath, Domain("pdf")],
) -> Annotated[tools_re.TextDoc, Domain("meta:ocr")]:
    """OCR fallback for scanned/image-only PDFs using PyMuPDF + Tesseract."""
    return tools_re.TextDoc(ocr_pdf_pages(Path(str(f))))


tools_re.TOOL_P90["extract_pdf_ocr_text"] = None
