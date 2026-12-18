#!/usr/bin/env python3
"""Ingest ETSI GS NFV-SEC 028-031 SCAS PDFs into scas.db.

The public ETSI deliver server only publishes these as PDF, so unlike the
3GPP pipeline (ZIP -> DOC/DOCX -> pandoc -> Markdown) this script converts
the PDF to the Markdown layout that text_extr.SCAS_Parser expects, then
appends documents/tests via text_extr.DatabaseBuilder.

PDF -> Markdown
---------------
ETSI NFV-SEC documents use a regular layout that can be reconstructed from
the embedded fonts (PyMuPDF):

* running headers/footers are Helvetica-Bold 9 pt and are dropped;
* clause headings are Helvetica 18/16/14/12 pt (levels 1-4), the heading
  number and its wrapped title being separate lines that are merged back;
* body text is Times 10 pt; the SCAS field labels ("Requirement Name:",
  "Test Name:", "Execution Steps:", ...) use the same keywords as the 3GPP
  documents and are flattened to one "Label: value" line per field.

Parsing stops at the first "Annex" heading (emitted as "##### Annex ..."),
which is where the test-case catalogue ends.
"""

import argparse
import logging
import pathlib
import re
import sys

try:
    import pymupdf
except ImportError:  # pragma: no cover
    pymupdf = None

import urllib.error
import urllib.request

SCRIPT_PATH = pathlib.Path(__file__).parent.resolve()
sys.path.insert(0, str(SCRIPT_PATH))
import text_extr  # noqa: E402

logger = logging.getLogger("etsi_ingest")

DELIVER_BASE = "https://www.etsi.org/deliver/etsi_gs/NFV-SEC/{rng}/{number}/"
DEFAULT_RANGE = "001_099"

# NFV-SEC document number -> network product class (nf_name).
NFV_SEC_SPECS = {
    "028": "Generic NFV-MANO",
    "029": "VIM",
    "030": "VNFM",
    "031": "NFVO",
}

_VERSION_DIR = re.compile(r"^(\d{2})\.(\d{2})\.(\d{2})(?:_\d+)?$")
_HREF = re.compile(r'href="([^"]+)"', re.IGNORECASE)

# Field labels (lowercase; matched case-insensitively).  "Preamble" labels
# carry no value and merely separate the section fields from the test-case
# fields; they are dropped (text_extr removes them too).
FIELD_LABELS = [
    "requirement name", "requirement reference", "requirement references",
    "requirement description", "threat reference", "threat references",
    "test name", "purpose", "pre-condition", "pre-conditions",
    "execution step", "execution steps", "expected results",
    "expected format of evidence",
]
PREAMBLE_LABELS = {"test case", "procedure and execution steps"}

_LABEL_RE = re.compile(
    r"^(?P<label>" + "|".join(re.escape(n) + r"\b" for n in FIELD_LABELS + sorted(PREAMBLE_LABELS)) + ")"
    r"(?P<colon>:)?(?P<rest>\s*(?P<inline>.*))$",
    re.IGNORECASE,
)


# --------------------------------------------------------------------------
# ETSI deliver listing / download
# --------------------------------------------------------------------------

def parse_version_dir(name):
    """'05.01.01_60' -> '5.1.1', or None."""
    m = _VERSION_DIR.match(pathlib.PurePosixPath(str(name)).name.rstrip("/"))
    if not m:
        return None
    return f"{int(m.group(1))}.{int(m.group(2))}.{int(m.group(3))}"


def fetch_bytes(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (scas-doc-processor/etsi_ingest)"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - fixed deliver URLs
        return resp.read()


def fetch_text(url, timeout=30):
    return fetch_bytes(url, timeout).decode("utf-8", errors="replace")


def list_versions(spec, fetch=fetch_text, url_base=DELIVER_BASE, rng=DEFAULT_RANGE):
    """Return [(version_dir, version), ...] for one NFV-SEC document number."""
    url = url_base.format(rng=rng, number=spec)
    html = fetch(url)
    result = []
    for href in _HREF.findall(html):
        name = href.rstrip("/").rsplit("/", 1)[-1]
        version = parse_version_dir(name)
        if version:
            result.append((name, version))
    return sorted(set(result), key=lambda pair: tuple(int(p) for p in pair[1].split(".")))


def list_pdf_files(spec, version_dir, fetch=fetch_text, url_base=DELIVER_BASE, rng=DEFAULT_RANGE):
    """Return the PDF filenames inside one version directory."""
    url = url_base.format(rng=rng, number=spec) + version_dir + "/"
    html = fetch(url)
    return [href.rsplit("/", 1)[-1] for href in _HREF.findall(html) if href.lower().endswith(".pdf")]


# --------------------------------------------------------------------------
# PDF -> Markdown
# --------------------------------------------------------------------------

def _is_running_header(line):
    """Helvetica-Bold 9 pt running header/footer lines are dropped."""
    spans = [s for s in line["spans"] if s["text"].strip()]
    if not spans:
        return True
    return (all("Bold" in s["font"] for s in spans)
            and max(s["size"] for s in spans) <= 9.5)


def _line_kind(line):
    """Classify a dict line as ('head', level) or ('body', None)."""
    spans = [s for s in line["spans"] if s["text"].strip()]
    if not spans:
        return ("blank", None)
    sizes = [s["size"] for s in spans]
    fonts = [s["font"] for s in spans]
    if all("Helvetica" in f for f in fonts):
        mx = max(sizes)
        if mx >= 17.5:
            return ("head", 1)
        if mx >= 15.5:
            return ("head", 2)
        if mx >= 13.5:
            return ("head", 3)
        if mx >= 11.5:
            return ("head", 4)
        if mx >= 10.5:
            return ("head", 5)
    return ("body", None)


def _collapse(text):
    return re.sub(r"\s+", " ", text or "").strip()


def pdf_to_markdown(pdf_bytes):
    """Convert an ETSI NFV-SEC PDF to parser-compatible Markdown."""
    if pymupdf is None:
        raise RuntimeError("pymupdf is required (add pymupdf to the dev shell)")

    doc = pymupdf.open(stream=pdf_bytes, filetype="pdf")

    raw = []  # (page_no, kind, level, text)
    for pno, page in enumerate(doc):
        for block in page.get_text("dict")["blocks"]:
            if block.get("type") != 0:
                continue
            for line in block["lines"]:
                if _is_running_header(line):
                    continue
                text = "".join(s["text"] for s in line["spans"]).strip()
                if not text:
                    continue
                kind, level = _line_kind(line)
                raw.append((pno, kind, level, text))

    # Merge consecutive same-level heading lines (number + wrapped title).
    entries = []  # (page_no, kind, level, text)
    i = 0
    while i < len(raw):
        pno, kind, level, text = raw[i]
        if kind == "head":
            parts = [text]
            j = i + 1
            while j < len(raw) and raw[j][1] == "head" and raw[j][2] == level:
                parts.append(raw[j][3])
                j += 1
            entries.append((pno, "head", level, _collapse(" ".join(parts))))
            i = j
        else:
            entries.append((pno, kind, level, text))
            i += 1

    # Start at the clause-4 catalogue heading (drop cover/foreword/references).
    start = None
    for idx, (_, kind, _, text) in enumerate(entries):
        if kind == "head" and re.match(r"^4(?:\s|\.)", text):
            start = idx
            break
    if start is None:
        for idx, (_, kind, _, text) in enumerate(entries):
            if kind == "head" and re.match(r"^\d+(?:\.\d+)*\s", text):
                start = idx
                break
    if start is None:
        start = 0

    # Flatten headings and fields into Markdown.
    out = []
    k = start
    while k < len(entries):
        _, kind, level, text = entries[k]
        if kind == "head":
            if text.startswith("Annex"):
                out.append("##### " + text)
                break  # catalogue ends at the first annex
            out.append("#" * level + " " + text)
            k += 1
            continue

        m = _LABEL_RE.match(text)
        if m:
            label = m.group("label")
            if label.lower() in PREAMBLE_LABELS:
                k += 1
                continue
            value_parts = [m.group("inline")] if m.group("inline") else []
            k += 1
            while k < len(entries):
                n_kind = entries[k][1]
                n_text = entries[k][3]
                if n_kind == "head" or _LABEL_RE.match(n_text):
                    break
                value_parts.append(n_text)
                k += 1
            value = _collapse(" ".join(value_parts))
            out.append(f"{label}: {value}" if value else f"{label}:")
            continue

        # Free body line outside a field (e.g. under a no-test clause heading).
        out.append(text)
        k += 1

    doc.close()
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------
# Ingestion
# --------------------------------------------------------------------------

def doc_metadata(spec, version):
    """scas.db doc metadata for one NFV-SEC edition."""
    doc_number = f"NFV-SEC-{spec}"
    return {
        "doc_number": doc_number,
        "doc_id": f"{doc_number}-{version}",
        "nf_name": NFV_SEC_SPECS.get(spec, ""),
        "version": version,
    }


def ingest_pdf(db_path, pdf_bytes, spec, version, pdf_name=""):
    """Convert one PDF and append its document/tests to the database."""
    markdown = pdf_to_markdown(pdf_bytes)
    parser = text_extr.SCAS_Parser()
    parser.parse_text(markdown, doc_file=f"{doc_metadata(spec, version)['doc_id']}.md")
    builder = text_extr.DatabaseBuilder(parser.doc, doc_meta=doc_metadata(spec, version), db_path=db_path)
    builder.print()
    tests = [tc for section in parser.doc.section for tc in section.testcase]
    return len(tests)


def _setup_logging():
    """Show INFO progress on the console too.

    text_extr configures the root logger (level DEBUG) to a file handler at
    import time, so a plain basicConfig() here would be a no-op; add a stream
    handler explicitly instead.  (FileHandler subclasses StreamHandler, so
    check the actual stream, not the type.)
    """
    root = logging.getLogger()
    if not any(isinstance(h, logging.StreamHandler) and h.stream is sys.stdout for h in root.handlers):
        sh = logging.StreamHandler()
        sh.setLevel(logging.INFO)
        sh.setFormatter(logging.Formatter("%(message)s"))
        root.addHandler(sh)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Ingest ETSI GS NFV-SEC 028-031 SCAS PDFs into scas.db")
    ap.add_argument("--db", default="scas.db")
    ap.add_argument("--specs", nargs="*", help="NFV-SEC numbers to ingest (default: all of 028 029 030 031)")
    ap.add_argument("--latest-only", action="store_true", help="ingest only the newest edition per spec")
    ap.add_argument("--cache-dir", help="keep downloaded PDFs in this directory")
    args = ap.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(message)s")
    _setup_logging()

    specs = args.specs or sorted(NFV_SEC_SPECS)
    for spec in specs:
        if spec not in NFV_SEC_SPECS:
            raise SystemExit(f"unknown NFV-SEC document number: {spec}")

    cache_dir = pathlib.Path(args.cache_dir) if args.cache_dir else None
    if cache_dir:
        cache_dir.mkdir(parents=True, exist_ok=True)

    for spec in specs:
        versions = list_versions(spec)
        if not versions:
            logger.warning("NFV-SEC %s: no versions found on the deliver server", spec)
            continue
        if args.latest_only:
            versions = versions[-1:]
        for version_dir, version in versions:
            files = list_pdf_files(spec, version_dir)
            pdf_name = next((f for f in files if re.match(rf"gs[_ ]nfv-sec{spec}v", f, re.I)), files[0] if files else None)
            if not pdf_name:
                logger.warning("NFV-SEC %s %s: no PDF found", spec, version)
                continue
            pdf_path = None
            if cache_dir:
                pdf_path = cache_dir / pdf_name
            if pdf_path and pdf_path.exists():
                data = pdf_path.read_bytes()
            else:
                url = DELIVER_BASE.format(rng=DEFAULT_RANGE, number=spec) + version_dir + "/" + pdf_name
                logger.info("NFV-SEC %s %s: downloading %s", spec, version, pdf_name)
                data = fetch_bytes(url)
                if pdf_path:
                    pdf_path.write_bytes(data)
            try:
                n = ingest_pdf(args.db, data, spec, version, pdf_name)
            except SystemExit as exc:  # parser calls exit() on a hard parse error
                logger.error("NFV-SEC %s %s: parsing aborted: %s", spec, version, exc)
                continue
            except Exception as exc:  # noqa: BLE001 - one bad edition shouldn't abort the run
                logger.error("NFV-SEC %s %s: ingestion failed: %s", spec, version, exc)
                continue
            logger.info("NFV-SEC %s %s -> %s (%d tests)", spec, version, doc_metadata(spec, version)["doc_id"], n)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
