#!/usr/bin/env python3
"""BSI NESAS baseline-update report (Markdown).

Purpose: when the approved 3GPP SCAS versions in the BSI "Verzeichnisse"
(chapter 3.1.2.5.5) move on, produce

  1. AIS N2 impact -- for every AIS refinement: did its baseline test
     change between the old approved version and the new version
     (latest edition in scas.db unless overridden), and does that change
     cover the refinement (struck text gone / underlined replacement
     adopted / something else)?
  2. Verzeichnisse diff -- per specification: old approved -> new
     version, and for SCAS documents present in scas.db, the full
     test-case diff (added/removed/changed, per changed field).

Non-SCAS specifications (TS 23.501, TS 33.501, TR 33.926, NFV-SEC) are
not parsed into scas.db.  Their new version is looked up in the public
3GPP archive (unless --no-check-latest or --new-source verzeichnisse is
used), and optional one-shot full-text diffs can be produced from local
PDF/DOCX/ZIP files (--extra-old-dir / --extra-new-dir); otherwise they
appear as version-only rows.

Inputs are read from the existing scas.db (doc/test/test_to_doc plus the
ais_* tables written by ais_extractor.py) -- nothing is modified unless
--ais-pdf is given (which ingests first).
"""

import argparse
import csv
import difflib
import ftplib
import io
import json
import pathlib
import re
import sqlite3
import sys
import time
import urllib.error
import urllib.request
import zipfile
from collections import Counter, OrderedDict
from datetime import datetime, timezone
from xml.etree import ElementTree

sys.path.insert(0, str(pathlib.Path(__file__).parent.resolve()))
import ais_extractor as ais  # noqa: E402

TEST_FIELDS = [
    "section_nr", "section_title", "threat_refs", "test_name", "req_name",
    "req_ref", "req_desc", "purpose", "pre_conditions", "exec_steps",
    "exp_results", "evidence_form",
]
FIELD_LABELS = {
    "section_nr": "Section number", "section_title": "Section title",
    "threat_refs": "Threat reference", "test_name": "Test name",
    "req_name": "Requirement name", "req_ref": "Requirement reference",
    "req_desc": "Requirement description", "purpose": "Test purpose",
    "pre_conditions": "Pre-conditions", "exec_steps": "Execution steps",
    "exp_results": "Expected results", "evidence_form": "Evidence format",
    "preamble": "Preamble note (AIS only)",
}
AIS_FIELDS = TEST_FIELDS + ["preamble"]


def norm(text):
    return ais.normalise_for_compare(text or "")


def tokens(text):
    return norm(text).split()


def find_subseq(haystack, needle):
    """Index of needle token sequence in haystack, or -1."""
    if not needle or len(needle) > len(haystack):
        return -1
    first = needle[0]
    for i in range(len(haystack) - len(needle) + 1):
        if haystack[i] == first and haystack[i:i + len(needle)] == needle:
            return i
    return -1


def snippet(text, centre_token, width_chars):
    """Context snippet around a token index in normalised text."""
    toks = text.split()
    if not toks:
        return ""
    lo = max(0, centre_token - 12)
    hi = min(len(toks), centre_token + 18)
    s = " ".join(toks[lo:hi])
    if lo > 0:
        s = "… " + s
    if hi < len(toks):
        s += " …"
    if len(s) > width_chars:
        s = s[:width_chars].rstrip() + " …"
    return s


def changed_token_ranges(old_toks, new_toks):
    sm = difflib.SequenceMatcher(None, old_toks, new_toks, autojunk=False)
    return [(a0, a1, b0, b1) for tag, a0, a1, b0, b1 in sm.get_opcodes() if tag != "equal"], sm


# --------------------------------------------------------------------------
# test pairing (same rules as scas_browser._match_rank)
# --------------------------------------------------------------------------

def _norm_name(value):
    return re.sub(r"\s+", "", value or "").casefold()


def match_rank(a, b):
    na, nb = _norm_name(a.get("test_name")), _norm_name(b.get("test_name"))
    if na and nb:
        return 4 if na == nb else None
    sec_eq = bool(a.get("section_nr") and a["section_nr"] == b.get("section_nr"))
    ta, tb = _norm_name(a.get("section_title")), _norm_name(b.get("section_title"))
    if ta and ta == tb:
        return 3 if sec_eq else 2
    return 1 if sec_eq else None


def pair_tests(tests_old, tests_new):
    unmatched = list(tests_new)
    pairs = []
    for t_old in tests_old:
        best, best_rank = None, -1
        for t_new in unmatched:
            r = match_rank(t_old, t_new)
            if r is not None and r > best_rank:
                best, best_rank = t_new, r
        pairs.append((t_old, best))
        if best is not None:
            unmatched.remove(best)
    pairs.extend((None, t) for t in unmatched)
    return pairs


def compare_docs(con, doc_id_old, doc_id_new):
    """Return (summary, rows). rows: dicts with status + per-field diffs."""
    old_tests = ais.tests_in_doc(con, doc_id_old) if doc_id_old else []
    new_tests = ais.tests_in_doc(con, doc_id_new) if doc_id_new else []
    summary = Counter()
    rows = []
    for t_old, t_new in pair_tests(old_tests, new_tests):
        if t_old is not None and t_new is not None:
            diffs = {}
            for f in TEST_FIELDS:
                o, n = norm(t_old.get(f, "")), norm(t_new.get(f, ""))
                if o != n:
                    ranges, _ = changed_token_ranges(o.split(), n.split())
                    centre_o = ranges[0][0] if ranges else 0
                    centre_n = ranges[0][2] if ranges else 0
                    diffs[f] = {
                        "old": o, "new": n, "ranges": ranges,
                        "snippet_old": snippet(o, centre_o, 340),
                        "snippet_new": snippet(n, centre_n, 340),
                    }
            status = "changed" if diffs else "unchanged"
            summary[status] += 1
            rows.append({"old": t_old, "new": t_new, "status": status, "diffs": diffs})
        elif t_old is not None:
            summary["removed"] += 1
            rows.append({"old": t_old, "new": None, "status": "removed", "diffs": {}})
        else:
            summary["added"] += 1
            rows.append({"old": None, "new": t_new, "status": "added", "diffs": {}})
    return summary, rows


def resolve_test(con, doc_id, ref):
    if not doc_id:
        return None
    test, _method, _score = ais.find_test_in_doc(
        con, doc_id, ref["section_nr"], ref["occurrence"], ref["test_name"])
    return test


# --------------------------------------------------------------------------
# AIS impact analysis
# --------------------------------------------------------------------------

VERDICT_ORDER = ["test_missing", "covered_different", "still_open", "covered_identical", "unaffected"]


def _nearest_underline(spans, field, after_seq_key):
    best = None
    for sp in spans:
        if sp["field"] == field and sp["kind"] == "underline" and sp["_seq"] > after_seq_key:
            if best is None or sp["_seq"] < best["_seq"]:
                best = sp
    return best


def classify_span(span, field_old_toks, field_new_toks, ranges, spans):
    """Verdict for one refinement span against old->new field change."""
    span_toks = tokens(span["text"])
    if field_old_toks is None:  # preamble: search whole test (handled by caller)
        return "test_missing"
    partner = None
    if span["kind"] == "strike":
        partner = _nearest_underline(spans, span["field"], span["_seq"])
    field_changed = bool(ranges)
    if span["kind"] == "strike":
        in_new = find_subseq(field_new_toks, span_toks) >= 0
        if not field_changed:
            return "still_open"
        if in_new:
            return "still_open"
        # struck text gone from new baseline
        if partner is not None and find_subseq(field_new_toks, tokens(partner["text"])) >= 0:
            return "covered_identical"
        return "covered_different"
    # underline span: insertion at token_start in the AIS baseline
    pos = find_subseq(field_old_toks, span_toks)
    in_old = pos >= 0
    in_new = find_subseq(field_new_toks, span_toks) >= 0
    if in_new and not in_old:
        return "covered_identical"
    if in_new and in_old:
        return "unaffected"
    if not field_changed:
        return "still_open"
    # not adopted; did the change touch the insertion region?
    ins = span.get("token_start", 0)
    touched = any(a0 <= ins <= a1 or a0 <= ins + len(span_toks) <= a1
                  for a0, a1, _b0, _b1 in ranges)
    return "covered_different" if touched else "still_open"


def analyse_refinement(con, ref, doc_old, doc_new, whole_old_text, whole_new_text):
    """Return dict with baseline_changed, span verdicts, rollup verdict."""
    t_old = resolve_test(con, doc_old, ref)
    t_new = resolve_test(con, doc_new, ref)
    out = {"old_test": t_old, "new_test": t_new, "baseline_changed": False,
           "changed_fields": [], "span_results": [], "verdict": "test_missing"}
    if t_old is None or t_new is None:
        if t_old is not None and t_new is None and doc_old == doc_new:
            pass
        return out
    for f in TEST_FIELDS:
        if norm(t_old.get(f, "")) != norm(t_new.get(f, "")):
            out["changed_fields"].append(f)
    out["baseline_changed"] = bool(out["changed_fields"])

    spans = sorted(ref["spans"], key=lambda s: s.get("seq_no", 0))
    for i, sp in enumerate(spans):
        sp["_seq"] = i
    field_ranges = {}
    for f in AIS_FIELDS:
        if f == "preamble" or t_old.get(f) is None:
            continue
        o, n = tokens(t_old.get(f, "")), tokens(t_new.get(f, ""))
        ranges, _ = changed_token_ranges(o, n) if o != n else ([], None)
        field_ranges[f] = (o, n, ranges)

    for sp in spans:
        f = sp["field"]
        if f == "preamble":
            # AIS-only note before Test Name: anchor is the whole test text.
            old_toks, new_toks = whole_old_text.split(), whole_new_text.split()
            verdict = None
            if sp["kind"] == "strike":
                in_new = find_subseq(new_toks, tokens(sp["text"])) >= 0
                partner = _nearest_underline(spans, f, sp["_seq"])
                if in_new:
                    verdict = "still_open"
                elif partner is not None and find_subseq(new_toks, tokens(partner["text"])) >= 0:
                    verdict = "covered_identical"
                elif whole_old_text != whole_new_text:
                    verdict = "covered_different"
                else:
                    verdict = "still_open"
            else:
                in_old = find_subseq(old_toks, tokens(sp["text"])) >= 0
                in_new = find_subseq(new_toks, tokens(sp["text"])) >= 0
                verdict = ("covered_identical" if in_new and not in_old
                           else "unaffected" if in_new else "still_open")
        else:
            o, n, ranges = field_ranges.get(f, ([], [], []))
            verdict = classify_span(sp, o, n, ranges, spans)
        out["span_results"].append({
            "span": sp, "verdict": verdict,
            "field_changed": f in field_ranges and bool(field_ranges[f][2]),
        })
    verdicts = {r["verdict"] for r in out["span_results"]}
    for v in VERDICT_ORDER:
        if v in verdicts:
            out["verdict"] = v
            break
    else:
        out["verdict"] = "unaffected" if not spans else "still_open"
    return out


def load_refinements(con, ais_version=None):
    """Latest ingested AIS version -> list of refinement dicts (with fields/spans)."""
    if not con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ais_refinement'").fetchone():
        return None, []
    if ais_version:
        row = con.execute("SELECT ais_version, sha256 FROM ais_doc WHERE ais_version=? ORDER BY ingested_at DESC", (ais_version,)).fetchone()
    else:
        row = con.execute("SELECT ais_version, sha256 FROM ais_doc ORDER BY ingested_at DESC LIMIT 1").fetchone()
    if not row:
        return None, []
    version, sha = row
    link_cols = [c[1] for c in con.execute("PRAGMA table_info(ais_refinement_link)")]
    field_ratios_expr = "field_ratios" if "field_ratios" in link_cols else "NULL"
    refs = []
    for r in con.execute(
            "SELECT refinement_id, doc_number, section_nr, occurrence, section_title, valid_as_of, test_name "
            "FROM ais_refinement WHERE ais_version=? AND sha256=? ORDER BY doc_number, section_nr, refinement_id",
            (version, sha)):
        ref = {"refinement_id": r[0], "doc_number": r[1], "section_nr": r[2],
               "occurrence": r[3], "section_title": r[4], "valid_as_of": r[5], "test_name": r[6],
               "fields": {}, "spans": []}
        for f, base, refined, plain in con.execute(
                "SELECT field, baseline_text, refined_text, plain_text FROM ais_refinement_field "
                "WHERE ais_version=? AND sha256=? AND refinement_id=?", (version, sha, r[0])):
            ref["fields"][f] = {"baseline": base, "refined": refined, "plain": plain}
        for seq, (f, kind, text, bs, be, tok) in enumerate(con.execute(
                "SELECT field, kind, text, baseline_start, baseline_end, token_start "
                "FROM ais_refinement_span WHERE ais_version=? AND sha256=? AND refinement_id=? "
                "ORDER BY field, seq_no", (version, sha, r[0]))):
            ref["spans"].append({"field": f, "kind": kind, "text": text,
                                 "baseline_start": bs, "baseline_end": be,
                                 "token_start": tok or 0, "seq_no": seq})
        link = con.execute(
            f"SELECT doc_id, test_id, match_method, match_ratio, {field_ratios_expr} FROM ais_refinement_link "
            "WHERE ais_version=? AND sha256=? AND refinement_id=?", (version, sha, r[0])).fetchone()
        field_ratios = {}
        if link and link[4]:
            try:
                parsed_ratios = json.loads(link[4])
                if isinstance(parsed_ratios, dict):
                    field_ratios = parsed_ratios
            except (TypeError, ValueError):
                field_ratios = {}
        ref["link"] = ({"doc_id": link[0], "test_id": link[1], "method": link[2],
                        "ratio": link[3], "field_ratios": field_ratios} if link
                       else {"field_ratios": {}})
        ref["field_ratios"] = field_ratios
        ref["truncated"] = ais.is_truncated_refinement(ref)
        refs.append(ref)
    return version, refs


# --------------------------------------------------------------------------
# Verzeichnisse parsing
# --------------------------------------------------------------------------

def _spec_key(prefix, number):
    return f"{prefix} {number}" if prefix else number


def parse_verzeichnisse_pdf(path):
    if ais.pymupdf is None:
        raise RuntimeError("pymupdf required to parse Verzeichnisse PDF")
    doc = ais.pymupdf.open(path)
    text = "\n".join(page.get_text() for page in doc)
    # "3.1.2.5.5" also occurs in the change history and TOC; pick the
    # occurrence whose following text contains the actual spec table.
    spec_re = re.compile(r"\b(?:TS|TR)\s+\d{2}\.\d{3}\b")
    best, best_count = None, -1
    for m in re.finditer(r"3\.1\.2\.5\.5", text):
        if "Technische Spezifikationen" not in text[m.start():m.start() + 200]:
            continue
        window = text[m.start():m.start() + 40000]
        end = window.find("3.1.3 Verzeichnis")
        seg = window[:end] if end > 0 else window
        count = len(spec_re.findall(seg))
        if count > best_count:
            best, best_count = seg, count
    if best is None or best_count == 0:
        raise RuntimeError(f"chapter 3.1.2.5.5 table not found in {path}")
    segment = best
    result = OrderedDict()
    version_re = re.compile(r"(\d+\.\d+\.\d+)\s*(?:https?://|$)")

    def capture(m, key):
        window = segment[m.end():m.end() + 300]
        for vm in version_re.finditer(window):
            parts = vm.group(1).split(".")
            # reject dates like 01.09.2026 ("01.09.202" + stray digit)
            if int(parts[2]) > 31 or int(parts[0]) > 31:
                continue
            if key not in result:
                result[key] = vm.group(1)
            break

    for m in re.finditer(r"\b(TS|TR)\s+(\d{2}\.\d{3})\b", segment):
        capture(m, _spec_key(m.group(1), m.group(2)))
    for m in re.finditer(r"\b(NFV-SEC\s+\d{3})\b", segment):
        capture(m, re.sub(r"\s+", " ", m.group(1)))
    return result


def load_verzeichnisse(path):
    """PDF, CSV (spec,version[,title]) or JSON ({spec: version})."""
    p = pathlib.Path(path)
    suffix = p.suffix.lower()
    if suffix == ".pdf":
        return parse_verzeichnisse_pdf(p)
    if suffix == ".json":
        data = json.loads(p.read_text())
        return OrderedDict((str(k), str(v)) for k, v in data.items())
    if suffix == ".csv":
        result = OrderedDict()
        with p.open(newline="") as fh:
            for row in csv.DictReader(fh):
                spec = (row.get("spec") or row.get("Spec") or "").strip()
                version = (row.get("version") or row.get("Version") or "").strip()
                if spec and version:
                    result[re.sub(r"\s+", " ", spec)] = version
        return result
    raise RuntimeError(f"unsupported Verzeichnisse format: {path} (pdf/csv/json)")


def spec_doc_number(spec_key):
    """'TS 33.117' -> '33.117'; 'NFV-SEC 028' -> None (not a 3GPP TS)."""
    m = re.search(r"(\d{2}\.\d{3})", spec_key)
    return m.group(1) if m else None


# --------------------------------------------------------------------------
# latest published version lookup (3GPP archive / ETSI deliver)
# --------------------------------------------------------------------------

ARCHIVE_HOST = "ftp.3gpp.org"
ARCHIVE_BASE_PATH = "/Specs/archive"
ARCHIVE_TIMEOUT = 30
ARCHIVE_RETRIES = 3
ARCHIVE_RETRY_DELAY = 1.0

ETSI_DELIVER_BASE = "https://www.etsi.org/deliver/etsi_gs/NFV-SEC/{range}/{number}/"
_ETSI_VERSION_DIR = re.compile(r"^(\d{2})\.(\d{2})\.(\d{2})(?:_\d+)?$")


def nfv_sec_number(spec):
    """'NFV-SEC 028' -> '028', or None when not an NFV-SEC spec."""
    match = re.search(r"\bNFV-SEC\s+(\d{3})\b", str(spec or ""), re.I)
    return match.group(1) if match else None


def parse_etsi_version_dir(name):
    """ETSI deliver directory name -> (major, minor, patch), e.g. 05.01.01_60."""
    match = _ETSI_VERSION_DIR.match(pathlib.PurePosixPath(str(name)).name.rstrip("/"))
    if not match:
        return None
    return tuple(int(part) for part in match.groups())


def latest_etsi_version_from_listing(html_text):
    """Highest version among ETSI deliver directory links, or None."""
    best = None
    for href in re.findall(r'href="([^"]+)"', html_text or "", re.I):
        version = parse_etsi_version_dir(href.rstrip("/").rsplit("/", 1)[-1])
        if version is None:
            continue
        if best is None or version > best:
            best = version
    if best is None:
        return None
    return ".".join(str(part) for part in best)


def _fetch_text(url, timeout):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (ais_report_update)"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (fixed archive URLs)
        return resp.read().decode("utf-8", errors="replace")


def fetch_latest_etsi_version(spec, *, timeout=ARCHIVE_TIMEOUT, retries=ARCHIVE_RETRIES,
                              delay=ARCHIVE_RETRY_DELAY):
    """Latest published version of an NFV-SEC spec from the ETSI deliver server.

    Returns e.g. '5.1.1' for NFV-SEC 028, or None when the spec has no
    deliver directory (or is not an NFV-SEC document number); raises
    RuntimeError on network/permanent errors.
    """
    number = nfv_sec_number(spec)
    if number is None:
        return None
    n = int(number)
    if n < 100:
        low, high = 1, 99
    else:
        low = (n // 100) * 100
        high = low + 99
    url = ETSI_DELIVER_BASE.format(range=f"{low:03d}_{high:03d}", number=number)
    attempts = max(1, retries)
    last_error = None
    for attempt in range(1, attempts + 1):
        try:
            return latest_etsi_version_from_listing(_fetch_text(url, timeout))
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            last_error = exc
        except (OSError, urllib.error.URLError) as exc:
            last_error = exc
        if attempt == attempts:
            break
        if delay > 0:
            time.sleep(delay * attempt)
    raise RuntimeError(f"ETSI deliver lookup failed for {spec}: {last_error}") from last_error


def parse_archive_version(filename):
    """Archive filename -> (release, major, minor), e.g. 33501-k30.zip -> (20, 3, 0).

    The 3GPP archive encodes the release as a letter and the two version
    digits after it (k = Rel-20, 30 = 3.0).  Malformed/legacy names return
    None; three-digit numeric legacy names are read digit-wise.
    """
    name = pathlib.PurePosixPath(str(filename)).name
    stem = name[:-4] if name.lower().endswith(".zip") else name
    _document, sep, token = stem.rpartition("-")
    if not sep or not token:
        return None
    token = token.lower()
    if re.fullmatch(r"[a-z]\d{2}", token):
        release = ord(token[0]) - 87
        if release < 0:
            return None
        return (release, int(token[1]), int(token[2]))
    if re.fullmatch(r"\d{3}", token):
        return (int(token[0]), int(token[1]), int(token[2]))
    return None


def latest_version_from_filenames(filenames):
    """Highest release.major.minor among archive .zip names, or None."""
    best = None
    for filename in filenames:
        name = pathlib.PurePosixPath(str(filename)).name
        if not name.lower().endswith(".zip"):
            continue
        version = parse_archive_version(name)
        if version is None:
            continue
        if best is None or version > best:
            best = version
    if best is None:
        return None
    return ".".join(str(part) for part in best)


def _connect_archive_ftp(host, timeout):
    ftp = ftplib.FTP()
    ftp.connect(host, timeout=timeout)
    ftp.login()
    return ftp


def _close_archive_ftp(ftp):
    if ftp is None:
        return
    try:
        ftp.quit()
    except Exception:  # noqa: BLE001 - best-effort close
        try:
            ftp.close()
        except Exception:  # noqa: BLE001
            pass


def fetch_latest_published_version(doc_number, *, host=ARCHIVE_HOST,
                                   timeout=ARCHIVE_TIMEOUT, retries=ARCHIVE_RETRIES,
                                   delay=ARCHIVE_RETRY_DELAY):
    """Latest published version of doc_number (e.g. '33.501') in 3GPP's archive.

    Returns None when the document has no archive directory (or is not a
    3GPP document number); raises RuntimeError on network/permanent errors.
    """
    if not doc_number:
        return None
    if nfv_sec_number(doc_number) is not None:
        return fetch_latest_etsi_version(doc_number, timeout=timeout,
                                         retries=retries, delay=delay)
    series, sep, rest = str(doc_number).partition(".")
    if not sep or not series.isdigit() or not rest:
        return None
    path = f"{ARCHIVE_BASE_PATH}/{series}_series/{series}.{rest}"
    attempts = max(1, retries)
    last_error = None
    for attempt in range(1, attempts + 1):
        ftp = None
        try:
            ftp = _connect_archive_ftp(host, timeout)
            ftp.cwd(path)
            names = [pathlib.PurePosixPath(str(n)).name for n in ftp.nlst()]
            return latest_version_from_filenames(names)
        except ftplib.all_errors as exc:
            last_error = exc
            if isinstance(exc, ftplib.error_perm):
                message = str(exc)
                if message.startswith("550") or "not find" in message.lower() or "no such" in message.lower():
                    return None
                raise RuntimeError(f"3GPP archive lookup failed for {doc_number}: {exc}") from exc
            if attempt == attempts:
                raise RuntimeError(f"3GPP archive lookup failed for {doc_number}: {exc}") from exc
            if delay > 0:
                time.sleep(delay * attempt)
        finally:
            _close_archive_ftp(ftp)
    if last_error is not None:
        raise RuntimeError(f"3GPP archive lookup failed for {doc_number}: {last_error}") from last_error
    return None


# --------------------------------------------------------------------------
# one-shot full-text diff for non-SCAS specs
# --------------------------------------------------------------------------

W_NS = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main"}
W_MAIN = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


def _docx_document_root(data):
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        xml = zf.read("word/document.xml")
    return ElementTree.fromstring(xml)


def extract_docx_text(data):
    root = _docx_document_root(data)
    lines = []
    for para in root.iter(f"{W_MAIN}p"):
        lines.append("".join(t.text or "" for t in para.iter(f"{W_MAIN}t")))
    return "\n".join(lines)


def extract_docx_tables(data):
    """All tables in word/document.xml: list of tables, each a list of rows
    of cell strings (w:t text joined)."""
    try:
        root = _docx_document_root(data)
    except Exception:  # noqa: BLE001 - unavailable table data is not fatal
        return []
    tables = []
    for tbl in root.iter(f"{W_MAIN}tbl"):
        rows = []
        for tr in tbl.findall("./w:tr", W_NS):
            row = []
            for tc in tr.findall("./w:tc", W_NS):
                text = "".join(t.text or "" for t in tc.iter(f"{W_MAIN}t"))
                row.append(" ".join(text.split()))
            rows.append(row)
        tables.append(rows)
    return tables


def _is_change_history_header(row):
    cells = [(c or "").casefold() for c in row]
    if not any("version" in c for c in cells):
        return False
    return any(
        "subject" in c or "change" in c or "date" in c or re.search(r"\bcr", c)
        for c in cells)


def extract_docx_change_history(data):
    """Change-history table from a DOCX: [header, *rows], or [].

    The table is identified by a header row whose cells contain "version"
    and any of subject/change/cr/date (case-insensitive); all subsequent
    non-empty rows are collected."""
    for table in extract_docx_tables(data):
        for idx, row in enumerate(table):
            if _is_change_history_header(row):
                rows = [r for r in table[idx + 1:] if any((c or "").strip() for c in r)]
                return [row, *rows]
    return []


def _docx_bytes_from_bytes(data, suffix):
    """Inner DOCX bytes for .docx data or a zip containing a .docx, else None."""
    suffix = (suffix or "").lower()
    if suffix == ".docx":
        return data
    if suffix == ".zip":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for name in zf.namelist():
                    if name.lower().endswith(".docx"):
                        return zf.read(name)
        except Exception:  # noqa: BLE001
            return None
    return None


def _parse_dotted_version(text):
    m = re.search(r"\d+(?:\.\d+)*", str(text or ""))
    if not m:
        return None
    try:
        return tuple(int(p) for p in m.group(0).split("."))
    except ValueError:
        return None


def _pad_version(version, length):
    return tuple(version) + (0,) * (length - len(version))


def _version_in_range(row_version_text, old_ver, new_ver):
    row_ver = _parse_dotted_version(row_version_text)
    if row_ver is None:
        return True  # unparseable versions are included, per contract
    old_t = _parse_dotted_version(old_ver) if old_ver else None
    new_t = _parse_dotted_version(new_ver) if new_ver else None
    length = max(len(row_ver), len(old_t or ()), len(new_t or ()), 1)
    row_ver = _pad_version(row_ver, length)
    if old_t is not None and row_ver <= _pad_version(old_t, length):
        return False
    if new_t is not None and row_ver > _pad_version(new_t, length):
        return False
    return True


def extract_text_from_bytes(data, suffix):
    suffix = suffix.lower()
    if suffix == ".docx":
        return extract_docx_text(data)
    if suffix == ".pdf":
        if ais.pymupdf is None:
            raise RuntimeError("pymupdf required for PDF text diff")
        doc = ais.pymupdf.open(stream=data, filetype="pdf")
        return "\n".join(page.get_text() for page in doc)
    if suffix == ".zip":
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for name in zf.namelist():
                if name.lower().endswith((".docx", ".pdf", ".md", ".txt")):
                    return extract_text_from_bytes(zf.read(name), pathlib.Path(name).suffix)
        raise RuntimeError("no document found in zip")
    return data.decode("utf-8", errors="replace")


def find_spec_file(directory, spec_key):
    """Find a local file for a spec by number substring in the filename."""
    if not directory:
        return None
    token = spec_key.split()[-1]  # 23.501 / 028
    compact = token.replace(".", "")
    for p in sorted(pathlib.Path(directory).iterdir()):
        name = p.name.upper().replace(".", "").replace("-", "").replace("_", "")
        if compact in name and p.suffix.lower() in (".pdf", ".docx", ".zip", ".md", ".txt"):
            return p
    return None


def oneshot_text_diff(old_file, new_file, old_ver=None, new_ver=None, max_hunks=8, max_chars=6000):
    old_data = pathlib.Path(old_file).read_bytes()
    new_data = pathlib.Path(new_file).read_bytes()
    old_text = extract_text_from_bytes(old_data, pathlib.Path(old_file).suffix)
    new_text = extract_text_from_bytes(new_data, pathlib.Path(new_file).suffix)
    change_history = []
    try:
        old_docx = _docx_bytes_from_bytes(old_data, pathlib.Path(old_file).suffix)
        new_docx = _docx_bytes_from_bytes(new_data, pathlib.Path(new_file).suffix)
        if old_docx is not None and new_docx is not None:
            # Extracted from both files; merged rows come from the NEW file only.
            _old_history = extract_docx_change_history(old_docx)
            new_history = extract_docx_change_history(new_docx)
            if new_history:
                header, data_rows = new_history[0], new_history[1:]
                change_history = [header] + [
                    r for r in data_rows if _version_in_range(r[0] if r else "", old_ver, new_ver)]
    except Exception:  # noqa: BLE001 - change history is best-effort
        change_history = []
    old_lines = [ln.strip() for ln in old_text.splitlines()]
    new_lines = [ln.strip() for ln in new_text.splitlines()]
    diff = list(difflib.unified_diff(old_lines, new_lines, lineterm="", n=2))
    body = [ln for ln in diff if ln.startswith(("+", "-")) and not ln.startswith(("+++", "---"))]
    added = sum(1 for ln in body if ln.startswith("+"))
    removed = sum(1 for ln in body if ln.startswith("-"))
    hunks, cur = [], []
    for ln in diff:
        if ln.startswith("@@"):
            if cur:
                hunks.append(cur)
            cur = [ln]
        elif cur:
            cur.append(ln)
    if cur:
        hunks.append(cur)
    text = "\n".join("\n".join(h) for h in hunks[:max_hunks])
    if len(text) > max_chars:
        text = text[:max_chars] + "\n… (truncated)"
    return {"added_lines": added, "removed_lines": removed, "identical": added == 0 and removed == 0,
            "diff_text": text, "change_history": change_history}


# --------------------------------------------------------------------------
# report
# --------------------------------------------------------------------------

def md_escape(text):
    return (text or "").replace("|", "\\|").replace("\n", " ")


VERDICT_LABELS = {"still_open": "KEEP_AS_IS", "keep_as_is": "KEEP_AS_IS"}
VERDICT_CLASSES = {
    "still_open": "ok",
    "keep_as_is": "ok",
    "covered_identical": "warn",
    "covered_different": "warn",
}


def pill(text, cls=""):
    """Inline HTML pill matching the hub's styling (raw HTML in Markdown)."""
    suffix = f" {cls}" if cls else ""
    return f'<span class="pill{suffix}">{md_escape(str(text))}</span>'


def verdict_pill(verdict):
    key = str(verdict or "").lower()
    return pill(VERDICT_LABELS.get(key, verdict), VERDICT_CLASSES.get(key, ""))


def baseline_pill(changed):
    return pill("yes", "warn") if changed else pill("no", "ok")


def status_pill(status):
    """Highlight only a genuinely unchanged/changed spec summary status."""
    if status == "unchanged":
        return pill(status, "ok")
    if status in ("changed", "updated"):
        return pill(status, "warn")
    return status


def build_report_full(db_path, verz_old_path, verz_new_path=None, ais_version=None,
                      ais_pdf=None, new_source="latest", extra_old_dir=None,
                      extra_new_dir=None, generated_at=None,
                      latest_version_lookup=fetch_latest_published_version):
    """Return (markdown, data) -- data is the JSON sidecar dict (see --json).

    latest_version_lookup maps a spec (3GPP document number like '33.501', or
    'NFV-SEC 028') to its latest published version (e.g. '20.3.0') for specs
    not ingested into scas.db; pass None to skip the lookup.
    """
    warnings = []
    if ais_pdf:
        version, _date, _sha, _refs, _links = ais.ingest_ais_pdf(db_path, ais_pdf)
        ais_version = version
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        return _build_report(con, verz_old_path, verz_new_path, ais_version,
                             new_source, extra_old_dir, extra_new_dir, generated_at, warnings,
                             latest_version_lookup=latest_version_lookup)
    finally:
        con.close()


def build_report(db_path, verz_old_path, verz_new_path=None, ais_version=None,
                 ais_pdf=None, new_source="latest", extra_old_dir=None,
                 extra_new_dir=None, generated_at=None,
                 latest_version_lookup=fetch_latest_published_version):
    markdown, _data = build_report_full(
        db_path, verz_old_path, verz_new_path, ais_version=ais_version,
        ais_pdf=ais_pdf, new_source=new_source, extra_old_dir=extra_old_dir,
        extra_new_dir=extra_new_dir, generated_at=generated_at,
        latest_version_lookup=latest_version_lookup)
    return markdown


def _build_report(con, verz_old_path, verz_new_path, ais_version, new_source,
                  extra_old_dir, extra_new_dir, generated_at, warnings,
                  latest_version_lookup=None):
    verz_old = load_verzeichnisse(verz_old_path) if verz_old_path else OrderedDict()
    verz_new = load_verzeichnisse(verz_new_path) if verz_new_path else OrderedDict()
    ais_ver, refs = load_refinements(con, ais_version)
    if ais_ver is None:
        warnings.append("No AIS N2 refinements ingested (run ais_extractor.py with --ais-pdf).")
    generated_at = generated_at or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    # Resolve per-spec old/new editions.
    specs = OrderedDict()
    all_keys = list(OrderedDict.fromkeys(list(verz_old) + list(verz_new)))
    ref_doc_numbers = {r["doc_number"] for r in refs}
    version_cache = {}

    def published_version(spec):
        """Latest published version for a non-DB spec, with one lookup per spec."""
        if spec in version_cache:
            return version_cache[spec]
        version = None
        if latest_version_lookup is not None and new_source != "verzeichnisse":
            try:
                version = latest_version_lookup(spec)
            except Exception as exc:  # noqa: BLE001 - lookup failure is a report warning
                warnings.append(f"{spec}: latest published version lookup failed: {exc}")
            if version is None:
                warnings.append(f"{spec}: latest published version not found in archive.")
        version_cache[spec] = version
        return version

    for key in all_keys:
        doc_number = spec_doc_number(key)
        old_ver = verz_old.get(key, "")
        new_ver = verz_new.get(key, "")
        latest = ais.latest_doc_id(con, doc_number) if doc_number else None
        in_db = bool(latest)
        is_nfv_sec = nfv_sec_number(key) is not None
        if new_source == "verzeichnisse" and new_ver:
            chosen_new_ver = new_ver
        elif in_db:
            chosen_new_ver = ".".join(str(x) for x in ais.doc_id_to_version(latest))
        elif doc_number:
            chosen_new_ver = published_version(doc_number) or new_ver
        elif is_nfv_sec:
            chosen_new_ver = published_version(key) or new_ver
        else:
            chosen_new_ver = new_ver
        entry = {
            "key": key, "doc_number": doc_number,
            "old_ver": old_ver, "new_ver_input": new_ver, "new_ver": chosen_new_ver,
            "old_doc": ais.version_to_doc_id(doc_number, old_ver) if in_db and doc_number and old_ver else None,
            "new_doc": ais.version_to_doc_id(doc_number, chosen_new_ver) if in_db and doc_number and chosen_new_ver else None,
            "in_db": in_db,
            "summary": None, "rows": [],
        }
        if entry["old_doc"] and entry["in_db"] and not ais.doc_exists(con, entry["old_doc"]):
            warnings.append(f"{key}: approved old edition {entry['old_doc']} not in DB "
                            f"(old={old_ver}); treating as no baseline.")
            entry["old_doc"] = None
        if entry["new_doc"] and not ais.doc_exists(con, entry["new_doc"]):
            warnings.append(f"{key}: new edition {entry['new_doc']} not in DB.")
            entry["new_doc"] = None
        if entry["in_db"] and entry["old_doc"] != entry["new_doc"]:
            entry["summary"], entry["rows"] = compare_docs(con, entry["old_doc"], entry["new_doc"])
        elif entry["in_db"]:
            entry["summary"], entry["rows"] = compare_docs(con, entry["old_doc"], entry["old_doc"])
        specs[key] = entry
    # Specs that only appear via AIS refinements / DB (not in Verzeichnisse old).
    for dn in sorted(ref_doc_numbers):
        key = f"TS {dn}"
        if key not in specs:
            latest = ais.latest_doc_id(con, dn)
            if latest:
                new_ver = ".".join(str(x) for x in ais.doc_id_to_version(latest))
            else:
                new_ver = published_version(dn) or ""
            specs[key] = {"key": key, "doc_number": dn, "old_ver": "(not in Verzeichnisse-old)",
                          "new_ver_input": "", "new_ver": new_ver,
                          "old_doc": None, "new_doc": latest, "in_db": bool(latest),
                          "summary": None, "rows": []}
            warnings.append(f"{key}: referenced by AIS refinements but missing from Verzeichnisse-old.")

    # Refinement impact (old approved -> chosen new).
    analyses = []
    for ref in refs:
        entry = specs.get(f"TS {ref['doc_number']}")
        if entry is None:
            warnings.append(f"{ref['refinement_id']}: spec not in Verzeichnisse-old, skipped.")
            continue
        t_old = resolve_test(con, entry["old_doc"], ref) if entry["old_doc"] else None
        t_new = resolve_test(con, entry["new_doc"], ref) if entry["new_doc"] else None
        whole_old = norm(" ".join((t_old or {}).get(f, "") for f in TEST_FIELDS))
        whole_new = norm(" ".join((t_new or {}).get(f, "") for f in TEST_FIELDS))
        result = analyse_refinement(con, ref, entry["old_doc"], entry["new_doc"], whole_old, whole_new)
        analyses.append((ref, entry, result))
        if result["old_test"] is None:
            warnings.append(f"{ref['refinement_id']}: test not found in old approved edition {entry['old_doc']} "
                            f"(section {ref['section_nr']}, test_name '{ref['test_name']}').")
        if not ref["spans"]:
            warnings.append(f"{ref['refinement_id']}: no strike/underline spans detected.")
        if ref.get("truncated", ais.is_truncated_refinement(ref)):
            warnings.append(f"{ref['refinement_id']}: refinement appears truncated in AIS N2 "
                            f"(missing Expected Results/Evidence); missing fields assumed to match "
                            f"the AIS baseline.")
        link_ratio = (ref.get("link") or {}).get("ratio") or 0
        if ref.get("link", {}).get("test_id") and link_ratio < 0.8:
            field_ratios = (ref.get("link") or {}).get("field_ratios") or ref.get("field_ratios") or {}
            worst = ""
            if field_ratios:
                worst_field, worst_value = min(field_ratios.items(), key=lambda kv: kv[1])
                worst = f"; worst field: {worst_field}={float(worst_value):.2f}"
            warnings.append(f"{ref['refinement_id']}: low baseline reconstruction ratio {link_ratio:.2f} "
                            f"({ref['link'].get('method')}){worst} -- check extraction/matching manually.")

    lines = []
    lines.append("# BSI NESAS SCAS baseline update report")
    lines.append("")
    lines.append(f"- Generated: {generated_at}")
    lines.append(f"- Verzeichnisse (old): `{verz_old_path}`")
    lines.append(f"- Verzeichnisse (new): `{verz_new_path}`" if verz_new_path else "- Verzeichnisse (new): not yet released — new versions taken from latest editions in scas.db / 3GPP archive")
    if new_source == "latest":
        if latest_version_lookup is not None:
            new_version_source = "latest 3GPP edition in DB (SCAS); latest published 3GPP archive/ETSI deliver edition (no DB ingestion)"
        else:
            new_version_source = "latest 3GPP edition in DB"
    else:
        new_version_source = "new Verzeichnisse"
    lines.append(f"- New-version source: {new_version_source}")
    lines.append(f"- AIS N2: version {ais_ver}" if ais_ver else "- AIS N2: not ingested")
    lines.append("")

    # 1 summary
    lines.append("## 1. Summary: approved version changes")
    lines.append("")
    lines.append("| Spec | Old approved | New | Status | Changed | Added | Removed | Unchanged |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for key, e in specs.items():
        s = e["summary"] or Counter()
        if not e["in_db"]:
            status = "no DB ingestion (version only)"
        elif e["old_ver"] == e["new_ver"]:
            status = "unchanged"
        elif not e["old_doc"]:
            status = "no old baseline in DB"
        else:
            status = "updated"
        e["status"] = status
        lines.append(f"| {md_escape(key)} | {e['old_ver'] or '-'} | {e['new_ver'] or '-'} | {status_pill(status)} "
                     f"| {s.get('changed', 0)} | {s.get('added', 0)} | {s.get('removed', 0)} | {s.get('unchanged', 0)} |")
    lines.append("")

    # 2 SCAS diffs
    lines.append("## 2. SCAS test-case changes per document")
    lines.append("")
    any_detail = False
    for key, e in specs.items():
        if not e["in_db"] or e["summary"] is None:
            continue
        changed_rows = [r for r in e["rows"] if r["status"] != "unchanged"]
        if not changed_rows:
            continue
        any_detail = True
        s = e["summary"]
        lines.append(f"### {key}: {e['old_ver'] or '-'} → {e['new_ver'] or '-'}")
        lines.append("")
        lines.append(f"{s.get('changed', 0)} changed, {s.get('added', 0)} added, {s.get('removed', 0)} removed, {s.get('unchanged', 0)} unchanged.")
        lines.append("")
        lines.append("| Status | Section | Test | Changed fields |")
        lines.append("|---|---|---|---|")
        for r in changed_rows:
            t = r["new"] or r["old"]
            fields = ", ".join(FIELD_LABELS.get(f, f) for f in r["diffs"]) or "-"
            lines.append(f"| {r['status']} | {md_escape(t['section_nr'])} | {md_escape(t['test_name'] or t['section_title'])} | {fields} |")
        for r in changed_rows:
            if r["status"] != "changed":
                continue
            t = r["new"]
            lines.append("")
            lines.append(f"#### {md_escape(t['section_nr'])} {md_escape(t['section_title'])} ({md_escape(t['test_name'])})")
            for f, d in r["diffs"].items():
                lines.append(f"- **{FIELD_LABELS.get(f, f)}**")
                lines.append(f"  - old: {md_escape(d['snippet_old'])}")
                lines.append(f"  - new: {md_escape(d['snippet_new'])}")
        lines.append("")
    if not any_detail:
        lines.append("No SCAS test-case changes between the compared editions.")
        lines.append("")

    # 3 AIS impact
    lines.append("## 3. AIS N2 refinement impact")
    lines.append("")
    if not analyses:
        lines.append("No AIS refinements available for analysis.")
        lines.append("")
    else:
        lines.append("| Refinement | Test | Valid as of | Baseline | Baseline changed? | Verdict | Spans not unaffected |")
        lines.append("|---|---|---|---|---|---|---|")
        for ref, entry, res in analyses:
            affected = sum(1 for r in res["span_results"] if r["verdict"] not in ("unaffected",))
            changed = baseline_pill(res["baseline_changed"])
            if res["old_test"] is None or res["new_test"] is None:
                verdict = verdict_pill("test_missing")
            else:
                verdict = verdict_pill(res["verdict"])
            lines.append(f"| {md_escape(ref['refinement_id'])} | {md_escape(ref['test_name'])} | {ref['valid_as_of'] or '-'} "
                         f"| {entry['old_ver']} → {entry['new_ver']} | {changed} | {verdict} | {affected}/{len(ref['spans'])} |")
        lines.append("")
        lines.append("Verdicts: `covered_identical` = new baseline adopted the underlined replacement "
                     "(refinement can be dropped); `covered_different` = new baseline changed the refined "
                     "region but differently (refinement needs rework); `KEEP_AS_IS` = refinement still "
                     "needed (keep it as is); `unaffected` = no-op clarification.")
        lines.append("")
        for ref, entry, res in analyses:
            interesting = [r for r in res["span_results"] if r["verdict"] != "unaffected"]
            if not res["baseline_changed"] and not interesting:
                continue
            t = res["new_test"] or res["old_test"] or {}
            lines.append(f"### {ref['refinement_id']} — {md_escape(ref['test_name'] or t.get('test_name', ''))}")
            lines.append("")
            lines.append(f"- Baseline: {entry['old_doc']} → {entry['new_doc']}; changed fields: "
                         f"{', '.join(FIELD_LABELS.get(f, f) for f in res['changed_fields']) or 'none'}")
            lines.append(f"- Verdict: {verdict_pill(res['verdict'])}")
            for r in res["span_results"]:
                sp = r["span"]
                lines.append(f"- [{sp['kind']}] ({FIELD_LABELS.get(sp['field'], sp['field'])}) "
                             f"“{md_escape(sp['text'][:160])}” → {verdict_pill(r['verdict'])}")
            lines.append("")

    # 4 non-SCAS
    lines.append("## 4. Non-SCAS specifications (one-shot full-text diff)")
    lines.append("")
    non_scas = [e for e in specs.values() if not e["in_db"]]
    if not non_scas:
        lines.append("None.")
        lines.append("")
    non_scas_data = []
    for e in non_scas:
        entry_data = {"key": e["key"], "old_ver": e["old_ver"], "new_ver": e["new_ver"],
                      "change_history": [], "diff": None}
        non_scas_data.append(entry_data)
        lines.append(f"### {e['key']}: {e['old_ver'] or '-'} → {e['new_ver'] or '-'}")
        lines.append("")
        old_file = find_spec_file(extra_old_dir, e["key"]) if extra_old_dir else None
        new_file = find_spec_file(extra_new_dir, e["key"]) if extra_new_dir else None
        if old_file and new_file:
            try:
                d = oneshot_text_diff(old_file, new_file,
                                      old_ver=e["old_ver"] or None, new_ver=e["new_ver"] or None)
                entry_data["change_history"] = d.get("change_history") or []
                entry_data["diff"] = {
                    "added_lines": d["added_lines"], "removed_lines": d["removed_lines"],
                    "identical": d["identical"], "diff_text": d["diff_text"]}
                lines.append(f"- Files: `{old_file.name}` vs `{new_file.name}`")
                lines.append(f"- Text diff: {d['removed_lines']} lines removed, {d['added_lines']} added"
                             f"{' — **identical text**' if d['identical'] else ''}")
                change_history = d.get("change_history") or []
                if change_history:
                    header = list(change_history[0])
                    width = max(1, len(header))
                    lines.append("")
                    lines.append("**Change history (new file)**")
                    lines.append("")
                    lines.append("| " + " | ".join(md_escape(c) for c in (header + [""] * width)[:width]) + " |")
                    lines.append("|" + "---|" * width)
                    for row in change_history[1:81]:
                        cells = (list(row) + [""] * width)[:width]
                        lines.append("| " + " | ".join(md_escape(c) for c in cells) + " |")
                    if len(change_history) - 1 > 80:
                        lines.append("")
                        lines.append(f"… (truncated, showing first 80 of {len(change_history) - 1} change-history rows)")
                if d["diff_text"]:
                    lines.append("")
                    lines.append("```diff")
                    lines.append(d["diff_text"])
                    lines.append("```")
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"{e['key']}: one-shot text diff failed: {exc}")
                lines.append(f"- Text diff failed: {exc}")
        elif extra_old_dir or extra_new_dir:
            lines.append("- No matching local file pair found (filenames must contain the spec number). Version change only.")
        else:
            lines.append("- Version change only (no local files supplied via --extra-old-dir/--extra-new-dir).")
        lines.append("")

    # 5 warnings
    lines.append("## 5. Warnings")
    lines.append("")
    if warnings:
        for w in warnings:
            lines.append(f"- {w}")
    else:
        lines.append("- None.")
    lines.append("")

    specs_data = []
    for key, e in specs.items():
        s = e["summary"] or Counter()
        doc_number = e.get("doc_number")
        specs_data.append({
            "key": key,
            "doc_number": doc_number,
            "db_doc_number": ais.db_doc_number(doc_number) if doc_number else None,
            "old_ver": e["old_ver"],
            "new_ver": e["new_ver"],
            "old_doc": e.get("old_doc"),
            "new_doc": e.get("new_doc"),
            "status": e.get("status", ""),
            "changed": int(s.get("changed", 0)),
            "added": int(s.get("added", 0)),
            "removed": int(s.get("removed", 0)),
            "unchanged": int(s.get("unchanged", 0)),
        })
    refinements_data = []
    for ref, entry, res in analyses:
        verdict = "test_missing" if res["old_test"] is None or res["new_test"] is None else res["verdict"]
        refinements_data.append({
            "refinement_id": ref["refinement_id"],
            "doc_number": ref["doc_number"],
            "db_doc_number": ais.db_doc_number(ref["doc_number"]) if ref.get("doc_number") else None,
            "section_nr": ref["section_nr"],
            "test_name": ref["test_name"],
            "valid_as_of": ref["valid_as_of"],
            "old_ver": entry["old_ver"],
            "new_ver": entry["new_ver"],
            "old_doc": entry.get("old_doc"),
            "new_doc": entry.get("new_doc"),
            "baseline_changed": bool(res["baseline_changed"]),
            "changed_fields": list(res["changed_fields"]),
            "verdict": verdict,
            "truncated": bool(ref.get("truncated", ais.is_truncated_refinement(ref))),
            "spans": [{"field": r["span"]["field"], "kind": r["span"]["kind"],
                       "text": r["span"]["text"], "verdict": r["verdict"]}
                      for r in res["span_results"]],
        })
    data = {
        "generated_at": generated_at,
        "inputs": {
            "verz_old": str(verz_old_path) if verz_old_path else "",
            "verz_new": str(verz_new_path) if verz_new_path else None,
            "new_source": new_source,
            "ais_version": ais_ver,
        },
        "specs": specs_data,
        "refinements": refinements_data,
        "non_scas": non_scas_data,
        "warnings": list(warnings),
    }
    return "\n".join(lines), data


def main(argv=None):
    ap = argparse.ArgumentParser(description="Generate BSI NESAS SCAS baseline update report (Markdown)")
    ap.add_argument("--db", default="scas.db")
    ap.add_argument("--verz-old", required=True, help="old Verzeichnisse (pdf/csv/json)")
    ap.add_argument("--verz-new", help="new Verzeichnisse (pdf/csv/json); omit while not yet released")
    ap.add_argument("--new-source", choices=["latest", "verzeichnisse"], default="latest",
                    help="latest = newest edition in DB / 3GPP archive (default), verzeichnisse = use --verz-new versions")
    ap.add_argument("--check-latest", action=argparse.BooleanOptionalAction, default=True,
                    help="check the 3GPP archive / ETSI deliver for the latest published version of specs not ingested into scas.db (default: on)")
    ap.add_argument("--ais-pdf", help="ingest this AIS N2 PDF first (ais_extractor)")
    ap.add_argument("--ais-version", help="use this ingested AIS version (default: latest ingested)")
    ap.add_argument("--extra-old-dir", help="directory with old non-SCAS spec files (pdf/docx/zip)")
    ap.add_argument("--extra-new-dir", help="directory with new non-SCAS spec files (pdf/docx/zip)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--json", dest="json_path", help="also write the report data as JSON to this path")
    args = ap.parse_args(argv)
    report, data = build_report_full(
        args.db, args.verz_old, args.verz_new, ais_version=args.ais_version,
        ais_pdf=args.ais_pdf, new_source=args.new_source,
        extra_old_dir=args.extra_old_dir, extra_new_dir=args.extra_new_dir,
        latest_version_lookup=fetch_latest_published_version if args.check_latest else None)
    pathlib.Path(args.out).write_text(report, encoding="utf-8")
    print(f"wrote {args.out} ({len(report)} chars)")
    if args.json_path:
        pathlib.Path(args.json_path).write_text(
            json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"wrote {args.json_path} ({len(data['refinements'])} refinements)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
