#!/usr/bin/env python3
"""Extract AIS N2 SCAS refinements from the public PDF into scas.db.

AIS N2 (BSI NESAS), section 2.2.1: struck-through text is replaced by
underlined text (or clarified by it).  A refinement is a full copy of a
SCAS test case with those edits inline, so for every field we derive

* baseline_text -- underlined spans removed (the original SCAS wording)
* refined_text  -- struck spans removed (the effective BSI wording)
* plain_text    -- everything kept, as an audit trail

Strike/underline detection: in the BSI PDF these are thin filled lines.
A line at ~50-60% of the character height is a strikethrough, a line at
~85-90% (baseline) is an underline (measured on AIS N2 v2.1.1 pages
12-31: 27 lines at ratio 0.5-0.6, 56 at 0.85-0.9).

New tables (created next to the existing doc/test/test_to_doc):

    ais_doc(ais_version, ais_date, source_file, sha256)
    ais_refinement(..., refinement_id, doc_number, section_nr, occurrence,
                   section_title, valid_as_of, test_name)
    ais_refinement_field(..., field, baseline_text, refined_text, plain_text)
    ais_refinement_span(..., field, kind, text, baseline_start, baseline_end, seq_no)
    ais_refinement_link(..., doc_id, test_id, match_method, match_ratio, field_ratios)
"""

import argparse
import difflib
import hashlib
import json
import logging
import pathlib
import re
import sqlite3

try:
    import pymupdf
except ImportError:  # pragma: no cover
    pymupdf = None

SCRIPT_PATH = pathlib.Path(__file__).parent.resolve()
logger = logging.getLogger("ais_extractor")

# AIS field label -> scas.db test column name.
FIELD_LABELS = [
    ("test_name", re.compile(r"^Test Name(?:\s*/\s*ID)?\s*:\s*(.*)$", re.IGNORECASE)),
    ("threat_refs", re.compile(r"^Threat References?\s*:\s*(.*)$", re.IGNORECASE)),
    ("req_name", re.compile(r"^Requirement Name\s*:\s*(.*)$", re.IGNORECASE)),
    ("req_ref", re.compile(r"^Requirement References?\s*:\s*(.*)$", re.IGNORECASE)),
    ("req_desc", re.compile(r"^Requirement Description\s*:\s*(.*)$", re.IGNORECASE)),
    ("purpose", re.compile(r"^Purpose\s*:?\s*(.*)$", re.IGNORECASE)),
    ("pre_conditions", re.compile(r"^Pre-Conditions?\s*:?\s*(.*)$", re.IGNORECASE)),
    ("exec_steps", re.compile(r"^Execution Steps?\s*:?\s*(.*)$", re.IGNORECASE)),
    ("exp_results", re.compile(r"^Expected Results\s*:?\s*(.*)$", re.IGNORECASE)),
    ("evidence_form", re.compile(r"^Expected (?:format of )?[Ee]vidence\s*:?\s*(.*)$", re.IGNORECASE)),
]
# Wrapper/preamble lines that end the current field without starting one.
PREAMBLE_LABELS = [
    re.compile(r"^Test [Cc]ase\s*:?\s*$"),
    re.compile(r"^Procedure and execution steps\s*:?\s*$", re.IGNORECASE),
]

REFINEMENT_ID_RE = re.compile(r"Refinement ID\s+(R_\S+)")
VALID_AS_OF_RE = re.compile(r"Valid as of SCAS version\s*:\s*([0-9]+(?:\.[0-9]+)+)")
SECTION_LINE_RE = re.compile(r"^Section\s+([0-9.]+)\s+(.+)$")
AIS_VERSION_RE = re.compile(r"AIS-N2 Version\s+([0-9][0-9.]*)\s+vom\s+([0-9.]+)")
AIS_VERSION_RE2 = re.compile(r"AIS-N2.*?Version\s+([0-9][0-9.]*)\b", re.DOTALL)


def collapse_ws(text):
    return " ".join((text or "").split())


def is_truncated_refinement(ref):
    """True if a refinement ends before Expected Results/Evidence.

    Truncated refinements in AIS N2 (e.g. R_33.117_4.3.6.4, which ends
    after Execution Steps) are assumed to match the baseline for the
    missing trailing fields."""
    fields = (ref or {}).get("fields") or {}
    has_test_name = bool((ref or {}).get("test_name")) or bool(
        (fields.get("test_name") or {}).get("plain"))
    return bool(
        has_test_name
        and "exec_steps" in fields
        and ("exp_results" not in fields or "evidence_form" not in fields))


def normalise_for_compare(text):
    text = (text or "").replace("<br>", " ").replace("**", "")
    text = re.sub(r"\\([_\"\[\].\-';<>*~])", r"\1", text)
    return collapse_ws(text)


# --------------------------------------------------------------------------
# version helpers (mirror text_extr.DatabaseBuilder encoding)
# --------------------------------------------------------------------------

def dotted_doc_number(doc_number):
    """'33117' (DB) -> '33.117'; '33129-1' -> '33.129-1'; already dotted kept."""
    if "." in doc_number:
        return doc_number
    if "-" in doc_number:
        head, sep, tail = doc_number.partition("-")
        return f"{head[:2]}.{head[2:]}{sep}{tail}" if len(head) == 5 else doc_number
    if len(doc_number) == 5 and doc_number.isdigit():
        return f"{doc_number[:2]}.{doc_number[2:]}"
    return doc_number


def db_doc_number(doc_number):
    """'33.117' -> '33117' (DB storage form)."""
    return doc_number.replace(".", "", 1) if doc_number.count(".") == 1 and len(doc_number) == 6 else doc_number


def version_tuple(version):
    parts = str(version).split(".")
    parts += ["0"] * (3 - len(parts))
    return tuple(int(p) for p in parts[:3])


def version_to_doc_id(doc_number, version):
    """('33.117', '20.1.0') -> '33117-k10'."""
    release, mid, mini = version_tuple(version)
    return f"{db_doc_number(doc_number)}-{chr(release + 87)}{mid}{mini}"


def doc_id_to_version(doc_id):
    """'33117-k10' -> (20, 1, 0) as ints."""
    ver = doc_id.rsplit("-", 1)[-1]
    return (ord(ver[0]) - 87, int(ver[1]), int(ver[2]))


def latest_doc_id(con, doc_number):
    """Latest edition of a document family present in the DB, or None."""
    rows = con.execute(
        "SELECT doc_id, release, mid_v, min_v FROM doc WHERE doc_number = ?",
        (db_doc_number(doc_number),),
    ).fetchall()
    if not rows:
        return None
    return max(rows, key=lambda r: (int(r[1]), int(r[2]), int(r[3])))[0]


def earliest_doc_id(con, doc_number):
    rows = con.execute(
        "SELECT doc_id, release, mid_v, min_v FROM doc WHERE doc_number = ?",
        (db_doc_number(doc_number),),
    ).fetchall()
    if not rows:
        return None
    return min(rows, key=lambda r: (int(r[1]), int(r[2]), int(r[3])))[0]


def doc_exists(con, doc_id):
    return con.execute("SELECT 1 FROM doc WHERE doc_id = ?", (doc_id,)).fetchone() is not None


def tests_in_doc(con, doc_id):
    cols = (
        "t.test_id, t.section_nr, t.section_title, t.threat_refs, t.test_name, t.req_name, "
        "t.req_ref, t.req_desc, t.purpose, t.pre_conditions, t.exec_steps, t.exp_results, t.evidence_form"
    )
    rows = con.execute(
        f"SELECT {cols} FROM test t JOIN test_to_doc td ON td.test_id = t.test_id "
        "WHERE td.doc_id = ? ORDER BY t.section_nr",
        (doc_id,),
    ).fetchall()
    names = [c.strip().removeprefix("t.") for c in cols.split(",")]
    return [dict(zip(names, [(v or "") for v in row])) for row in rows]


def _norm_name(value):
    return re.sub(r"\s+", "", value or "").casefold()


def _occurrence_of(test):
    m = re.search(r"\((\d+)\)\s*$", test.get("section_nr", ""))
    return int(m.group(1)) if m else 1


def find_test_in_doc(con, doc_id, section_nr, occurrence=None, test_name=""):
    """Find the test for a refinement in one edition.

    Candidates share the section number (including the processor's
    ``section(n)`` occurrence encoding).  Scoring prefers an exact
    test_name match, then occurrence, then title -- occurrence alone is
    unreliable because test order inside a section changes between
    versions."""
    tests = tests_in_doc(con, doc_id)
    cands = []
    for idx, t in enumerate([t for t in tests if t["section_nr"] == section_nr or t["section_nr"].startswith(section_nr + "(")]):
        score, methods = 0, []
        if test_name and _norm_name(t["test_name"]) == _norm_name(test_name):
            score += 4
            methods.append("test_name")
        if occurrence is not None and _occurrence_of(t) == occurrence:
            score += 2
            methods.append("occurrence")
        cands.append((score, idx, t, "+".join(methods) or "section_only"))
    if not cands:
        return None, "not_found", 0
    cands.sort(key=lambda c: (-c[0], c[1]))
    score, _, test, method = cands[0]
    return test, method, score


# --------------------------------------------------------------------------
# PDF -> annotated character stream
# --------------------------------------------------------------------------

def _classified_lines(page):
    """Thin drawing lines with kind, excluding header/footer rules."""
    height = page.rect.height or 842
    lines = []
    for drawing in page.get_drawings():
        r = drawing["rect"]
        if r.height >= 2 or r.width <= 3 or r.width > 480:
            continue
        if r.y0 < 0.08 * height or r.y0 > 0.94 * height:
            continue
        lines.append((r.x0, r.x1, r.y0))
    return lines


def _char_mark(char_bbox, lines):
    """'strike' | 'underline' | None for one character."""
    cx = (char_bbox[0] + char_bbox[2]) / 2
    h = char_bbox[3] - char_bbox[1]
    if h <= 0:
        return None
    mark = None
    for x0, x1, y in lines:
        if not (x0 - 1 <= cx <= x1 + 1):
            continue
        ratio = (y - char_bbox[1]) / h
        if 0.35 <= ratio < 0.75:
            return "strike"
        if 0.75 <= ratio <= 1.2:
            mark = "underline"
    return mark


def extract_char_stream(pdf_path):
    """Return (chars, marks): parallel lists, '\\n' marks line ends."""
    if pymupdf is None:
        raise RuntimeError("pymupdf is required (add pymupdf to the dev shell)")
    doc = pymupdf.open(pdf_path)
    chars, marks = [], []
    for page in doc:
        lines = _classified_lines(page)
        raw = page.get_text("rawdict", sort=True)
        for block in raw["blocks"]:
            if block["type"] != 0:
                continue
            for line in block["lines"]:
                prev_x1 = None
                for span in line["spans"]:
                    if prev_x1 is not None and span["bbox"][0] - prev_x1 > 2:
                        if chars and chars[-1] not in (" ", "\n"):
                            chars.append(" ")
                            marks.append(None)
                    for ch in span["chars"]:
                        chars.append(ch["c"])
                        marks.append(_char_mark(ch["bbox"], lines))
                    if span["bbox"]:
                        prev_x1 = span["bbox"][2]
                chars.append("\n")
                marks.append(None)
        chars.append("\n")
        marks.append(None)
    return chars, marks


def _split_lines(chars, marks):
    """Lines as (start_offset, plain_text, marks_slice)."""
    lines, start, buf, bufm = [], 0, [], []
    for i, (c, m) in enumerate(zip(chars, marks)):
        if c == "\n":
            lines.append((start, "".join(buf), bufm))
            start, buf, bufm = i + 1, [], []
        else:
            buf.append(c)
            bufm.append(m)
    if buf:
        lines.append((start, "".join(buf), bufm))
    return lines


def parse_refinement_id(refinement_id):
    """R_33.117_4.3.3.1.2_3 -> ('33.117', '4.3.3.1.2', 3)."""
    m = re.match(r"R_([0-9.]+)_(.+)$", refinement_id.rstrip(":,."))
    if not m:
        return None, refinement_id, None
    doc_number, rest = m.group(1), m.group(2)
    occ = None
    m2 = re.match(r"^(.*)_(\d+)$", rest)
    if m2 and "." in m2.group(1):
        rest, occ = m2.group(1), int(m2.group(2))
    return doc_number, rest, occ


def _field_entries(chars_slice, marks_slice):
    """Trim leading/trailing whitespace; return aligned lists."""
    idx = list(range(len(chars_slice)))
    while idx and chars_slice[idx[0]].isspace():
        idx.pop(0)
    while idx and chars_slice[idx[-1]].isspace():
        idx.pop()
    chars = [chars_slice[i] for i in idx]
    marks = [marks_slice[i] for i in idx]
    return chars, marks


def _build_field(chars, marks):
    """chars/marks of one field -> (baseline, refined, plain, spans)."""
    plain = collapse_ws("".join(chars))
    baseline_chars = [c for c, m in zip(chars, marks) if m != "underline"]
    refined_chars = [c for c, m in zip(chars, marks) if m != "strike"]
    baseline = collapse_ws("".join(baseline_chars))
    refined = collapse_ws("".join(refined_chars))

    # Maximal marked runs with char indices; merge same-kind runs that are
    # separated only by whitespace (a span wrapping over a visual line).
    raw_runs = []
    i = 0
    while i < len(chars):
        if marks[i] not in ("strike", "underline"):
            i += 1
            continue
        kind = marks[i]
        j = i
        while j < len(chars) and marks[j] == kind:
            j += 1
        raw_runs.append([kind, i, j])
        i = j
    merged = []
    for kind, a, b in raw_runs:
        if (merged and merged[-1][0] == kind
                and all(c.isspace() for c in chars[merged[-1][2]:a])):
            merged[-1][2] = b
        else:
            merged.append([kind, a, b])

    def tokens_before(idx):
        return len("".join(c for c, m in zip(chars[:idx], marks[:idx])
                           if m != "underline").split())

    spans = []
    for kind, a, b in merged:
        text = collapse_ws("".join(chars[a:b]))
        if not text:
            continue
        lead = 0
        while a + lead < b and chars[a + lead].isspace():
            lead += 1
        tok_start = tokens_before(a + lead)
        spans.append({
            "kind": kind, "text": text,
            "baseline_start": 0, "baseline_end": 0,  # filled by caller (collapsed baseline)
            "token_start": tok_start,
            "token_end": tok_start + (len(text.split()) if kind == "strike" else 0),
        })
    return baseline, refined, plain, spans


def parse_ais_pdf(pdf_path):
    """Parse AIS N2 PDF -> (ais_version, ais_date, refinements list)."""
    chars, marks = extract_char_stream(pdf_path)
    plain_all = "".join(chars)
    m = AIS_VERSION_RE.search(plain_all)
    if m:
        ais_version, ais_date = m.group(1), m.group(2)
    else:
        m2 = AIS_VERSION_RE2.search(plain_all[:4000])
        ais_version = m2.group(1) if m2 else "unknown"
        md = re.search(r"Version\s+[0-9][0-9.]*\s+vom\s+([0-9.]+)", plain_all[:4000])
        ais_date = md.group(1) if md else ""

    lines = _split_lines(chars, marks)

    def find_heading(start_at, number, title_prefix):
        """Heading number and title may be separate spans/lines."""
        for i in range(start_at, len(lines)):
            t = lines[i][1].strip()
            if "...." in t:
                continue  # TOC entry
            prev = " ".join(lines[j][1].strip() for j in range(max(0, i - 3), i + 1))
            if (re.search(rf"\b{re.escape(number)}\b", prev)
                    and t.startswith(title_prefix)):
                return i
            if re.match(rf"{re.escape(number)}\s+{re.escape(title_prefix)}", t):
                return i
        return None

    start = find_heading(0, "2.3", "SCAS refinements")
    if start is None:
        raise RuntimeError("section 2.3 'SCAS refinements' not found in AIS PDF")
    end = find_heading(start + 1, "2.4", "Definitionen des Evaluierungsprozesses")
    if end is None:
        end = len(lines)

    starts = [i for i in range(start, end) if REFINEMENT_ID_RE.search(lines[i][1])]
    refinements = []
    for s_idx, s in enumerate(starts):
        e = starts[s_idx + 1] if s_idx + 1 < len(starts) else end
        seg = lines[s:]
        seg = lines[s:e]
        seg_text = "\n".join(t for _, t, _ in seg)
        rid = REFINEMENT_ID_RE.search(seg_text).group(1).rstrip(":,. ")
        doc_number, section_nr, occ = parse_refinement_id(rid)
        valid = VALID_AS_OF_RE.search(seg_text)
        sec_line = SECTION_LINE_RE.search(seg_text)

        fields = {}
        spans_all = []
        current = None
        current_chars, current_marks = [], []

        def flush():
            if current is None:
                return
            ch, mk = _field_entries(current_chars, current_marks)
            if not ch:
                return
            baseline, refined, plain, spans = _build_field(ch, mk)
            if current in fields:  # second preamble chunk etc.: merge
                prev = fields[current]
                shift = len(prev["baseline"].split())
                for sp in spans:
                    sp["token_start"] += shift
                    sp["token_end"] += shift
                fields[current] = {
                    "baseline": collapse_ws(prev["baseline"] + " " + baseline),
                    "refined": collapse_ws(prev["refined"] + " " + refined),
                    "plain": collapse_ws(prev["plain"] + " " + plain),
                }
            else:
                fields[current] = {"baseline": baseline, "refined": refined, "plain": plain}
            for sp in spans:
                sp2 = dict(sp, field=current)
                spans_all.append(sp2)

        for off, text, lmarks in seg:
            stripped = text.strip()
            if REFINEMENT_ID_RE.search(text) or VALID_AS_OF_RE.search(text) or SECTION_LINE_RE.match(stripped):
                flush()
                current = None
                current_chars, current_marks = [], []
                continue
            matched = None
            for fname, rgx in FIELD_LABELS:
                lm = rgx.match(stripped)
                if lm:
                    matched = (fname, lm)
                    break
            if matched:
                flush()
                current = matched[0]
                # content = line chars after the label's colon
                colon = text.find(":")
                cut = colon + 1 if colon >= 0 else 0
                current_chars = list(text[cut:])
                current_marks = list(lmarks[cut:])
                continue
            if any(r.match(stripped) for r in PREAMBLE_LABELS):
                flush()
                current = None
                current_chars, current_marks = [], []
                continue
            if current is None and stripped:
                # Free text outside a labelled field (e.g. NOTEs before
                # "Test Name:") carries refinements for some tests --
                # keep it as the pseudo-field 'preamble'.
                current = "preamble"
            if current is not None:
                current_chars.extend(list(text) + ["\n"])
                current_marks.extend(list(lmarks) + [None])
        flush()

        # Char offsets against the collapsed baseline string.  Strike spans
        # are located by text search; underline spans (insertions) use the
        # token index counted during field building.
        for sp in spans_all:
            base = fields.get(sp["field"], {}).get("baseline", "")
            if sp["kind"] == "strike":
                pos = base.find(sp["text"][:40])
                if pos < 0:
                    pos = base.find(sp["text"].split()[0]) if sp["text"].split() else 0
                sp["baseline_start"] = max(pos, 0)
                sp["baseline_end"] = sp["baseline_start"] + len(sp["text"])
            else:
                toks = list(re.finditer(r"\S+", base))
                idx = sp["token_start"]
                pos = toks[idx].start() if idx < len(toks) else len(base)
                sp["baseline_start"] = sp["baseline_end"] = pos

        refinement = {
            "refinement_id": rid,
            "doc_number": doc_number,
            "section_nr": section_nr,
            "occurrence": occ,
            "section_title": sec_line.group(2).strip() if sec_line else "",
            "valid_as_of": valid.group(1) if valid else "",
            "test_name": fields.get("test_name", {}).get("plain", ""),
            "fields": fields,
            "spans": spans_all,
        }
        refinement["truncated"] = is_truncated_refinement(refinement)
        refinements.append(refinement)
    return ais_version, ais_date, refinements


# --------------------------------------------------------------------------
# DB storage
# --------------------------------------------------------------------------

AIS_SCHEMA = """
CREATE TABLE IF NOT EXISTS ais_doc(
    ais_version TEXT, ais_date TEXT, source_file TEXT, sha256 TEXT,
    ingested_at TEXT DEFAULT (datetime('now')),
    PRIMARY KEY(ais_version, sha256));
CREATE TABLE IF NOT EXISTS ais_refinement(
    ais_version TEXT, sha256 TEXT, refinement_id TEXT, doc_number TEXT,
    section_nr TEXT, occurrence INTEGER, section_title TEXT,
    valid_as_of TEXT, test_name TEXT, PRIMARY KEY(ais_version, sha256, refinement_id));
CREATE TABLE IF NOT EXISTS ais_refinement_field(
    ais_version TEXT, sha256 TEXT, refinement_id TEXT, field TEXT,
    baseline_text TEXT, refined_text TEXT, plain_text TEXT,
    PRIMARY KEY(ais_version, sha256, refinement_id, field));
CREATE TABLE IF NOT EXISTS ais_refinement_span(
    ais_version TEXT, sha256 TEXT, refinement_id TEXT, field TEXT, kind TEXT,
    text TEXT, baseline_start INTEGER, baseline_end INTEGER, seq_no INTEGER,
    token_start INTEGER,
    PRIMARY KEY(ais_version, sha256, refinement_id, field, seq_no));
CREATE TABLE IF NOT EXISTS ais_refinement_link(
    ais_version TEXT, sha256 TEXT, refinement_id TEXT, doc_id TEXT, test_id TEXT,
    match_method TEXT, match_ratio REAL, field_ratios TEXT,
    PRIMARY KEY(ais_version, sha256, refinement_id));
"""


def link_refinement(con, ref):
    """Link a refinement to its baseline test at the Valid-as-of version.

    Returns (doc_id, test_id, method, mean_ratio, field_ratios).  Only
    fields present in the refinement AND non-empty in the DB test enter
    the mean -- missing trailing fields are excluded, encoding the rule
    that a refinement truncated in AIS N2 is assumed to match the
    baseline for the missing fields."""
    target_doc = None
    method_prefix = ""
    if ref["valid_as_of"]:
        target_doc = version_to_doc_id(ref["doc_number"], ref["valid_as_of"])
        method_prefix = f"valid_as_of={ref['valid_as_of']}"
        if not doc_exists(con, target_doc):
            # Edition not ingested (DB starts at Rel17): fall back to the
            # earliest available edition for validation purposes only.
            earliest = earliest_doc_id(con, ref["doc_number"])
            if earliest is None:
                return None, None, f"{method_prefix}; doc_missing:{target_doc}", 0.0, {}
            target_doc = earliest
            method_prefix += f"; doc_missing:{ref['doc_number']} {ref['valid_as_of']} fallback_earliest={earliest}"
    else:
        target_doc = latest_doc_id(con, ref["doc_number"])
        method_prefix = "valid_as_of=missing; latest"
        if target_doc is None:
            return None, None, f"{method_prefix}; doc_missing", 0.0, {}
    test, method, _score = find_test_in_doc(
        con, target_doc, ref["section_nr"], ref["occurrence"], ref["test_name"])
    if test is None:
        latest = latest_doc_id(con, ref["doc_number"])
        if latest and latest != target_doc:
            test2, method2, _ = find_test_in_doc(
                con, latest, ref["section_nr"], ref["occurrence"], ref["test_name"])
            if test2 is not None:
                target_doc, test, method = latest, test2, f"{method2}; fallback_latest"
    if test is None:
        return target_doc, None, f"{method_prefix}; {method}", 0.0, {}
    field_ratios = {}
    for fname, fdata in ref["fields"].items():
        db_val = normalise_for_compare(test.get(fname, ""))
        base_val = normalise_for_compare(fdata["baseline"])
        if db_val and base_val:
            field_ratios[fname] = difflib.SequenceMatcher(None, db_val, base_val).ratio()
    ratio = sum(field_ratios.values()) / len(field_ratios) if field_ratios else 0.0
    return target_doc, test["test_id"], f"{method_prefix}; {method}", ratio, field_ratios


def ensure_ais_schema(con):
    con.executescript(AIS_SCHEMA)
    cols = [r[1] for r in con.execute("PRAGMA table_info(ais_refinement_span)")]
    if "token_start" not in cols:
        con.execute("ALTER TABLE ais_refinement_span ADD COLUMN token_start INTEGER")
    cols = [r[1] for r in con.execute("PRAGMA table_info(ais_refinement_link)")]
    if "field_ratios" not in cols:
        con.execute("ALTER TABLE ais_refinement_link ADD COLUMN field_ratios TEXT")
    con.commit()


def store_refinements(con, ais_version, ais_date, source_file, sha, refinements):
    ensure_ais_schema(con)
    con.execute(
        "INSERT OR IGNORE INTO ais_doc(ais_version, ais_date, source_file, sha256) VALUES(?,?,?,?)",
        (ais_version, ais_date, source_file, sha))
    links = []
    for ref in refinements:
        con.execute(
            "INSERT OR REPLACE INTO ais_refinement VALUES(?,?,?,?,?,?,?,?,?)",
            (ais_version, sha, ref["refinement_id"], ref["doc_number"], ref["section_nr"],
             ref["occurrence"], ref["section_title"], ref["valid_as_of"], ref["test_name"]))
        con.execute(
            "DELETE FROM ais_refinement_field WHERE ais_version=? AND sha256=? AND refinement_id=?",
            (ais_version, sha, ref["refinement_id"]))
        con.execute(
            "DELETE FROM ais_refinement_span WHERE ais_version=? AND sha256=? AND refinement_id=?",
            (ais_version, sha, ref["refinement_id"]))
        for fname, fdata in ref["fields"].items():
            con.execute(
                "INSERT OR REPLACE INTO ais_refinement_field VALUES(?,?,?,?,?,?,?)",
                (ais_version, sha, ref["refinement_id"], fname,
                 fdata["baseline"], fdata["refined"], fdata["plain"]))
        counters = {}
        for sp in ref["spans"]:
            counters[sp["field"]] = counters.get(sp["field"], 0) + 1
            con.execute(
                "INSERT OR REPLACE INTO ais_refinement_span VALUES(?,?,?,?,?,?,?,?,?,?)",
                (ais_version, sha, ref["refinement_id"], sp["field"], sp["kind"], sp["text"],
                 sp["baseline_start"], sp["baseline_end"], counters[sp["field"]],
                 sp.get("token_start", 0)))
        doc_id, test_id, method, ratio, field_ratios = link_refinement(con, ref)
        con.execute(
            "INSERT OR REPLACE INTO ais_refinement_link"
            "(ais_version, sha256, refinement_id, doc_id, test_id, match_method, match_ratio, field_ratios) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (ais_version, sha, ref["refinement_id"], doc_id or "", test_id or "", method, round(ratio, 3),
             json.dumps(field_ratios, ensure_ascii=False, sort_keys=True)))
        links.append((ref["refinement_id"], doc_id, test_id, method, ratio))
    con.commit()
    return links


def ingest_ais_pdf(db_path, pdf_path, ais_version=None, ais_date=None):
    data = pathlib.Path(pdf_path).read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    version, date, refinements = parse_ais_pdf(pdf_path)
    version = ais_version or version
    date = ais_date or date
    con = sqlite3.connect(db_path)
    try:
        links = store_refinements(con, version, date, str(pdf_path), sha, refinements)
    finally:
        con.close()
    return version, date, sha, refinements, links


def main(argv=None):
    ap = argparse.ArgumentParser(description="Ingest AIS N2 refinements (PDF) into scas.db")
    ap.add_argument("pdf")
    ap.add_argument("--db", default="scas.db")
    ap.add_argument("--ais-version")
    ap.add_argument("--ais-date")
    ap.add_argument("--json", help="also write parsed refinements as JSON")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    version, date, sha, refinements, links = ingest_ais_pdf(
        args.db, args.pdf, args.ais_version, args.ais_date)
    print(f"AIS {version} ({date}) sha256={sha[:12]}… refinements={len(refinements)}")
    for rid, doc_id, test_id, method, ratio in links:
        state = "OK " if test_id else "MISS"
        print(f"[{state}] {rid}: doc={doc_id} test={test_id or '-'} via {method} baseline_ratio={ratio:.2f}")
    if args.json:
        pathlib.Path(args.json).write_text(json.dumps(
            {"ais_version": version, "ais_date": date, "sha256": sha,
             "refinements": refinements}, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
