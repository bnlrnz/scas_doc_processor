import json
import sqlite3
import zipfile
from xml.sax.saxutils import escape as xml_escape

import pytest

pymupdf = pytest.importorskip("pymupdf")

import ais_extractor as ais  # noqa: E402
import nesas_report as report  # noqa: E402


def _mark(page, phrase, kind):
    rects = page.search_for(phrase)
    assert rects, phrase
    r = rects[0]
    if kind == "strike":
        y = (r.y0 + r.y1) / 2
    else:
        y = r.y1 - 1.5
    page.draw_rect(pymupdf.Rect(r.x0, y - 0.3, r.x1, y + 0.3), fill=(0, 0, 0))


def make_ais_pdf(path):
    doc = pymupdf.open()
    page = doc.new_page()
    page.insert_text((72, 72), "AIS-N2 Version 9.9 vom 01.01.2030", fontsize=11)
    y = 120

    def line(text):
        nonlocal y
        page.insert_text((72, y), text, fontsize=11)
        y += 22
        return y - 22

    line("2.3 SCAS refinements")
    line("2.3.1 TS 33.999 (Fictional)")
    line("2.3.1.1 Refinement ID R_33.999_4.2.9.1")
    line("Section 4.2.9.1 Fancy things")
    line("Valid as of SCAS version: 19.1.0")
    line("Test case:")
    line("NOTE: the original applicability note.")
    _mark(page, "original applicability note", "strike")
    line("NOTE: the refined applicability note.")
    _mark(page, "refined applicability note", "underline")
    line("Test Name: TC_FANCY")
    line("Purpose:")
    line("Verify the old thing works and the extra thing helps.")
    _mark(page, "old thing", "strike")
    _mark(page, "extra thing helps", "underline")
    line("Pre-Conditions:")
    line("None.")
    line("Execution Steps:")
    line("1) Do the step.")
    line("Expected Results:")
    line("It works.")
    line("Expected format of evidence:")
    line("Screenshot.")
    line("2.3.1.2 Refinement ID R_33.999_4.2.9.2")
    line("Section 4.2.9.2 Other things")
    line("Valid as of SCAS version: 19.1.0")
    line("Test Name: TC_OTHER")
    line("Purpose:")
    line("Verify the other old thing.")
    _mark(page, "other old thing", "strike")
    line("Execution Steps:")
    line("1) Do other step.")
    line("2.4 Definitionen des Evaluierungsprozesses")
    doc.save(path)
    return path


SCHEMA = """
CREATE TABLE doc(doc_id PRIMARY KEY, doc_number, nf_name, release, mid_v, min_v, UNIQUE(doc_id));
CREATE TABLE test(test_id PRIMARY KEY, section_nr, section_title, threat_refs, test_name,
    req_name, req_ref, req_desc, purpose, pre_conditions, exec_steps, exp_results, evidence_form,
    UNIQUE(test_id));
CREATE TABLE test_to_doc(doc_id, test_id, UNIQUE(doc_id, test_id));
"""


def add_doc(con, doc_id, doc_number, release, mid, mini):
    con.execute("INSERT INTO doc VALUES(?,?,?,?,?,?)", (doc_id, doc_number, "FancyNF", release, mid, mini))


def add_test(con, test_id, doc_id, section_nr, test_name, purpose):
    con.execute(
        "INSERT INTO test VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (test_id, section_nr, "Title", "", test_name, "Req", "TS 33.999", "desc",
         purpose, "None.", "Do it.", "Works.", "Shot."))
    con.execute("INSERT INTO test_to_doc VALUES(?,?)", (doc_id, test_id))


@pytest.fixture()
def ais_pdf(tmp_path):
    return make_ais_pdf(tmp_path / "ais.pdf")


def test_parse_ais_pdf(ais_pdf):
    version, date, refinements = ais.parse_ais_pdf(ais_pdf)
    assert version == "9.9"
    assert date == "01.01.2030"
    assert [r["refinement_id"] for r in refinements] == [
        "R_33.999_4.2.9.1", "R_33.999_4.2.9.2"]
    first = refinements[0]
    assert first["doc_number"] == "33.999"
    assert first["section_nr"] == "4.2.9.1"
    assert first["valid_as_of"] == "19.1.0"
    assert first["test_name"] == "TC_FANCY"
    # baseline drops underlined, refined drops struck
    assert "extra thing helps" not in first["fields"]["purpose"]["baseline"]
    assert "old thing" in first["fields"]["purpose"]["baseline"]
    assert "extra thing helps" in first["fields"]["purpose"]["refined"]
    assert "old thing" not in first["fields"]["purpose"]["refined"]
    kinds = {(s["field"], s["kind"]) for s in first["spans"]}
    assert ("purpose", "strike") in kinds
    assert ("purpose", "underline") in kinds
    assert ("preamble", "strike") in kinds
    assert ("preamble", "underline") in kinds
    # First refinement is complete; the second ends after Execution Steps.
    assert first["truncated"] is False
    assert refinements[1]["truncated"] is True


@pytest.fixture()
def db(tmp_path, ais_pdf):
    db_path = tmp_path / "scas.db"
    con = sqlite3.connect(db_path)
    con.executescript(SCHEMA)
    add_doc(con, "33999-j10", "33999", 19, "1", "0")  # old approved 19.1.0
    add_doc(con, "33999-j20", "33999", 19, "2", "0")  # latest in DB 19.2.0
    # TC_FANCY: new baseline adopts the underlined replacement -> covered_identical
    add_test(con, "t-old-fancy", "33999-j10", "4.2.9.1", "TC_FANCY",
             "Verify the old thing works and the")
    add_test(con, "t-new-fancy", "33999-j20", "4.2.9.1", "TC_FANCY",
             "NOTE: the refined applicability note. Verify the extra thing helps.")
    # TC_OTHER: unchanged -> still_open
    add_test(con, "t-old-other", "33999-j10", "4.2.9.2", "TC_OTHER", "Verify the other old thing.")
    add_test(con, "t-new-other", "33999-j20", "4.2.9.2", "TC_OTHER", "Verify the other old thing.")
    con.commit()
    con.close()
    ais.ingest_ais_pdf(db_path, ais_pdf)
    return db_path


def test_ingest_and_link(db):
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    rows = con.execute(
        "SELECT refinement_id, doc_id, test_id FROM ais_refinement_link ORDER BY refinement_id").fetchall()
    con.close()
    assert rows[0][1] == "33999-j10"
    assert rows[0][2] == "t-old-fancy"


def test_field_ratios_stored_after_ingest(db):
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    rows = con.execute(
        "SELECT refinement_id, match_ratio, field_ratios FROM ais_refinement_link "
        "ORDER BY refinement_id").fetchall()
    con.close()
    assert [r[0] for r in rows] == ["R_33.999_4.2.9.1", "R_33.999_4.2.9.2"]
    for _rid, ratio, field_ratios_json in rows:
        field_ratios = json.loads(field_ratios_json)
        assert isinstance(field_ratios, dict) and field_ratios
        assert all(isinstance(v, float) for v in field_ratios.values())
        # match_ratio is the mean over present, non-empty fields only.
        assert sum(field_ratios.values()) / len(field_ratios) == pytest.approx(ratio, abs=0.001)
    truncated_ratios = json.loads(rows[1][2])
    # Missing trailing fields are excluded (truncated refinement rule).
    assert set(truncated_ratios) == {"test_name", "purpose", "exec_steps"}
    assert "exp_results" not in truncated_ratios
    assert "evidence_form" not in truncated_ratios


def test_ensure_schema_migrates_field_ratios():
    con = sqlite3.connect(":memory:")
    con.execute(
        "CREATE TABLE ais_refinement_link(ais_version TEXT, sha256 TEXT, refinement_id TEXT, "
        "doc_id TEXT, test_id TEXT, match_method TEXT, match_ratio REAL, "
        "PRIMARY KEY(ais_version, sha256, refinement_id))")
    ais.ensure_ais_schema(con)
    cols = [r[1] for r in con.execute("PRAGMA table_info(ais_refinement_link)")]
    con.close()
    assert "field_ratios" in cols


def test_report_verdicts(db, tmp_path):
    verz = tmp_path / "verz.csv"
    verz.write_text("spec,version\nTS 33.999,19.1.0\nTS 23.501,20.2.0\n")
    md = report.build_report(db, verz, generated_at="test", latest_version_lookup=None)
    assert "R_33.999_4.2.9.1" in md and "covered_identical" in md
    assert "R_33.999_4.2.9.2" in md and "KEEP_AS_IS" in md
    assert "still_open" not in md
    assert "TS 33.999 | 19.1.0 | 19.2.0" in md
    assert '<span class="pill warn">updated</span>' in md
    assert "1 changed" in md
    # non-SCAS version-only row present, no crash
    assert "TS 23.501" in md


def test_build_report_full_json_shape(db, tmp_path):
    verz = tmp_path / "verz.csv"
    verz.write_text("spec,version\nTS 33.999,19.1.0\nTS 23.501,20.2.0\nNFV-SEC 028,5.1.1\n")
    md, data = report.build_report_full(db, verz, generated_at="test", latest_version_lookup=None)
    assert md == report.build_report(db, verz, generated_at="test", latest_version_lookup=None)
    assert set(data) == {"generated_at", "inputs", "specs", "refinements", "non_scas", "warnings"}
    assert data["generated_at"] == "test"
    assert data["inputs"] == {
        "verz_old": str(verz), "verz_new": None,
        "new_source": "latest", "ais_version": "9.9"}
    specs = {s["key"]: s for s in data["specs"]}
    assert specs["TS 33.999"]["doc_number"] == "33.999"
    assert specs["TS 33.999"]["db_doc_number"] == "33999"
    assert specs["TS 33.999"]["status"] == "updated"
    assert specs["TS 33.999"]["changed"] == 1
    assert specs["NFV-SEC 028"]["doc_number"] is None
    assert specs["NFV-SEC 028"]["db_doc_number"] is None
    assert specs["NFV-SEC 028"]["status"] == "no DB ingestion (version only)"
    for spec in data["specs"]:
        assert set(spec) == {"key", "doc_number", "db_doc_number", "old_ver", "new_ver",
                             "old_doc", "new_doc", "status", "changed", "added", "removed",
                             "unchanged"}

    assert len(data["refinements"]) == 2
    first = data["refinements"][0]
    assert set(first) == {"refinement_id", "doc_number", "db_doc_number", "section_nr",
                          "test_name", "valid_as_of", "old_ver", "new_ver", "old_doc", "new_doc",
                          "baseline_changed", "changed_fields", "verdict", "truncated", "spans"}
    assert first["refinement_id"] == "R_33.999_4.2.9.1"
    assert first["db_doc_number"] == "33999"
    assert first["old_doc"] == "33999-j10" and first["new_doc"] == "33999-j20"
    # (Fixture's new purpose ends "helps." so token-exact matching yields
    # covered_different rather than covered_identical.)
    assert first["verdict"] == "covered_different"
    assert first["truncated"] is False
    assert first["spans"]
    for span in first["spans"]:
        assert set(span) == {"field", "kind", "text", "verdict"}
    assert data["refinements"][1]["truncated"] is True

    non_scas = {e["key"]: e for e in data["non_scas"]}
    assert set(non_scas["TS 23.501"]) == {"key", "old_ver", "new_ver", "change_history", "diff"}
    assert non_scas["TS 23.501"]["change_history"] == []
    assert non_scas["TS 23.501"]["diff"] is None
    assert any("refinement appears truncated in AIS N2 (missing Expected Results/Evidence); "
               "missing fields assumed to match the AIS baseline" in w for w in data["warnings"])
    assert any("worst field:" in w for w in data["warnings"])
    # Sidecar must be JSON-serialisable exactly as written by --json.
    assert json.loads(json.dumps(data))["refinements"][0]["refinement_id"] == "R_33.999_4.2.9.1"


def make_docx_with_change_history(path, paragraphs, rows):
    body = "".join(
        f'<w:p><w:r><w:t xml:space="preserve">{xml_escape(p)}</w:t></w:r></w:p>'
        for p in paragraphs)
    table_rows = ""
    for row in rows:
        cells = "".join(
            f"<w:tc><w:p><w:r><w:t xml:space=\"preserve\">{xml_escape(c)}</w:t></w:r></w:p></w:tc>"
            for c in row)
        table_rows += f"<w:tr>{cells}</w:tr>"
    body += f"<w:tbl>{table_rows}</w:tbl>"
    xml = ('<?xml version="1.0"?><w:document xmlns:w='
           '"http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
           f"<w:body>{body}</w:body></w:document>")
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("word/document.xml", xml)


CHANGE_HISTORY_ROWS = [
    ["Version", "Date", "Subject"],
    ["19.0.0", "2024-01-01", "Baseline subject"],
    ["19.1.0", "2024-06-01", "Middle subject"],
    ["20.0.0", "2025-01-01", "Latest subject"],
    ["20.1.0", "2025-06-01", "Future subject"],
]


def test_oneshot_change_history_range(tmp_path):
    old = tmp_path / "23501-old.docx"
    new = tmp_path / "23501-new.docx"
    make_docx_with_change_history(old, ["alpha"], CHANGE_HISTORY_ROWS)
    make_docx_with_change_history(new, ["alpha", "bravo"], CHANGE_HISTORY_ROWS)
    d = report.oneshot_text_diff(old, new, old_ver="19.0.0", new_ver="20.0.0")
    assert d["change_history"][0] == ["Version", "Date", "Subject"]
    assert [r[0] for r in d["change_history"][1:]] == ["19.1.0", "20.0.0"]


def test_change_history_rendered_in_report(db, tmp_path):
    verz_old = tmp_path / "verz-old.csv"
    verz_old.write_text("spec,version\nTS 33.999,19.1.0\nTS 23.501,19.0.0\n")
    verz_new = tmp_path / "verz-new.csv"
    verz_new.write_text("spec,version\nTS 33.999,19.2.0\nTS 23.501,20.0.0\n")
    old_dir = tmp_path / "old"
    new_dir = tmp_path / "new"
    old_dir.mkdir()
    new_dir.mkdir()
    make_docx_with_change_history(old_dir / "ts-23501-old.docx", ["alpha"], CHANGE_HISTORY_ROWS)
    make_docx_with_change_history(new_dir / "ts-23501-new.docx", ["beta"], CHANGE_HISTORY_ROWS)
    md, data = report.build_report_full(
        db, verz_old, verz_new, extra_old_dir=old_dir, extra_new_dir=new_dir,
        generated_at="test", latest_version_lookup=None)
    assert "| Version | Date | Subject |" in md
    assert "| 19.1.0 |" in md and "| 20.0.0 |" in md
    assert "Baseline subject" not in md
    entry = next(e for e in data["non_scas"] if e["key"] == "TS 23.501")
    assert [r[0] for r in entry["change_history"]] == ["Version", "19.1.0", "20.0.0"]
    assert set(entry["diff"]) == {"added_lines", "removed_lines", "identical", "diff_text"}


def test_parse_verzeichnisse_csv_and_json(tmp_path):
    csv_path = tmp_path / "v.csv"
    csv_path.write_text("spec,version\nTS 33.117,20.1.0\nNFV-SEC 028,5.1.1\n")
    assert report.load_verzeichnisse(csv_path) == {"TS 33.117": "20.1.0", "NFV-SEC 028": "5.1.1"}
    json_path = tmp_path / "v.json"
    json_path.write_text('{"TS 33.117": "20.1.0"}')
    assert report.load_verzeichnisse(json_path) == {"TS 33.117": "20.1.0"}


def _pad_pdf(path, pages=60):
    doc = pymupdf.open(path)
    for i in range(pages):
        page = doc.new_page()
        page.insert_text((72, 72), f"filler page {i} " + ("lorem ipsum dolor sit amet " * 20), fontsize=11)
    doc.saveIncr()
    doc.close()
    assert path.stat().st_size > 10_000


def _make_verz_pdf(path, version="19.1.0"):
    doc = pymupdf.open()
    page = doc.new_page()
    page.insert_text((72, 100), "3.1.2.5.5 VB-Produkte.PD Technische Spezifikationen, SCAS-Tests", fontsize=11)
    page.insert_text((72, 140), f"TS 33.999 Fictional SCAS {version} https://www.3gpp.org/ftp/Specs/archive/33_series/33.999", fontsize=9)
    doc.save(path)
    _pad_pdf(path)
    return path


def test_ais_report_update_download_and_snapshot(tmp_path):
    import ais_report_update as wrap

    src = tmp_path / "src_ais.pdf"
    ais_pdf_fixture = make_ais_pdf(src)
    _pad_pdf(ais_pdf_fixture)
    dest = tmp_path / "ais" / "AIS_N2.pdf"

    changed, sha = wrap.download_pdf(src.as_uri(), dest)
    assert changed and dest.exists()
    changed2, sha2 = wrap.download_pdf(src.as_uri(), dest)
    assert not changed2 and sha2 == sha

    # snapshot semantics: without refresh an existing file is kept even
    # if the source changed; with refresh it is replaced.
    other = _make_verz_pdf(tmp_path / "other.pdf", version="19.0.0")
    wrap.ensure_pdf(other.as_uri(), dest, refresh=False, label="test")
    assert wrap._sha256(dest) == sha
    wrap.ensure_pdf(other.as_uri(), dest, refresh=True, label="test")
    assert wrap._sha256(dest) != sha


def test_ais_report_update_no_download_end_to_end(db, tmp_path):
    import ais_report_update as wrap

    ais_dir = tmp_path / "ais"
    ais_dir.mkdir()
    make_ais_pdf(ais_dir / "AIS_N2.pdf")
    _make_verz_pdf(ais_dir / "Verzeichnisse.pdf")
    out_dir = tmp_path / "reports"
    rc = wrap.main([
        "--db", str(db), "--ais-dir", str(ais_dir), "--out-dir", str(out_dir),
        "--no-download",
    ])
    assert rc == 0
    data = json.loads((out_dir / "latest.json").read_text())
    assert data["inputs"]["ais_version"] == "9.9"
    assert {r["refinement_id"] for r in data["refinements"]} == {
        "R_33.999_4.2.9.1", "R_33.999_4.2.9.2"}
    assert (out_dir / "latest.md").exists()


def test_oneshot_docx_diff(tmp_path):
    import ais_extractor  # noqa: F401  (no-op, keeps import errors early)

    def make_docx(path, paragraphs):
        body = "".join(
            f'<w:p><w:r><w:t xml:space="preserve">{p}</w:t></w:r></w:p>' for p in paragraphs)
        xml = ('<?xml version="1.0"?><w:document xmlns:w='
               '"http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
               f"<w:body>{body}</w:body></w:document>")
        import zipfile
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("word/document.xml", xml)

    old = tmp_path / "23501-old.docx"
    new = tmp_path / "23501-new.docx"
    make_docx(old, ["alpha", "bravo"])
    make_docx(new, ["alpha", "charlie"])
    d = report.oneshot_text_diff(old, new)
    assert d["removed_lines"] == 1 and d["added_lines"] == 1
    assert not d["identical"]
