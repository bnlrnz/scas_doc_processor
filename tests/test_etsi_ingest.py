import sqlite3

import pytest

pymupdf = pytest.importorskip("pymupdf")

import etsi_ingest as etsi  # noqa: E402
import text_extr  # noqa: E402


def _build_pdf(path):
    """A minimal ETSI NFV-SEC shaped PDF exercising the converter's paths."""
    doc = pymupdf.open()
    page = doc.new_page()
    y = 0

    def put(text, fontname="tiro", size=10.0):
        nonlocal y
        y += 20
        page.insert_text((72, y), text, fontname=fontname, fontsize=size)

    # running header/footer (Helvetica-Bold 9) -> dropped
    put("ETSI GS NFV-SEC 029 V5.3.1 (2025-08)", fontname="hebo", size=9.0)
    put("7", fontname="hebo", size=9.0)

    # clause headings (Helvetica): number and wrapped title on separate lines
    put("4", fontname="helv", size=18.0)
    put("Catalogue of security requirements and related test", fontname="helv", size=18.0)
    put("cases for VIM product", fontname="helv", size=18.0)
    put("4.1", fontname="helv", size=16.0)
    put("Introduction", fontname="helv", size=16.0)
    put("4.2.2", fontname="helv", size=14.0)
    put("Security functional requirements and related test cases", fontname="helv", size=14.0)
    put("4.2.2.1", fontname="helv", size=12.0)
    put("Verification of VM software image integrity", fontname="helv", size=12.0)

    # section fields; Requirement Name wraps across two lines
    put("Requirement Name: Verification of VM software image")
    put("integrity and authenticity")
    put("Requirement Reference: ETSI GS NFV-IFA 010 [2], clause 8.5")
    put("Requirement Description: The VIM shall verify images.")
    put("Threat Reference: ETSI GS NFV-SEC 028 [1], clause B.3.4.1")
    put("Test case:")
    put("Test Name:")          # label-only -> value on next line
    put("TC_VERIFY_IMAGE")
    put("Purpose:")
    put("To test image verification.")
    put("Procedure and execution steps:")
    put("Pre-Conditions:")
    put("A valid image is available.")
    put("Execution Steps:")
    put("1)")
    put("Execution of the verification tool.")   # must not be read as a label
    put("Expected Results:")
    put("The image is verified.")
    put("Expected format of evidence:")
    put("Screenshot.")

    # annex stops the catalogue
    put("Annex A (informative):", fontname="helv", size=16.0)
    put("Generic VIM class description", fontname="helv", size=16.0)

    doc.save(path)
    doc.close()


def test_pdf_to_markdown_and_parse(tmp_path):
    pdf = tmp_path / "sec029.pdf"
    _build_pdf(pdf)

    markdown = etsi.pdf_to_markdown(pdf.read_bytes())
    # headings are reconstructed, annex is marked for the parser's stop
    assert "#### 4.2.2.1 Verification of VM software image integrity" in markdown
    assert markdown.strip().endswith("##### Annex A (informative): Generic VIM class description")
    # flattened fields
    assert "Requirement Name: Verification of VM software image integrity and authenticity" in markdown
    assert "Test Name: TC_VERIFY_IMAGE" in markdown
    assert "Execution Steps: 1) Execution of the verification tool." in markdown

    parser = text_extr.SCAS_Parser()
    parser.parse_text(markdown, doc_file="NFV-SEC-029-5.3.1.md")
    sections = [s for s in parser.doc.section if s.testcase]
    assert len(sections) == 1
    section = sections[0]
    assert section.section_nr == "4.2.2.1"
    assert section.section_title == "Verification of VM software image integrity"
    assert section.req_name == "Verification of VM software image integrity and authenticity"
    assert section.threat_refs.strip() == "ETSI GS NFV-SEC 028 [1], clause B.3.4.1"
    tc = section.testcase[0]
    assert tc.test_name == "TC_VERIFY_IMAGE"
    assert tc.exec_steps.strip() == "1) Execution of the verification tool."
    assert tc.evidence_form.strip() == "Screenshot."


def test_database_builder_etsi_metadata(tmp_path):
    pdf = tmp_path / "sec029.pdf"
    _build_pdf(pdf)
    markdown = etsi.pdf_to_markdown(pdf.read_bytes())

    parser = text_extr.SCAS_Parser()
    parser.parse_text(markdown, doc_file="NFV-SEC-029-5.3.1.md")
    db = tmp_path / "scas.db"
    text_extr.DatabaseBuilder(parser.doc, doc_meta=etsi.doc_metadata("029", "5.3.1"), db_path=str(db)).print()

    con = sqlite3.connect(db)
    assert con.execute("SELECT doc_id, doc_number, nf_name, release, mid_v, min_v FROM doc").fetchall() == [
        ("NFV-SEC-029-5.3.1", "NFV-SEC-029", "VIM", 5, 3, 1),
    ]
    row = con.execute(
        "SELECT test_name, section_nr, purpose FROM test").fetchone()
    assert row == ("TC_VERIFY_IMAGE", "4.2.2.1", "To test image verification.")
    row = con.execute(
        "SELECT req_name, threat_refs, exec_steps, evidence_form FROM test").fetchone()
    assert row == (
        "Verification of VM software image integrity and authenticity",
        "ETSI GS NFV-SEC 028 [1], clause B.3.4.1",
        "1) Execution of the verification tool.",
        "Screenshot.",
    )
    assert con.execute("SELECT count(*) FROM test_to_doc").fetchone()[0] == 1
    con.close()


def test_database_builder_skips_existing_doc(tmp_path):
    pdf = tmp_path / "sec029.pdf"
    _build_pdf(pdf)
    markdown = etsi.pdf_to_markdown(pdf.read_bytes())
    db = tmp_path / "scas.db"

    for _ in range(2):
        parser = text_extr.SCAS_Parser()
        parser.parse_text(markdown, doc_file="NFV-SEC-029-5.3.1.md")
        text_extr.DatabaseBuilder(parser.doc, doc_meta=etsi.doc_metadata("029", "5.3.1"), db_path=str(db)).print()

    con = sqlite3.connect(db)
    assert con.execute("SELECT count(*) FROM doc").fetchone()[0] == 1
    assert con.execute("SELECT count(*) FROM test").fetchone()[0] == 1
    con.close()


def test_doc_metadata():
    assert etsi.doc_metadata("028", "5.1.1") == {
        "doc_number": "NFV-SEC-028",
        "doc_id": "NFV-SEC-028-5.1.1",
        "nf_name": "Generic NFV-MANO",
        "version": "5.1.1",
    }


def test_parse_version_dir():
    assert etsi.parse_version_dir("05.01.01_60") == "5.1.1"
    assert etsi.parse_version_dir("/deliver/.../028/04.05.01_60/") == "4.5.1"
    assert etsi.parse_version_dir("001_099") is None


def test_list_versions_and_files():
    listing = """
    <A HREF="/deliver/etsi_gs/NFV-SEC/001_099/028/04.05.01_60/">04.05.01_60</A>
    <A HREF="/deliver/etsi_gs/NFV-SEC/001_099/028/05.01.01_60/">05.01.01_60</A>
    """
    assert etsi.list_versions("028", fetch=lambda url: listing) == [
        ("04.05.01_60", "4.5.1"),
        ("05.01.01_60", "5.1.1"),
    ]

    files = '<A HREF="/deliver/.../028/05.01.01_60/gs_nfv-sec028v050101p.pdf">x</A>'
    assert etsi.list_pdf_files("028", "05.01.01_60", fetch=lambda url: files) == [
        "gs_nfv-sec028v050101p.pdf"
    ]
