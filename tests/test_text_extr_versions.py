import sqlite3

import text_extr


def _metadata(doc_file):
    parser = text_extr.SCAS_Parser()
    parser.doc.doc_file = doc_file
    return text_extr.DatabaseBuilder(parser.doc)._doc_metadata()


def test_letter_version_metadata():
    meta = _metadata("33511-k10.md")
    assert (meta["doc_number"], meta["release"], meta["mid_v"], meta["min_v"]) == (
        "33511", 20, "1", "0")


def test_legacy_numeric_version_metadata():
    meta = _metadata("33524-100.md")
    assert (meta["doc_number"], meta["release"], meta["mid_v"], meta["min_v"]) == (
        "33524", 1, "0", "0")
    meta = _metadata("33524-020.md")
    assert (meta["doc_number"], meta["release"], meta["mid_v"], meta["min_v"]) == (
        "33524", 0, "2", "0")


def test_new_scas_nf_names():
    assert _metadata("33524-100.md")["nf_name"] == "Container"
    assert _metadata("33531-k00.md")["nf_name"] == "CAPIF"
    assert _metadata("33546-k00.md")["nf_name"] == "NR Femto"
    assert _metadata("33547-k01.md")["nf_name"] == "NR Femto SeGW"


SAMPLE_MD = """#### 4.2.2.1 Verification of something
Requirement Name: Name
Requirement Reference: Ref
Requirement Description: Desc
Threat Reference: Threat
Test case:
Test Name: TC_TEST
Purpose: Purpose
Procedure and execution steps:
Pre-Conditions: Pre
Execution Steps: Steps
Expected Results: Results
Expected format of evidence: Evidence
"""


def test_existing_doc_metadata_is_refreshed(tmp_path):
    db = tmp_path / "scas.db"
    con = sqlite3.connect(db)
    con.executescript("""
CREATE TABLE doc(doc_id PRIMARY KEY, doc_number, nf_name, release, mid_v, min_v, UNIQUE(doc_id));
CREATE TABLE test(test_id PRIMARY KEY, section_nr, section_title, threat_refs, test_name,
    req_name, req_ref, req_desc, purpose, pre_conditions, exec_steps, exp_results,
    evidence_form, UNIQUE(test_id));
CREATE TABLE test_to_doc(doc_id, test_id, UNIQUE(doc_id, test_id));
INSERT INTO doc VALUES('33524-100', '33524', '', 0, '0', '0');
""")
    con.commit()
    con.close()

    parser = text_extr.SCAS_Parser()
    parser.parse_text(SAMPLE_MD, doc_file="33524-100.md")
    text_extr.DatabaseBuilder(parser.doc, db_path=str(db)).print()

    con = sqlite3.connect(db)
    assert con.execute(
        "SELECT doc_id, doc_number, nf_name, release, mid_v, min_v FROM doc"
    ).fetchall() == [("33524-100", "33524", "Container", 1, "0", "0")]
    con.close()
