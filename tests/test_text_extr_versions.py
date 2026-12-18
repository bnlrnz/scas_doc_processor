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
