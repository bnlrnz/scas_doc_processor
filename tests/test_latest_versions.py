import ftplib
import sqlite3

import pytest

import nesas_report as report


SCHEMA = """
CREATE TABLE doc(doc_id PRIMARY KEY, doc_number, nf_name, release, mid_v, min_v, UNIQUE(doc_id));
CREATE TABLE test(test_id PRIMARY KEY, section_nr, section_title, threat_refs, test_name,
    req_name, req_ref, req_desc, purpose, pre_conditions, exec_steps, exp_results, evidence_form,
    UNIQUE(test_id));
CREATE TABLE test_to_doc(doc_id, test_id, UNIQUE(doc_id, test_id));
"""


def make_empty_db(path):
    con = sqlite3.connect(path)
    con.executescript(SCHEMA)
    con.commit()
    con.close()
    return path


def test_parse_archive_version():
    assert report.parse_archive_version("33501-k30.zip") == (20, 3, 0)
    assert report.parse_archive_version("33117-j20.zip") == (19, 2, 0)
    assert report.parse_archive_version("/Specs/archive/33_series/33.501/33501-k30.zip") == (20, 3, 0)
    assert report.parse_archive_version("33129-1-020.zip") == (0, 2, 0)
    # malformed aliases present on the server must not win
    assert report.parse_archive_version("33501-fk0.zip") is None
    assert report.parse_archive_version("README.txt") is None


def test_latest_version_from_filenames_picks_highest_release():
    names = [
        "33501-j70.zip",
        "33501-k20.zip",
        "33501-k30.zip",
        "33501-fk0.zip",
        "README.txt",
    ]
    assert report.latest_version_from_filenames(names) == "20.3.0"
    assert report.latest_version_from_filenames(["README.txt"]) is None


def test_parse_etsi_version_dir_and_listing():
    assert report.parse_etsi_version_dir("05.01.01_60") == (5, 1, 1)
    assert report.parse_etsi_version_dir("/deliver/etsi_gs/NFV-SEC/001_099/028/04.05.01_60/") == (4, 5, 1)
    assert report.parse_etsi_version_dir("001_099") is None
    listing = """
    <A HREF="/deliver/etsi_gs/NFV-SEC/001_099/">[To Parent Directory]</A>
    <A HREF="/deliver/etsi_gs/NFV-SEC/001_099/028/04.05.01_60/">04.05.01_60</A>
    <A HREF="/deliver/etsi_gs/NFV-SEC/001_099/028/05.01.01_60/">05.01.01_60</A>
    """
    assert report.latest_etsi_version_from_listing(listing) == "5.1.1"


def test_fetch_latest_etsi_version_lists_deliver_directory(monkeypatch):
    calls = {}

    def fake_fetch(url, timeout):
        calls["url"] = url
        return (
            '<A HREF="/deliver/etsi_gs/NFV-SEC/001_099/028/04.05.01_60/">04.05.01_60</A>'
            '<A HREF="/deliver/etsi_gs/NFV-SEC/001_099/028/05.01.01_60/">05.01.01_60</A>'
        )

    monkeypatch.setattr(report, "_fetch_text", fake_fetch)
    assert report.fetch_latest_etsi_version("NFV-SEC 028", retries=1) == "5.1.1"
    assert calls["url"] == "https://www.etsi.org/deliver/etsi_gs/NFV-SEC/001_099/028/"


def test_fetch_latest_etsi_version_404_is_none(monkeypatch):
    import urllib.error

    def fake_fetch(url, timeout):
        raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)

    monkeypatch.setattr(report, "_fetch_text", fake_fetch)
    assert report.fetch_latest_etsi_version("NFV-SEC 099", retries=1) is None


def test_fetch_latest_published_version_dispatches_nfv_sec(monkeypatch):
    seen = []
    monkeypatch.setattr(report, "fetch_latest_etsi_version",
                        lambda spec, **kwargs: seen.append(spec) or "5.1.1")
    assert report.fetch_latest_published_version("NFV-SEC 031") == "5.1.1"
    assert seen == ["NFV-SEC 031"]


def test_fetch_latest_published_version_lists_archive_directory(monkeypatch):
    calls = {}

    class FakeFTP:
        def connect(self, host, timeout):
            calls["host"] = host
            calls["timeout"] = timeout

        def login(self):
            calls["login"] = True

        def cwd(self, path):
            calls["cwd"] = path

        def nlst(self):
            return ["33501-j70.zip", "33501-k30.zip", "33501-fk0.zip"]

        def quit(self):
            calls["quit"] = True

    def fake_connect(host, timeout):
        ftp = FakeFTP()
        ftp.connect(host, timeout)
        ftp.login()
        return ftp

    monkeypatch.setattr(report, "_connect_archive_ftp", fake_connect)
    version = report.fetch_latest_published_version("33.501", retries=1)
    assert version == "20.3.0"
    assert calls["cwd"] == "/Specs/archive/33_series/33.501"
    assert calls["quit"] is True


def test_fetch_latest_published_version_missing_directory_is_none(monkeypatch):
    calls = {"n": 0}

    class FakeFTP:
        def cwd(self, path):
            raise ftplib.error_perm("550 The system cannot find the file specified.")

        def quit(self):
            pass

    def fake_connect(host, timeout):
        calls["n"] += 1
        return FakeFTP()

    monkeypatch.setattr(report, "_connect_archive_ftp", fake_connect)
    assert report.fetch_latest_published_version("33.999", retries=3, delay=0) is None
    assert calls["n"] == 1


def test_fetch_latest_published_version_retries_transient_errors(monkeypatch):
    calls = {"n": 0}

    class FakeFTP:
        def __init__(self):
            self.names = ["33501-k30.zip"]

        def cwd(self, path):
            pass

        def nlst(self):
            calls["n"] += 1
            if calls["n"] < 3:
                raise OSError("connection reset")
            return self.names

        def quit(self):
            pass

    monkeypatch.setattr(report, "_connect_archive_ftp", lambda host, timeout: FakeFTP())
    assert report.fetch_latest_published_version("33.501", retries=3, delay=0) == "20.3.0"
    assert calls["n"] == 3


def test_fetch_latest_published_version_raises_after_retries(monkeypatch):
    class FakeFTP:
        def cwd(self, path):
            raise OSError("connection reset")

        def quit(self):
            pass

    monkeypatch.setattr(report, "_connect_archive_ftp", lambda host, timeout: FakeFTP())
    with pytest.raises(RuntimeError, match="33.501"):
        report.fetch_latest_published_version("33.501", retries=2, delay=0)


def test_report_fills_new_version_for_non_db_specs(tmp_path):
    db = make_empty_db(tmp_path / "scas.db")
    verz = tmp_path / "verz.csv"
    verz.write_text(
        "spec,version\nTS 33.501,20.2.0\nTS 23.501,19.0.0\n"
        "NFV-SEC 028,5.0.1\nNFV-SEC 029,5.2.1\nNFV-SEC 030,5.2.1\nNFV-SEC 031,5.2.1\n"
    )
    looked_up = []

    def lookup(spec):
        looked_up.append(spec)
        return {
            "33.501": "20.3.0", "23.501": "20.3.0",
            "NFV-SEC 028": "5.1.1", "NFV-SEC 029": "5.3.1",
            "NFV-SEC 030": "5.3.1", "NFV-SEC 031": "5.2.1",
        }.get(spec)

    md, data = report.build_report_full(
        db, verz, generated_at="test", latest_version_lookup=lookup)
    assert "| TS 33.501 | 20.2.0 | 20.3.0 | no DB ingestion (version only) |" in md
    assert "| TS 23.501 | 19.0.0 | 20.3.0 | no DB ingestion (version only) |" in md
    assert "| NFV-SEC 028 | 5.0.1 | 5.1.1 | no DB ingestion (version only) |" in md
    assert "| NFV-SEC 029 | 5.2.1 | 5.3.1 | no DB ingestion (version only) |" in md
    assert "| NFV-SEC 030 | 5.2.1 | 5.3.1 | no DB ingestion (version only) |" in md
    assert "| NFV-SEC 031 | 5.2.1 | 5.2.1 | no DB ingestion (version only) |" in md
    assert "### TS 33.501: 20.2.0 → 20.3.0" in md
    assert "### TS 23.501: 19.0.0 → 20.3.0" in md
    assert "### NFV-SEC 028: 5.0.1 → 5.1.1" in md
    specs = {s["key"]: s for s in data["specs"]}
    assert specs["TS 33.501"]["new_ver"] == "20.3.0"
    assert specs["TS 33.501"]["old_doc"] is None
    assert specs["TS 33.501"]["new_doc"] is None
    assert specs["TS 33.501"]["status"] == "no DB ingestion (version only)"
    assert specs["NFV-SEC 028"]["new_ver"] == "5.1.1"
    assert specs["NFV-SEC 028"]["doc_number"] is None
    assert specs["NFV-SEC 028"]["status"] == "no DB ingestion (version only)"
    assert looked_up == ["33.501", "23.501", "NFV-SEC 028", "NFV-SEC 029",
                         "NFV-SEC 030", "NFV-SEC 031"]
    assert not any("not in DB" in w for w in data["warnings"])


def test_report_checks_only_specs_without_db_ingestion(tmp_path):
    db_path = tmp_path / "scas.db"
    con = sqlite3.connect(db_path)
    con.executescript(SCHEMA)
    con.execute("INSERT INTO doc VALUES(?,?,?,?,?,?)",
                ("33501-k20", "33501", "AMF", 20, 2, 0))
    con.commit()
    con.close()
    verz = tmp_path / "verz.csv"
    verz.write_text("spec,version\nTS 33.501,20.2.0\nTS 23.501,20.2.0\n")
    looked_up = []

    def lookup(doc_number):
        looked_up.append(doc_number)
        return "20.3.0"

    md, data = report.build_report_full(
        db_path, verz, generated_at="test", latest_version_lookup=lookup)
    specs = {s["key"]: s for s in data["specs"]}
    # DB-backed spec keeps the DB edition (unchanged), no archive lookup.
    assert specs["TS 33.501"]["new_ver"] == "20.2.0"
    assert specs["TS 33.501"]["status"] == "unchanged"
    # Non-DB spec gets the archive latest.
    assert specs["TS 23.501"]["new_ver"] == "20.3.0"
    assert specs["TS 23.501"]["old_doc"] is None
    assert specs["TS 23.501"]["new_doc"] is None
    assert looked_up == ["23.501"]


def test_report_lookup_failure_keeps_old_fallback_and_warns(tmp_path):
    db = make_empty_db(tmp_path / "scas.db")
    verz = tmp_path / "verz.csv"
    verz.write_text("spec,version\nTS 33.501,20.2.0\n")

    def fail(doc_number):
        raise RuntimeError("ftp unreachable")

    md, data = report.build_report_full(
        db, verz, generated_at="test", latest_version_lookup=fail)
    assert "| TS 33.501 | 20.2.0 | - |" in md
    assert any("33.501: latest published version lookup failed: ftp unreachable" in w
               for w in data["warnings"])
    assert "| TS 33.501 | 20.2.0 | 20.3.0 |" not in md


def test_report_lookup_disabled_and_verzeichnisse_source_skip_archive(tmp_path):
    db = make_empty_db(tmp_path / "scas.db")
    verz_old = tmp_path / "verz-old.csv"
    verz_old.write_text("spec,version\nTS 33.501,20.2.0\n")
    verz_new = tmp_path / "verz-new.csv"
    verz_new.write_text("spec,version\nTS 33.501,20.3.0\n")

    calls = []
    md, data = report.build_report_full(
        db, verz_old, verz_new, new_source="verzeichnisse",
        generated_at="test", latest_version_lookup=lambda dn: calls.append(dn) or "20.9.0")
    assert calls == []
    specs = {s["key"]: s for s in data["specs"]}
    assert specs["TS 33.501"]["new_ver"] == "20.3.0"

    md, data = report.build_report_full(
        db, verz_old, generated_at="test", latest_version_lookup=None)
    specs = {s["key"]: s for s in data["specs"]}
    assert specs["TS 33.501"]["new_ver"] == ""
    assert "| TS 33.501 | 20.2.0 | - |" in md
