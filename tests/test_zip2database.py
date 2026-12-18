import pathlib
import zipfile

import zip2database as z2d


def test_select_document_ignores_macos_resource_forks():
    names = [
        "S3-262713/S3-262713-rm-draft TS 33.531 1.2.0.docx",
        "__MACOSX/S3-262713/._S3-262713-rm-draft TS 33.531 1.2.0.docx",
    ]
    filtered = [n for n in names if not z2d._is_macos_junk(n)]
    assert z2d._select_document(filtered, "33531-120") == names[0]


def test_convert_renames_mismatched_document_to_archive_stem(tmp_path, monkeypatch):
    zpath = tmp_path / "33129-1-020.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("s3i260772.docx", b"dummy")
        zf.writestr("__MACOSX/._s3i260772.docx", b"junk")

    calls = []
    ran = []

    def fake_call(args, *a, **k):
        calls.append(list(args))
        if args and args[0] == "pandoc":
            out = args[args.index("-o") + 1]
            pathlib.Path(out).write_text("# dummy")
        return 0

    def fake_run(args, *a, **k):
        ran.append(list(args))
        return 0

    monkeypatch.setattr(z2d.subprocess, "call", fake_call)
    monkeypatch.setattr(z2d.subprocess, "run", fake_run)
    monkeypatch.chdir(tmp_path)

    z2d.convert("33129-1-020.zip")

    assert calls[0][1] == "33129-1-020.docx"
    assert ran[0][1:3] == ["-sql", "33129-1-020.md"]
