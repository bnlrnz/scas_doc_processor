#!/usr/bin/env python3
"""One-shot AIS report update: download PDFs -> ingest AIS -> report.

Designed to be the single argv of a hub command job (manual trigger):

* AIS N2 PDF is always re-downloaded from BSI (replaced only when the
  download succeeds and looks like a PDF; the SHA-256 is printed).
* The Verzeichnisse PDF is a *snapshot*: it defines the "old approved"
  baseline for the current review cycle and is only downloaded when
  missing, or when --refresh-verzeichnisse is given (after a review
  cycle closed and a new Verzeichnisse was published).
* Then nesas_report is run against --db with --ais-pdf (which ingests
  AIS N2 into the DB) and writes latest.md/latest.json under --out-dir.
  Specs without DB ingestion are checked against the 3GPP archive (TS/TR)
  or ETSI deliver (NFV-SEC) for their latest published version (disable
  with --no-check-latest).
"""

import argparse
import hashlib
import json
import pathlib
import shutil
import sys
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).parent.resolve()))
import nesas_report  # noqa: E402

# BSI SharedDocs serves an HTML landing page for the bare URL; only
# ?__blob=publicationFile triggers the direct file download. The v=
# version parameter is optional and omitted so newer publications win.
AIS_URL = (
    "https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Zertifizierung/"
    "NESAS-CCS-GI/Anwendungshinweise_Interpretationen/2-AIS_N2.pdf"
    "?__blob=publicationFile"
)
VERZ_URL = (
    "https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Zertifizierung/"
    "Verzeichnisse_Nachschlagewerk.pdf?__blob=publicationFile"
)


def _sha256(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def _fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (ais_report_update)"})
    with urllib.request.urlopen(req, timeout=120) as resp:  # noqa: S310 (fixed BSI urls / file:// in tests)
        return resp.read()


def _blob_variant(url):
    sep = "&" if "?" in url else "?"
    return f"{url}{sep}__blob=publicationFile"


def download_pdf(url, dest):
    """Download url to dest (atomically). Returns (changed, sha256)."""
    dest = pathlib.Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".tmp")
    data = _fetch(url)
    if not data.startswith(b"%PDF-") and "__blob" not in url:
        # BSI SharedDocs answers the bare URL with an HTML landing page.
        retry = _blob_variant(url)
        print(f"download from {url} is not a PDF; retrying with blob URL {retry}")
        url, data = retry, _fetch(retry)
    if not data.startswith(b"%PDF-") or len(data) < 10_000:
        raise RuntimeError(f"download from {url} does not look like a PDF ({len(data)} bytes)")
    tmp.write_bytes(data)
    changed = not dest.exists() or _sha256(tmp) != _sha256(dest)
    if changed:
        shutil.move(str(tmp), str(dest))
    else:
        tmp.unlink()
    return changed, _sha256(dest)


def ensure_pdf(url, dest, refresh, label):
    dest = pathlib.Path(dest)
    if dest.exists() and not refresh:
        print(f"{label}: keeping existing snapshot {dest} (sha256={_sha256(dest)[:12]})")
        return dest
    try:
        changed, sha = download_pdf(url, dest)
        print(f"{label}: downloaded {url} -> {dest} changed={changed} sha256={sha[:12]}")
    except Exception as exc:  # noqa: BLE001
        if dest.exists():
            print(f"{label}: download failed ({exc}); keeping existing {dest}", file=sys.stderr)
        else:
            raise RuntimeError(f"{label}: download failed and no existing file at {dest}: {exc}") from exc
    return dest


def main(argv=None):
    ap = argparse.ArgumentParser(description="Download AIS/Verzeichnisse PDFs and regenerate the NESAS report")
    ap.add_argument("--db", default="scas.db")
    ap.add_argument("--ais-dir", default="state/ais", help="where AIS_N2.pdf / Verzeichnisse.pdf live")
    ap.add_argument("--out-dir", default="state/reports", help="where latest.md/latest.json are written")
    ap.add_argument("--ais-url", default=AIS_URL)
    ap.add_argument("--verz-url", default=VERZ_URL)
    ap.add_argument("--refresh-verzeichnisse", action="store_true",
                    help="re-download Verzeichnisse (start a new review cycle)")
    ap.add_argument("--download", action=argparse.BooleanOptionalAction, default=True,
                    help="download PDFs first (default; --no-download uses existing files only)")
    ap.add_argument("--check-latest", action=argparse.BooleanOptionalAction, default=True,
                    help="check the 3GPP archive / ETSI deliver for the latest published version of specs not ingested into scas.db (default: on)")
    args = ap.parse_args(argv)

    ais_dir = pathlib.Path(args.ais_dir)
    ais_pdf = ais_dir / "AIS_N2.pdf"
    verz_pdf = ais_dir / "Verzeichnisse.pdf"

    if args.download:
        ensure_pdf(args.ais_url, ais_pdf, refresh=True, label="AIS N2")
        ensure_pdf(args.verz_url, verz_pdf, refresh=args.refresh_verzeichnisse, label="Verzeichnisse")
    else:
        for p in (ais_pdf, verz_pdf):
            if not p.exists():
                raise RuntimeError(f"missing {p} (and --no-download given)")

    out_dir = pathlib.Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    md, data = nesas_report.build_report_full(
        args.db, str(verz_pdf), ais_pdf=str(ais_pdf),
        latest_version_lookup=(nesas_report.fetch_latest_published_version
                               if args.check_latest else None))
    # build_report_full signature returns (markdown, data); ais_pdf kwarg handled there
    md_path = out_dir / "latest.md"
    json_path = out_dir / "latest.json"
    md_path.write_text(md, encoding="utf-8")
    json_path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    verdicts = {}
    for r in data.get("refinements", []):
        verdicts[r["verdict"]] = verdicts.get(r["verdict"], 0) + 1
    print(f"report: {md_path} + {json_path}")
    print(f"AIS {data['inputs'].get('ais_version')} refinements={len(data.get('refinements', []))} verdicts={verdicts}")
    print(f"warnings={len(data.get('warnings', []))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
