# SCAS Document Processor

Converts downloaded 3GPP SCAS archives into the SQLite database read by
[SCAS Browser](https://github.com/bnlrnz/scas_browser).

Pipeline per ZIP:

1. `zip2database.py` extracts the `.doc`/`.docx` file (renaming it to the
   archive stem if a draft ships under a temporary name, e.g. `s3i*.docx`).
2. `.doc` is converted with LibreOffice, then the document is converted to
   Markdown with `pandoc`.
3. `text_extr.py -sql` parses the Markdown and appends the document, tests and
   test-to-document links to `scas.db` in the current working directory.

The database is append-only: a document already present is skipped, so the
same ZIP directory can be processed repeatedly.

## Usage

```bash
# one archive
./zip2database.py -d 33511-h00.zip

# every ZIP in a directory
./zip2database.py -f /path/to/zips
```

`text_extr.py` also has table-export and test-stub modes:
`-ot`, `-dt`, `-aist`, `-p`. See `./text_extr.py -h`.

Requirements: Python 3.11+, `pandoc`, LibreOffice (`soffice`).

## Nix

```bash
nix build .#default
nix develop
```

The package installs the scripts under
`$out/share/scas-doc-processor/` and a `zip2database` wrapper in `$out/bin/`.
Tools that need to invoke the script directly (for example with their own
Python) should use:

```text
$out/share/scas-doc-processor/zip2database.py
```

The parser logs to `$SCAS_PROCESSOR_LOG` when set, otherwise next to the
script. Set it to a writable path when running from the Nix store.

## Database schema

```text
doc(doc_id, doc_number, nf_name, release, mid_v, min_v)
test(test_id, section_nr, section_title, threat_refs, test_name,
     req_name, req_ref, req_desc, purpose, pre_conditions,
     exec_steps, exp_results, evidence_form)
test_to_doc(doc_id, test_id)
```

`scas.db` is generated data and is not tracked in this repository.

## ETSI NFV-SEC 028-031 ingestion

`etsi_ingest.py` ingests the ETSI SCAS documents for the MANO network
product classes (GS NFV-SEC 028 generic NFV-MANO, 029 VIM, 030 VNFM,
031 NFVO) into the same `doc`/`test`/`test_to_doc` tables. ETSI deliver
publishes these only as PDF, so the script converts each PDF to the
Markdown layout `text_extr.SCAS_Parser` expects (reconstructing headings
from the embedded fonts and flattening the SCAS field labels, which use
the same keywords as the 3GPP documents) and then appends them with
`text_extr.DatabaseBuilder`.

```bash
./etsi_ingest.py --db scas.db                 # all editions of 028-031
./etsi_ingest.py --db scas.db --specs 029 031 # selected documents
./etsi_ingest.py --db scas.db --latest-only   # only the newest edition
./etsi_ingest.py --db scas.db --cache-dir pdfs  # keep downloaded PDFs
```

Document metadata uses `doc_number` `NFV-SEC-<nnn>`, `doc_id`
`NFV-SEC-<nnn>-<major>.<minor>.<patch>` and `release`/`mid_v`/`min_v`
taken from the NFV release version (e.g. NFV-SEC 029 V5.3.1 →
`NFV-SEC-029-5.3.1`, release 5.3.1). The database is append-only, so
re-running a version is a no-op. Requires `pymupdf`.

## AIS N2 refinements and baseline-update reports

`ais_extractor.py` ingests the public AIS N2 PDF (BSI NESAS refinements,
section 2.3) into additional tables in the same `scas.db`:

```text
ais_doc(ais_version, ais_date, source_file, sha256)
ais_refinement(... refinement_id, doc_number, section_nr, occurrence,
               section_title, valid_as_of, test_name)
ais_refinement_field(... field, baseline_text, refined_text, plain_text)
ais_refinement_span(... field, kind[strike|underline], text,
                    baseline_start, baseline_end, seq_no, token_start)
ais_refinement_link(... doc_id, test_id, match_method, match_ratio)
```

Per AIS N2 section 2.2.1, struck-through text is replaced by underlined
text. The extractor detects both from the thin ruling lines in the PDF
(PyMuPDF; strike ≈ line at 50% of character height, underline ≈ 90%),
and derives per field a *baseline* text (underlined removed) and a
*refined* text (struck removed). Each refinement is linked to its
baseline test at the "Valid as of SCAS version" edition (falling back to
the earliest/latest ingested edition when that edition is not in the DB,
e.g. pre-Rel17); `match_ratio` is the baseline-vs-DB text similarity and
doubles as an extraction quality check.

```bash
./ais_extractor.py AIS_N2.pdf --db scas.db        # ingest + link report
./ais_extractor.py AIS_N2.pdf --db scas.db --json ais.json
```

`nesas_report.py` generates the (English, Markdown) report used when the
approved versions in the BSI *Verzeichnisse* (chapter 3.1.2.5.5) are
about to move: old approved version → latest edition in `scas.db`
(the new Verzeichnisse is typically only released afterwards).

```bash
./nesas_report.py --db scas.db \
  --verz-old Verzeichnisse.pdf \        # pdf/csv/json accepted
  [--verz-new ...] [--new-source verzeichnisse] \
  [--ais-pdf AIS_N2.pdf] \              # ingest first if given
  [--extra-old-dir dir --extra-new-dir dir] \   # one-shot text diffs for
                                                # non-SCAS specs (23.501, ...)
  --out report.md
```

The report contains: (1) a per-spec version-change summary, (2) full
SCAS test-case diffs per updated document, (3) AIS refinement impact
(baseline changed? does the change cover the refinement:
`covered_identical` / `covered_different` / `still_open`), and
(4) optional one-shot full-text diffs for specifications that are not
ingested into `scas.db`, plus warnings (low extraction match ratios,
tests not found in the old approved edition, …).

For specifications without DB ingestion, the "new" version is looked up
without downloading content and placed in the "1. Summary: approved
version changes" table: 3GPP TS/TR (for example TS 33.501 or TS 23.501)
from the public archive
(`ftp.3gpp.org/Specs/archive/<series>_series/<spec>/`, using the same
archive filename scheme as `3gpp_spec_downloader`), and ETSI NFV-SEC
documents (028-031) from the ETSI deliver directory listing
(`www.etsi.org/deliver/etsi_gs/NFV-SEC/`). Lookup failures leave the new
version empty and add a warning; pass `--no-check-latest` to skip the
network check.

Requires `pymupdf` (provided by the nix dev shell). Tests:
`python -m pytest tests/`.

`ais_report_update.py` wraps the whole flow for the hub's manual
`ais_report` command job: it downloads AIS N2 (always) and the
Verzeichnisse PDF (only when missing, or with
`--refresh-verzeichnisse` to start a new review cycle — the snapshot
file defines the "old approved" baseline), checks the 3GPP archive / ETSI
deliver for the latest published versions of non-DB specs (disable with
`--no-check-latest`), then ingests/reports into `latest.md` + `latest.json`.
