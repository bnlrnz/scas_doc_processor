# SCAS Document Processor

Converts downloaded 3GPP SCAS archives into the SQLite database read by
[SCAS Browser](https://github.com/bnlrnz/scas_browser).

Pipeline per ZIP:

1. `zip2database.py` extracts the `.doc`/`.docx` file.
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
