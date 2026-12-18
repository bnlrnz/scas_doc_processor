#!/usr/bin/env python3
import os
import sys
import re
import zipfile
import subprocess
import pathlib
import logging

SCRIPT_PATH = pathlib.Path(__file__).parent.resolve()

def _is_macos_junk(name):
    """True for macOS resource forks / metadata members in a zip."""
    p = pathlib.PurePosixPath(name)
    return "__MACOSX" in p.parts or p.name.startswith("._")


def _select_document(names, output_stem):
    """Pick the 3GPP document from archive member names.

    Normally the document is named like the archive (``33516-j00.docx`` in
    ``33516-j00.zip``).  Draft uploads sometimes ship under a temporary name
    (``s3i260772.docx`` in ``33129-1-020.zip``); in that case the single
    .doc/.docx member is used and renamed to the archive stem by convert().
    """
    docs = [n for n in names
            if pathlib.PurePosixPath(n).suffix.lower() in (".doc", ".docx")]
    for n in docs:
        if pathlib.PurePosixPath(n).stem.lower() == output_stem.lower():
            return n
    for n in docs:
        base = pathlib.PurePosixPath(n).name
        if re.match(r"^\d{5}", base) or re.match(r"^\d{2}.\d{3}", base):
            return n
    if len(docs) == 1:
        return docs[0]
    return None


def convert(filename, path=None):
    filename = pathlib.Path(filename)
    if path:
        filename = (pathlib.Path(path) / filename).resolve()

    logging.debug(f"Unzipping {filename}...")
    zipfile_name = str(filename.name)
    output_stem = "".join(zipfile_name.split(".")[:-1])

    with zipfile.ZipFile(filename, 'r') as zip_ref:
        names = [n for n in zip_ref.namelist()
                 if not n.endswith('/') and not _is_macos_junk(n)]
        chosen = _select_document(names, output_stem)
        for fname in names:
            if fname != chosen:
                logging.warning(f"Invalid file [{fname}] found unzipping {filename}.")
        if chosen is None:
            logging.error(f"No .doc/.docx document found in {filename}.")
            return
        zip_ref.extract(chosen)
    logging.debug(f"Unzipping {chosen}... Done!")

    # The archive stem is the canonical document name.
    suffix = pathlib.PurePosixPath(chosen).suffix.lower()
    if chosen != output_stem + suffix:
        logging.info(f"Renaming document {chosen} -> {output_stem}{suffix}")

    if suffix == ".doc":
        logging.debug(f"Converting {chosen} to docx...")
        subprocess.call(['soffice', '--headless', '--convert-to', 'docx', chosen])
        logging.debug(f"Converting {chosen} to docx... Done!")
        if os.path.exists(chosen):
            os.remove(chosen)
        produced = str(pathlib.PurePosixPath(chosen).with_suffix(".docx"))
        if produced != output_stem + ".docx":
            os.replace(produced, output_stem + ".docx")
    elif suffix == ".docx":
        if chosen != output_stem + ".docx":
            os.replace(chosen, output_stem + ".docx")
    else:
        logging.error(f"Unsupported document suffix [{suffix}] in {filename}.")
        return

    docx_file = output_stem + ".docx"
    md_file = output_stem + ".md"

    logging.debug(f"Converting {docx_file} to markdown...")
    subprocess.call(['pandoc', docx_file, '--wrap=preserve', '-o', md_file])
    logging.debug(f"Converting {docx_file} to markdown... Done!")

    if os.path.exists(docx_file):
        os.remove(docx_file)

    logging.debug(f"Building db...")
    print(f"{SCRIPT_PATH}")
    subprocess.run([f'{SCRIPT_PATH}/text_extr.py', '-sql', md_file])
    logging.debug(f"Building db... Done!")

    if os.path.exists(md_file):
        os.remove(md_file)


def main(argv=sys.argv):
    if len(argv) < 3:
        print("Usage:")
        print(argv[0] + " -d input.zip")
        print(argv[0] + " -f path")
        exit()

    if len(argv) > 2 and argv[1] == "-d":
        convert(argv[2], None)

    if len(argv) > 2 and argv[1] == "-f":
        file_list = os.listdir(argv[2])
        file_list.sort()
        for filename in file_list:
            if isinstance(filename, str) and filename.endswith(".zip"):
                convert(filename,argv[2])

if __name__ == "__main__":
    main()
