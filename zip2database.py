#!/usr/bin/env python3
import os
import sys
import re
import zipfile
import subprocess
import pathlib
import logging

SCRIPT_PATH = pathlib.Path(__file__).parent.resolve()

def convert(filename, path=None):
    if path:
        filename = (pathlib.Path(path) / filename).resolve()

    logging.debug(f"Unzipping {filename}...")
    zipfile_name = str(filename.name)
    with zipfile.ZipFile(filename, 'r') as zip_ref:
        for fname in zip_ref.namelist():
            if re.match(r"^\d{5}", fname) or re.match(r"^\d{2}.\d{3}", fname):
                filename = fname
                zip_ref.extract(fname)
            else:
                logging.warning(f"Invalid file [{fname}] found unzipping {filename}.")
                #return
    logging.debug(f"Unzipping {filename}... Done!")

    # cleanup filenames
    filename_new = "".join(zipfile_name.split(".")[:-1])
    if isinstance(filename, str) and filename.endswith(".doc"):
        logging.debug(f"Converting {filename} to docx...")
        subprocess.call(['soffice', '--headless', '--convert-to', 'docx', filename])
        logging.debug(f"Converting {filename} to docx... Done!")

        if os.path.exists(filename):
            os.remove(filename)

    if isinstance(filename, str) and filename.endswith(".docx"):
        os.rename(filename, filename_new + ".docx")
    
    filename = filename_new

    docx_file = filename + ".docx"
    md_file = filename + ".md"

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
