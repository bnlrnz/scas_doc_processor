#!/usr/bin/env python
import os
import sys
import zipfile
import subprocess

def convert(filename):
    print(f"Unzipping {filename}...")
    with zipfile.ZipFile(filename, 'r') as zip_ref:
        zip_ref.extractall(".")
    print(f"Unzipping {filename}... Done!")

    filename = filename.replace(".zip", "")
    doc_file = filename + ".doc"

    print(f"Converting {doc_file} to docx...")
    subprocess.call(['soffice', '--headless', '--convert-to', 'docx', doc_file])
    print(f"Converting {doc_file} to docx... Done!")

    if os.path.exists(doc_file):
        os.remove(doc_file)

    docx_file = filename + ".docx"
    md_file = filename + ".md"

    print(f"Converting {docx_file} to markdown...")
    subprocess.call(['pandoc', docx_file, '--wrap=none', '-o', md_file])
    print(f"Converting {docx_file} to markdown... Done!")

    if os.path.exists(docx_file):
        os.remove(docx_file)

    print(f"Extracting python test functions...")
    subprocess.run(['./text_extr.py', '-p', md_file])
    print(f"Extracting python test functions... Done!")

    if os.path.exists(md_file):
        os.remove(md_file)


def main(argv=sys.argv):
    if len(argv) < 3:
        print("Usage:")
        print(argv[0] + " -d input.zip")
        print(argv[0] + " -f path")
        exit()

    files = []

    if len(argv) > 2 and argv[1] == "-d":
        files.append(argv[2])

    if len(argv) > 2 and argv[1] == "-f":
        for filename in os.listdir(argv[2]):
            if filename.endswith(".zip"):
                files.append(filename)

    for zip in files:
        convert(zip)

if __name__ == "__main__":
    main()
