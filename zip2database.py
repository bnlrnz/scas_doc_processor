#!/usr/bin/python3
import os
import sys
import zipfile
import subprocess


def convert(filename):
    print(f"Unzipping {filename}...")
    with zipfile.ZipFile(filename, 'r') as zip_ref:
        zip_ref.extractall(".")
    print(f"Unzipping {filename}... Done!")

    filename = zip_ref.namelist()[0]

    if filename.endswith(".doc"):
        print(f"Converting {filename} to docx...")
        subprocess.call(['soffice', '--headless', '--convert-to', 'docx', filename])
        print(f"Converting {filename} to docx... Done!")

        if os.path.exists(filename):
            os.remove(filename)

    filename = zip_ref.namelist()[0].replace(".docx", "").replace(".doc", "")

    docx_file = filename + ".docx"
    md_file = filename + ".md"

    print(f"Converting {docx_file} to markdown...")
    subprocess.call(['pandoc', docx_file, '-o', md_file])
    print(f"Converting {docx_file} to markdown... Done!")

    # TODO: insert title in markdown and parse afterwards
    # doc._body._body.xpath('//w:t')[16].text
    # doc.core_properties.subject
    
    if os.path.exists(docx_file):
        os.remove(docx_file)

    print(f"Building db...")
    subprocess.run(['./text_extr.py', '-sql', md_file])
    print(f"Building db... Done!")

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
