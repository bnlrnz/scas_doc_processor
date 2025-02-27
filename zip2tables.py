#!/usr/bin/env python
import sys
import zipfile
import subprocess

if len(sys.argv) < 2:
	print("Pass 33.XXX document zip as argument")
	exit()

filename = sys.argv[1]

print(f"Unzipping {filename}...")
with zipfile.ZipFile(filename, 'r') as zip_ref:
	zip_ref.extractall(".")
print(f"Unzipping {filename}... Done!")

filename = filename.replace(".zip", "")
doc_file = filename + ".doc"

print(f"Converting {doc_file} to docx...")
subprocess.call(['soffice', '--headless', '--convert-to', 'docx', doc_file])
print(f"Converting {doc_file} to docx... Done!")

docx_file = filename + ".docx"
md_file = filename + ".md"

print(f"Converting {docx_file} to markdown...")
subprocess.call(['pandoc', '-s', docx_file, '--wrap=none', '--reference-links', '-o', md_file])
print(f"Converting {docx_file} to markdown... Done!")

md_overview_file = filename + "_overview.md"
md_detail_file = filename + "_detail.md"

print(f"Extracting overview table...")
with open(md_overview_file, 'wb') as fout:
	subprocess.run(['./text_extr.py', '-ot', md_file], stdout=fout)
print(f"Extracting overview table... Done!")

print(f"Extracting detail table...")
with open(md_detail_file, 'wb') as fout:
	subprocess.run(['./text_extr.py', '-dt', md_file], stdout=fout)
print(f"Extracting detail table... Done!")
