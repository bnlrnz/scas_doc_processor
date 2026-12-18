#!/usr/bin/env python3

import argparse
import copy
import hashlib
import logging
import os
import pathlib
import re
import sqlite3
import sys
import string
from collections import OrderedDict, namedtuple
from enum import Enum
from textwrap import fill

SCRIPT_PATH = pathlib.Path(__file__).parent.resolve()

logging.basicConfig(filename=os.environ.get("SCAS_PROCESSOR_LOG", f'{SCRIPT_PATH}/update.log'), level=logging.DEBUG, format='%(asctime)s [%(levelname)-5.5s] %(message)s', datefmt="%Y-%m-%d %H:%M:%S")

# Tool to extract Text based on a template from Markdown
# pandoc document.docx -o document.md

class TmplClass:
    # debug
    #def __repr__(self):
    #    return str(self.__dict__)

    def _class_props(self):
        return [i for i in self.__class__.__dict__.keys() if i[:1] != '_']

    def __init__(self):
        for k in self._class_props():
            setattr(self, k, copy.deepcopy(getattr(self.__class__, k)))


class Testcase(TmplClass):
    header = ""
    test_name = ""
    purpose = ""
    pre_conditions = ""
    exec_steps = ""
    exp_results = ""
    evidence_form = ""

class Section(TmplClass):
    section_nr = ""
    section_title = ""
    req_name = ""
    req_ref = ""
    req_desc = ""
    threat_refs = ""
    testcase = [] # type: List[Testcase]
    _type_testcase = Testcase

class Document(TmplClass):
    # identifier must match PE descriptor (singular)
    doc_file = ""
    section = [] # type: List[Section]
    _type_section = Section



class SCAS_Parser(object):
    PE = namedtuple("ParserEntry", "etype rgx multiline")
    strip_pfx = "> "
    rpfx = "[" +strip_pfx+ "]*"
    # Empty match group -> parser action, no data
    # Type is to be used for the first empty match-group
    entries = [
        PE(Section, rpfx + r"(?P<section>)^.*?#{3,6} (?P<section_nr>[.0-9]+) (?P<section_title>.?[^\{,\n,\r]+)", False),
        PE(None, r"(?P<end_of_content>)^#{5,8} Annex", False), # parsing after the annex can lead to weird things
        PE(None, r"(?P<multiline_end>)^##", False),
        PE(None, rpfx + r"Requirement Name[:]+ (?P<req_name>.+)", False),
        PE(None, rpfx + r"Requirement Reference[s]?[:]+(?P<req_ref>.+)", True),
        PE(None, rpfx + r"Requirement Description[:]+(?P<req_desc>.*)", True),
        PE(None, rpfx + r"Threat Reference[s]?[:]+(?P<threat_refs>.*)", True),
        PE(None, rpfx + r"(?:(?P<header>(?:\*+)?Test Name(?:\s\/\sID)?(?:[*:]+)?\s*(?:\n*\s*)?))?(?P<test_name>(?(header)[^\r\n]+|TC_\S+))", False),
        PE(None, rpfx + r"Purpose[:]?+(?P<purpose>.*)", True),
        PE(None, rpfx + r"Pre-Condition[s]?[:]?+(?P<pre_conditions>.*)", True),
        PE(None, rpfx + r"Execution( Step)?[s]?[:]?+(?P<exec_steps>.*)", True),
        PE(None, rpfx + r"Expected Results[:]?+(?P<exp_results>.*)", True),
        PE(None, rpfx + r"Expected (format of )?[E,e]vidence[:]?+(?P<evidence_form>.*)", True)
    ]

    def __init__(self):
        self.end_of_content = False
        self.multiline = None
        self.multiline_text = []
        self.doc = Document()

    def start_multiline(self, desc, val):
        self.multiline = desc # note started identifier
        if val:
            self.multiline_text = [val]

    def end_multiline(self, desc, val):
        ml_desc = self.multiline
        ml_text = self.multiline_text

        # remove leading and ending empty lines
        while ml_text and len(ml_text[0]) == 0:
            ml_text.pop(0)

        while ml_text and len(ml_text[-1]) == 0:
            ml_text.pop(-1)

        # replace empty lines with 2<br>
        ml_text = ["<br>"*2 if len(i) == 0 else i for i in ml_text]
        ml_text = " ".join(ml_text)
        self.multiline = None
        self.multiline_text = []
        return (ml_desc, ml_text)


    def parse_line(self, l):
        """returns True for each consumed line"""
        for etype, rgx, ml in self.entries:
            #cur_item = None
            try:
                #match checks RE if matches from beginning of line!
                if (mr := re.match(rgx, l, flags=re.IGNORECASE)):
                    mgroups = list(mr.groupdict().keys())
                    last_idx = len(mgroups) -1

                    # iterate match-groups
                    for i,desc in enumerate(mgroups):
                        m_val = mr.group(desc)
                        try:
                            # finish multiline item if terminated by new descriptor
                            if self.multiline and self.multiline != desc:
                                (ml_desc, ml_text) = self.end_multiline(desc, m_val)
                                #logging.debug("_%s_ML: %s" % (ml_desc, ml_text))
                                self.append_item(self.doc, ml_desc, ml_text)

                            # check if end of tests has been reached
                            if "end_of_content" == desc:
                                self.end_of_content = True
                                self.multiline = None
                                return False    

                            # start a new multiline (multiline descriptor can only be the last per line)
                            if ml and i == last_idx:
                                self.start_multiline(desc, m_val)
                            else:
                                # create new object of etype (empty descriptor as first match_group)
                                if i == 0 and m_val == '' and etype:
                                    cur_item = etype()
                                    self.append_item(self.doc, desc, cur_item)

                                # adding regular string - item
                                elif "multiline_end" != desc and m_val:
                                    #logging.debug("_%s_: %s" % (desc, m_val))
                                    self.append_item(self.doc, desc, m_val)
                                else:
                                    NameError("Parsing Error for: desc:%s val:%s" % (desc, m_val))
                        except LookupError as e2:
                            raise NameError("Processing Error", e2, "for element:", desc)

                    return True
            except Exception as e:
                raise NameError("Parsing Error for regexp: %s\n  Error:" % rgx, e)

        return False

    def parse_file(self, doc_file):
        self.doc.doc_file = doc_file
        with open(doc_file, "r") as f:
            self._parse_lines(f.readlines(), doc_file)

    def parse_text(self, text, doc_file=""):
        """Parse markdown supplied as a string (no on-disk file needed)."""
        self.doc.doc_file = doc_file
        self._parse_lines(text.splitlines(), doc_file)

    def _parse_lines(self, lines, doc_file):
        for i,l in enumerate(lines):
            if self.end_of_content:
                break

            check_section_level(l, doc_file)
            check_double_whitespace(l, doc_file)

            l = remove_markdown_syntax(l)
            l = md_unescape(l)

            try:
                if self.parse_line(l):
                    continue # line was consumed
            except NameError as e:
                exit("Error for line: " + l, e)

            if self.multiline != None:
                self.multiline_text.append(l.strip(self.strip_pfx))

    def append_item(self, o, attr, val):
        attr_v = getattr(o, attr, None)
        if attr_v != None:
            if isinstance(attr_v, list):
                attr_v.append(val)
            else:
                setattr(o, attr, val)
            return True

        #not found in object -> depth_search
        for a in [i for i in o.__dict__.keys() if i[:1] != '_']:
            av = getattr(o,a)
            if isinstance(av, list) and not isinstance(av, str):
                if len(av) == 0:
                    # create a missing entry from the model
                    _type = getattr(o, "_type_" + a)
                    av.append(_type())
                
                # there is this edge case where one section contains multiple test cases, each starting with different test_name
                if isinstance(av[-1], Testcase) and attr != "header" and (attr == "test_name" or attr == "pre_conditions"):
                    at = getattr(av[-1], attr)
                    # there is already something in the object... do not override, create new one
                    if at != "":
                        logging.warning(f"{self.doc.doc_file}: Attribute '{attr}' already set to '{at}'. Creating new Testcase for '{attr}' = '{val}'")
                        _type = getattr(o, "_type_" + a) # could be hardcoded to Testcase
                        newTest = Testcase()
                        newTest.test_name = av[-1].test_name
                        newTest.purpose = av[-1].purpose
                        av.append(newTest)

                return self.append_item(av[-1], attr, val)
    
def check_double_whitespace(text: str, file: str):
    regex = r"[ ]{2,}"
    res = re.search(regex, text)

    if res:
        logging.warning(f"{file}: White space error in: {text.replace("\n","")}")

def check_section_level(text: str, file: str):
    regex = r"^.*?(?P<section_level>#{1,6}) (?P<section_nr>[.0-9*]+) (?P<section_title>.?[^\{,\n,\r]+)"
    res = re.match(regex, text)

    if not res:
        return

    section_level = res.groups()[0]
    section_number = res.groups()[1]
    section_title = res.groups()[2]

    section_level_num = len(section_level)

    res = re.search(r"[^.0-9]+", section_number)

    if res:
        logging.warning(f"{file}: Section number does include invalid characters: {section_level} {section_number} {section_title}")

    section_number_num = section_number.count(".") + 1

    if section_level_num != section_number_num:
        logging.warning(f"{file}: Section level and section number do not match: {section_level} {section_number} {section_title}")


def remove_markdown_syntax(text: str) -> str:
    # Remove italic syntax: **text**
    text = re.sub(r'\*\*([^*]+)\*\*', r'\1', text)
    
    # Remove bold syntax: *text*
    text = re.sub(r'\*([^*]+)\*', r'\1', text)

    return text

# we got to do all this stuff because the formatting in the original documents is a fucking mess
def md_unescape(s):
    s = s.replace("<br>", "\n")
    s = s.replace(r"\)", ".")
    escaped = '_"[].-\';<>*~'
    for l in escaped:
        s = s.replace('\\'+l, l)
    s = s.replace("Test case:", "")
    s = s.replace("Test Case:", "")
    s = s.replace("TEST CASE:", "")
    s = s.replace("Procedure and execution steps:", "")
    s = s.replace("NOTE", "> NOTE")
    s = s.replace("\xad", "")
    p = re.compile(r"\*(?P<num>\d{1,2})\*")
    s = p.sub(r"\g<num>", s)
    s = '\n'.join([line.strip() for line in s.splitlines()])
    return s


def debug_tree(o, level=0):
    """print object-tree for debugging"""

    indent = '  '*level
    for a in [i for i in o.__dict__.keys() if i[:1] != '_']:
        av = getattr(o,a)
        if isinstance(av, list):
            print(indent + a + ' [')
            for j in av:
                debug_tree(j, level+1)
            print(indent + ']')
        else:
            print(indent + a, "=", av)
    print(indent + '--')

def tree2table_header(node, key_filter=None):
    """ tree2table_header returns a header list based on the object-model
    """
    attr = OrderedDict()
    childs = OrderedDict()
    for a,v in [(i, getattr(node,i)) for i in node.__class__.__dict__.keys() if i[:1] != '_']:
            if isinstance(v, list):
                childs[a] = [getattr(node, "_type_" + a)()] # create one-elem list of _type_X
            elif not key_filter or a in key_filter:
                attr[a] = v

    if childs:
        # only search first element
        first_key = [i for i in childs.keys()][0]
        if not childs[first_key]:
            raise NameError("no childs-entries for node:", node)
        return [i for i in attr] + tree2table_header(childs[first_key][0], key_filter=key_filter)
    else:
        return [k for k in attr]


def tree2table(node, key_filter=None):
    attr = OrderedDict()
    childs = OrderedDict()
    for a,v in [ (i, getattr(node,i)) for i in node.__dict__.keys() if i[:1] != '_']:
            if isinstance(v, list):
                childs[a] = v
            elif not key_filter or a in key_filter:
                attr[a] = v

    if childs:
        c_attr_vals = [i for i in attr.values()]
        res = []
        for k,v in childs.items():
            for l in v:
                node_vals = c_attr_vals + tree2table(l, key_filter=key_filter)
                if len(node_vals) > 0 and not isinstance(node_vals[0], list):
                    res.append(node_vals)
                else:
                    res.extend(node_vals)
            #logging.debug("values:", res)
        return res
    else:
        return [str(v) for v in attr.values()]


class MarkdownFlavour(Enum):
    MARKDOWN = 0
    CONFLUENCE = 1

class MarkdownTable(object):
    doc_nr_nf_name = {
        "33116" : "MME",
        "33117" : "General",
        "33129-1" : "LI baseline",
        "33129-2" : "LI embedded",
        "33216" : "eNB",
        "33226" : "IMS",
        "33250" : "PGW",
        "33326" : "NSSAAF",
        "33511" : "gNB",
        "33512" : "AMF",
        "33513" : "UPF",
        "33514" : "UDM",
        "33515" : "SMF",
        "33516" : "AUSF",
        "33517" : "SEPP",
        "33518" : "NRF",
        "33519" : "NEF",
        "33520" : "N3IWF",
        "33521" : "NWDAF",
        "33522" : "SCP",
        "33523" : "split gNB",
        "33524" : "Container",
        "33526" : "MnF",
        "33527" : "VirtNP3GPP",
        "33528" : "PCF",
        "33529" : "SMSF",
        "33530" : "UDR",
        "33531" : "CAPIF",
        "33537" : "AKMA_AAnF",
        "33546" : "NR Femto",
        "33547" : "NR Femto SeGW",
        "33742" : "spit_gNB (draft)",
        "33818" : "VirtNP",
    }

    markdown_flavour = MarkdownFlavour.MARKDOWN
    table_entries = OrderedDict() # Table Header | model-key
    file_name = ""

    def __init__(self, tree):
        """table_entries is a dictionary of {table_header: model_key} """
        self.file_name = tree.doc_file
        self.key_filter = [v for k,v in self.table_entries.items() if v]
        self.header = tree2table_header(tree, key_filter=self.key_filter)
        self.values = tree2table(tree, key_filter=self.key_filter)
        self.header_idx = {v:i for i,v in enumerate(self.header)} # map header-key -> index

        # key_filter should have the same length as header_idx - otherwise there is a mismatch
        if len(self.key_filter) != len(self.header_idx):
            #logging.debug("KF:", self.key_filter,
            #"\nHeader:", self.header,
            #"\nH_idx:", self.header_idx,
            #"\nValues:", self.values, "\n")
            raise NameError("field-name mismatch: invalid key for table-tree")

    def print(self):
        print(f"<!--- {self.__class__.__name__} -->")

        if self.markdown_flavour == MarkdownFlavour.MARKDOWN:
            print("<!--- use markdown syntax inside markdown macro when inserting in confluence -->")

        if self.markdown_flavour == MarkdownFlavour.CONFLUENCE:
            print("<!--- use confluence wiki syntax inside markdown macro when inserting in confluence -->")

        if self.details:
            for r in self.values:
                for i, (h, k) in enumerate(self.table_entries.items()):
                    if h == "Section" and self.markdown_flavour == MarkdownFlavour.MARKDOWN:
                        # confluence treats headings as anchors, if we put this here, we do not have to put the anchors by hand
                        print(f"### {r[self.header_idx[k]]}")
                    if i == 1 and self.markdown_flavour == MarkdownFlavour.MARKDOWN:
                        print("|:------|:-----|")
                    if not k:
                        print("|%s|%s|" % (h, "_"))
                    else:
                        print("|%s|%s|" % (h, r[self.header_idx[k]]))
                print("-"*40 + "\n")
        else:
            if self.markdown_flavour == MarkdownFlavour.MARKDOWN:
                print("|" + "|".join(["%s" % h for h,k in self.table_entries.items()]) + "|")
                print("|" + ":----|" * len(self.table_entries) )
            else:
                print("||" + "||".join(["%s" % h for h,k in self.table_entries.items()]) + "||")
            for r in self.values:
                print("|" + "|".join(["%s" % (f"[#{r[self.header_idx[k]]}]" if h == "Section" else r[self.header_idx[k]] if k else "_") for h,k in self.table_entries.items()]) + "|")


class OverviewTable(MarkdownTable):
    table_entries = OrderedDict([
        ("Section", "section_nr"),
        ("Test Suite", "section_title"),
        ("Test Case", "test_name"),
        ("Interfaces", None),
        ("Description Status", None),
        ("Implementation Status", None),
        ("3GPP CR required", None),
        ("Status Change (Date, Initials)", None),
        ("Comments", None)
        ])
    details = False
    markdown_flavour = MarkdownFlavour.CONFLUENCE

class DetailsTable(MarkdownTable):
    table_entries = OrderedDict([
        ("Section", "section_nr"),
        ("Section Title", "section_title"),
        ("Test Case", "test_name"),
        ("References", "req_ref"),
        ("Requirement Description", "req_desc"),
        ("Test Purpose", "purpose"),
        ("Reviewed Releases", None),
        ("BSI Description", None),
        ("Open Issues", None),
        ("Additional Test<br> Requirements", None),
        ("3GPP CR Suggestions", None),
        ("Lab/SW Requirements", None),
        ("Implementation Notes", None),
        ("Live Network Tracing", None)
        ])
    details = True

class DatabaseBuilder(MarkdownTable):
    table_entries = OrderedDict([
        ("Section", "section_nr"),
        ("Section Title", "section_title"),
        ("Treath Reference", "threat_refs"),
        ("Test Case Name", "test_name"),
        ("Requirement Name", "req_name"),
        ("Requirement References", "req_ref"),
        ("Requirement Description", "req_desc"),
        ("Test Purpose", "purpose"),
        ("Pre-Condition", "pre_conditions"),
        ("Execution Steps", "exec_steps"),
        ("Expected Results", "exp_results"),
        ("Expected format of evidence", "evidence_form")
        ])

    def __init__(self, tree, doc_meta=None, db_path="scas.db"):
        """doc_meta optionally overrides the metadata otherwise derived from
        the 3GPP filename.  Recognised keys: doc_number, nf_name, doc_id,
        version (release/mid_v/min_v are derived from version unless the
        document number uses a non-3GPP dotted version)."""
        super().__init__(tree)
        self.doc_meta = doc_meta or {}
        self.db_path = db_path

    def _doc_metadata(self):
        name = self.file_name.split(".md")[0]
        m = self.doc_meta

        version = m.get("version") or name.split("-")[-1]
        doc_number = m.get("doc_number") or "-".join(name.split("-")[:-1])
        nf_name = m.get("nf_name")
        if nf_name is None:
            nf_name = self.doc_nr_nf_name.get(doc_number, "")
        doc_id = m.get("doc_id") or name

        # 3GPP encodes the release as a letter ("33511-h00"); ETSI NFV-SEC
        # uses a dotted major.minor.patch version.
        if "." in version:
            parts = version.split(".")
            release = int(parts[0]) if parts[0].isdigit() else 0
            mid_v = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
            min_v = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 0
        else:
            # 3GPP version token: a release letter ("k10") or a legacy numeric
            # version ("100" = 1.0.0, "020" = 0.2.0).
            if version[0].isdigit():
                release = int(version[0])
            else:
                release = ord(version[0]) - 87
                if release < 0:
                    release = 0
            mid_v = version[1]
            min_v = version[2]

        return {
            "doc_id": doc_id,
            "doc_number": doc_number,
            "nf_name": nf_name,
            "release": release,
            "mid_v": mid_v,
            "min_v": min_v,
            "version": version,
        }

    def print(self):
        con = sqlite3.connect(self.db_path)
        cur = con.cursor()
        cur.execute("CREATE TABLE IF NOT EXISTS doc(doc_id PRIMARY KEY, doc_number, nf_name, release, mid_v, min_v, UNIQUE(doc_id))")
        cur.execute("CREATE TABLE IF NOT EXISTS test(test_id PRIMARY KEY, section_nr, section_title, threat_refs, test_name," \
                    "req_name, req_ref, req_desc, purpose, pre_conditions, exec_steps, exp_results, evidence_form, UNIQUE(test_id))")
        cur.execute("CREATE TABLE IF NOT EXISTS test_to_doc(doc_id, test_id, UNIQUE(doc_id, test_id))")

        meta = self._doc_metadata()
        doc_id = meta["doc_id"]
        doc_number = meta["doc_number"]
        nf_name = meta["nf_name"]
        release = meta["release"]
        mid_v = meta["mid_v"]
        min_v = meta["min_v"]

        cur.execute("SELECT doc_number, nf_name, release, mid_v, min_v FROM doc WHERE doc_id=?", (doc_id, ))
        row = cur.fetchone()
        if row is not None:
            current = (doc_number, nf_name, release, mid_v, min_v)
            if tuple(row) != current:
                # Refresh metadata when a mapping/version fix was added after
                # the edition was first ingested; tests stay untouched.
                logging.info(f"{nf_name}: {doc_id}: updating document metadata {tuple(row)} -> {current}")
                cur.execute(
                    "UPDATE doc SET doc_number=?, nf_name=?, release=?, mid_v=?, min_v=? WHERE doc_id=?",
                    (doc_number, nf_name, release, mid_v, min_v, doc_id))
                con.commit()
            logging.debug(f"Document {nf_name}: {doc_id} already in database, skipping...")
            con.close()
            return

        cur.execute("INSERT OR IGNORE INTO doc VALUES(?,?,?,?,?,?)", (doc_id, doc_number, nf_name, release, mid_v, min_v))
        con.commit()

        log_msg_collector = []
        old_section_nr = ""
        test_counter = 2
        for r in self.values:
            test = [
                "",
                r[self.header_idx["section_nr"]],
                r[self.header_idx["section_title"]],
                r[self.header_idx["threat_refs"]],
                r[self.header_idx["test_name"]].replace("**", ""),
                r[self.header_idx["req_name"]],
                r[self.header_idx["req_ref"]],
                r[self.header_idx["req_desc"]],
                r[self.header_idx["purpose"]],
                r[self.header_idx["pre_conditions"]],
                r[self.header_idx["exec_steps"]],
                r[self.header_idx["exp_results"]],
                r[self.header_idx["evidence_form"]],
            ]

            for idx, element in enumerate(test):
                test[idx] = md_unescape(element)

            if test[1] == old_section_nr:
                # this is a section with multiple tests
                old_section_nr = test[1]
                test[1] = f"{test[1]}({test_counter})"
                test_counter = test_counter + 1
            else:
                old_section_nr = test[1]
                test_counter = 2

            if len(test[1]) < 3:
                logging.warning(f"{nf_name}: {doc_id}: [{test[1]}] {test[2]}: section number missing or wrong, skipping...")
                continue
            
            if len(test[4]) < 2:
                logging.warning(f"{nf_name}: {doc_id}: [{test[1]}] {test[2]}: test name is weird [{test[4]}]")
            
            if len(test[7]) == 0:
                logging.warning(f"{nf_name}: {doc_id}: [{test[1]}] {test[2]}: empty requirement description.")
                        
            if len(test[8]) == 0:
                logging.warning(f"{nf_name}: {doc_id}: [{test[1]}] {test[2]}: empty purpose.")
            
            if len(test[9]) == 0:
                logging.warning(f"{nf_name}: {doc_id}: [{test[1]}] {test[2]}: empty pre-conditions.")

            if len(test[10]) == 0:
                logging.warning(f"{nf_name}: {doc_id}: [{test[1]}] {test[2]}: empty execution steps.")

            if len(test[11]) == 0:
                logging.warning(f"{nf_name}: {doc_id}: [{test[1]}] {test[2]}: empty expected results.")
                
            if len(test[12]) == 0:
                logging.warning(f"{nf_name}: {doc_id}: [{test[1]}] {test[2]}: empty format of evidence.")
            
            if not(len(test[7]) != 0 or len(test[8]) != 0 or len(test[9]) != 0 or len(test[10]) != 0 or len(test[11]) != 0 or len(test[12]) != 0):
                logging.warning(f"{nf_name}: {doc_id}: [{test[1]}] {test[2]} seems to be empty, skipping...")
                continue

            m = hashlib.md5()
            for s in test:
                m.update(s.encode())
            test_hash = m.hexdigest()

            test[0] = test_hash

            cur.execute("SELECT * FROM test WHERE test_id=?", (test_hash, ))
            if cur.fetchone() is not None:
                logging.debug(f"Test [{test[1]}] {test[2]} already in database, skipping...")
            else:
                log_msg_collector.append(f"{nf_name}: {doc_id}: [{test[1]}] {test[2]}")

            cur.execute("INSERT OR IGNORE INTO test VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", tuple(test))
            cur.execute("INSERT OR IGNORE INTO test_to_doc VALUES(?,?)", (doc_id, test_hash))
            con.commit()

        logging.info(f"{nf_name}: {doc_id}: New Document ({len(log_msg_collector)} new/modified tests of {len(self.values)} total tests)")
        for test in log_msg_collector:
            logging.info(f"{test}")
        con.close()


def wrap_text(text: str) -> str:
    lines = map(lambda t: fill(t, 97, subsequent_indent="#\t"), text.split("\n"))
    return "\n".join(lines)


class PytestStub(MarkdownTable):
    table_entries = OrderedDict([
        ("Section", "section_nr"),
        ("Section Title", "section_title"),
        ("Test Case", "test_name"),
        ("Test Purpose", "purpose"),
        ("Pre-Condition", "pre_conditions"),
        ("Execution Steps", "exec_steps"),
        ("Expected Results", "exp_results"),
        ("Expected format of evidence", "evidence_form")
        ])

    def print(self):
        name = self.file_name.split('.md')[0].replace('-', '_')
        nice_name = self.doc_nr_nf_name.get(name.split("_")[0], "")
        doc_num = name.split("_")[0]
        version = name.split("_")[1]
        release_char = version[0]
        release_number = ord(release_char) - 87

        release_folder = f"Rel_{release_number}"

        if not os.path.isdir(f"{release_folder}"):
            os.mkdir(f"{release_folder}")

        folder = doc_num
        if len(nice_name) > 0:
            folder = folder + "_" + nice_name

        if not os.path.isdir(f"{release_folder}/{folder}"):
            os.mkdir(f"{release_folder}/{folder}")

        for r in self.values:
            test_file_name = f"{release_folder}/{folder}/test_{doc_num}_{version}_{r[self.header_idx['section_nr']].replace('.','_')}.py"
            with open(test_file_name, "w") as f:
                print("#!/usr/bin/python3", file=f)
                print("", file=f)
                print("from pytest import skip", file=f)
                print("", file=f)
                print(f"# Function: {wrap_text(nice_name)}", file=f)
                print(f"# Source: {wrap_text(self.file_name)}", file=f)
                print(f"# Section: {wrap_text(r[self.header_idx['section_nr']])}", file=f)
                print(f"# Title: {wrap_text(r[self.header_idx['section_title']])}", file=f)
                purpose = r[self.header_idx['purpose']].replace('<br><br>  ', '\n# ').replace('<br><br> ', '\n# ')
                print(f"# Purpose:\n# {wrap_text(purpose)}", file=f)
                print("#", file=f)
                print("# Execution Steps:", file=f)
                print("# ----------------", file=f)
                steps = r[self.header_idx['exec_steps']].replace('<br><br>  ', '\n# ').replace('<br><br> ', '\n# ')
                print(f"# {wrap_text(steps)}", file=f)
                print("#", file=f)
                print("# Expected Results:", file=f)
                print("# ----------------", file=f)
                results = r[self.header_idx['exp_results']].replace('<br><br>  ', '\n# ').replace('<br><br> ', '\n# ')
                print(f"# {wrap_text(results)}", file=f)
                print("", file=f)
                print("", file=f)

                test_name = r[self.header_idx['test_name']].replace(" ", "_").replace(r"\*", "_STAR")
                test_name = test_name.replace('*', '').replace('-', '_').replace('/', '_').replace("\xad", "").replace('__', '_')

                if len(test_name) < 1:
                    # no testname available
                    section_nr = r[self.header_idx['section_nr']].replace(".", "_").replace('*', '').replace('-', '_').replace('/', '_')
                    print(f"def test_{doc_num}_{version}_{section_nr}():", file=f)
                    if len(r[self.header_idx['exec_steps']]) < 1:
                        print("\tskip('Missing test case name, missing steps...')", file=f)
                    else:
                        print("\tskip('Missing test case name...')", file=f)
                else:
                    print(f"def test_{doc_num}_{version}_{test_name}():", file=f)
                    print("\tskip('Not implemented...')", file=f)

class AISTable(MarkdownTable):
    table_entries = OrderedDict([
        ("Refinement ID", None),
        ("Section", "section_nr"),
        ("Section Title", "section_title"),
        ("Valid as of SCAS version", None),
        ("Test Case", "test_name"),
        ("Test Purpose", "purpose"),
        ("Procedure and execution steps", None),
        ("Pre-Condition", "pre_conditions"),
        ("Execution Steps", "exec_steps"),
        ("Expected Results", "exp_results"),
        ("Expected format of evidence", "evidence_form")
        ])

    # we need a special print for the ais documents because the format is no longer a table but a long
    # list of ais entries that should be copyable to word
    def print(self):
        print(f"<!--- {self.__class__.__name__} -->")
        print("<!--- use markdown syntax inside markdown macro when inserting in confluence -->")

        for r in self.values:
            if r == "dummy":
                continue
            for i, (h, k) in enumerate(self.table_entries.items()):
                if not k:
                    v = "_"
                else:
                    v = r[self.header_idx[k]]
                    v = md_unescape(v)

                if h == "Section":
                    print(f"**{h} {v}** {r[self.header_idx['section_title']]}\n")
                elif h == "Section Title":
                    continue
                elif h == "Refinement ID":
                    # TODO: the document name is lost while conversion, we should keep it
                    print(f"#### {h} R_33.117_{r[self.header_idx['section_nr']]}\n")
                elif h == "Valid as of SCAS version":
                    # TODO: version is also lost, we should not hardcode it here
                    print(f"**{h}:** 16.7.0\n")
                elif h == "Test Case" or h == "Test Purpose":
                    print(f"**{h}:** {v}\n")
                elif h == "Procedure and execution steps":
                    print(f"**{h}:**\n")
                else:
                    print(f"**{h}:**\n\n{v}\n")
            print("-"*40 + "\n")


def main(argv=sys.argv):

    argparser = argparse.ArgumentParser()

    argparser.add_argument_group()
    argparser.add_argument("-ot", "--overview_table", help="create overview table for confluence", action='store_true')
    argparser.add_argument("-dt", "--detailed_table", help="create detailed table for confluence",  action='store_true')
    argparser.add_argument("-aist", "--ais_table", help="create ais table for confluence",  action='store_true')
    argparser.add_argument("-p", "--python", help="create python test stubs for all tests is markdown file",  action='store_true')
    argparser.add_argument("-sql",  help="append all test cases to database (create if not existent)",  action='store_true')
    argparser.add_argument("markdown_file", help="the SCAS test markdown file ", type=str)
    args = argparser.parse_args()

    parser = SCAS_Parser()

    parser.parse_file(args.markdown_file)

    if args.overview_table:
        OverviewTable(parser.doc).print()

    if args.detailed_table:
        DetailsTable(parser.doc).print()

    if args.ais_table:
        AISTable(parser.doc).print()

    if args.python:
        PytestStub(parser.doc).print()

    if args.sql:
        DatabaseBuilder(parser.doc).print()


if __name__ == "__main__":
    main()
