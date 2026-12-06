#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R78-EXEC-1: three residual-site families (C0 / LEGAL / TABLE) x three
identity grains (byte offset / line / file), pairwise intersections + union.

Reads (read-only, paths fixed):
  _r77/c0full_r77.json        rows[]                 family C0,    key = (file, off)
  _r76/legal_r76.json         A_sites.TAB + .FF      family LEGAL, key = (file, off)
  _r76/tablebreak_r76.json    rows[]  (no off!)      family TABLE, off must be derived

TABLE off derivation (documented in card):
  site offset = byte offset of the 0x0A that terminates 1-based line N,
  i.e. nl[N-1] where nl[] lists every 0x0A position in file order.
  If line N is the last line and has no trailing newline -> off = file length.
  This script tags each derived offset with the method actually used.

Grains:
  A byte offset : same file and same off
  B line        : same file and same 1-based line number
  C file        : same file
Families are de-duplicated at the grain before any intersection.

No prior R78 artifact is read. Every printed number comes from this run.
"""

import bisect
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))

P_C0 = os.path.join(ROOT, "_r77", "c0full_r77.json")
P_LEGAL = os.path.join(ROOT, "_r76", "legal_r76.json")
P_TABLE = os.path.join(ROOT, "_r76", "tablebreak_r76.json")

SELFTEST = []


def chk(name, ok, detail=""):
    SELFTEST.append((name, bool(ok), detail))
    return bool(ok)


# ---------------------------------------------------------------- file bytes
_BYTES = {}


def file_bytes(rel):
    if rel not in _BYTES:
        with open(os.path.join(ROOT, rel), "rb") as fh:
            _BYTES[rel] = fh.read()
    return _BYTES[rel]


_NL = {}


def newline_positions(rel):
    if rel not in _NL:
        data = file_bytes(rel)
        pos = []
        i = data.find(b"\n")
        while i != -1:
            pos.append(i)
            i = data.find(b"\n", i + 1)
        _NL[rel] = pos
    return _NL[rel]


def line_of_offset(rel, off):
    """1-based line that contains byte offset off.
    A 0x0A byte belongs to the line it terminates."""
    nl = newline_positions(rel)
    return bisect.bisect_left(nl, off) + 1


def offset_of_line(rel, line):
    """(off, method) per the card's TABLE rule."""
    nl = newline_positions(rel)
    data_len = len(file_bytes(rel))
    if line < 1:
        return None, "invalid_line"
    if line - 1 < len(nl):
        return nl[line - 1], "newline_terminating_line"
    if line == len(nl) + 1:
        return data_len, "eof_no_trailing_newline"
    return None, "line_beyond_eof"


# ------------------------------------------------------------ site extraction
def load_c0():
    with open(P_C0, "r", encoding="utf-8") as fh:
        rows = json.load(fh)["rows"]
    sites = []
    for r in rows:
        sites.append({"file": r["file"], "off": r["off"], "line": r.get("line")})
    return sites


def load_legal():
    with open(P_LEGAL, "r", encoding="utf-8") as fh:
        a = json.load(fh)["A_sites"]
    sites = []
    for bucket in ("TAB", "FF"):
        for r in a.get(bucket, []):
            sites.append({
                "file": r["file"],
                "off": r["off"],
                "line": None,   # LEGAL rows carry no line field: derive from off
                "bucket": bucket,
            })
    return sites


def load_table():
    with open(P_TABLE, "r", encoding="utf-8") as fh:
        rows = json.load(fh)["rows"]
    sites = []
    for r in rows:
        off, method = offset_of_line(r["file"], r["line"])
        sites.append({"file": r["file"], "off": off, "line": r["line"],
                      "method": method})
    return sites


# ------------------------------------------------------------- grain keys
def key_off(s):
    return (s["file"], s["off"])


def key_line(s):
    if s["line"] is None:
        return (s["file"], line_of_offset(s["file"], s["off"]))
    return (s["file"], s["line"])


def key_file(s):
    return (s["file"],)


GRAINS = [("A_byte_offset", key_off), ("B_line", key_line), ("C_file", key_file)]


def universe(sites, keyf):
    return set(keyf(s) for s in sites)


def measure(c0, legal, table, keyf):
    s0 = universe(c0, keyf)
    sl = universe(legal, keyf)
    st = universe(table, keyf)
    return {
        "C0": len(s0), "LEGAL": len(sl), "TABLE": len(st),
        "C0nLEGAL": len(s0 & sl),
        "C0nTABLE": len(s0 & st),
        "LEGALnTABLE": len(sl & st),
        "UNION": len(s0 | sl | st),
    }


# ------------------------------------------------------------- controls
SYN_FILE = "synthetic_r78.md"
SYN_BYTES = b"aa\nbb\ncc\n"   # 0x0A at offsets 2, 5, 8


def syn_site(fam, off=None, line=None):
    return {"file": SYN_FILE, "off": off, "line": line, "fam": fam}


def run_controls():
    _BYTES[SYN_FILE] = SYN_BYTES
    _NL.pop(SYN_FILE, None)
    out = {}

    # positive control: one and the same byte offset is both a C0 site and a
    # TABLE site (TABLE line 1 terminates at the 0x0A at offset 2).
    tbl_off, tbl_method = offset_of_line(SYN_FILE, 1)
    c0_pos = [syn_site("C0", off=2)]
    tb_pos = [syn_site("TABLE", off=tbl_off, line=1)]
    got = len(universe(c0_pos, key_off) & universe(tb_pos, key_off))
    out["pos"] = {"c0_off": 2, "table_line": 1, "table_off": tbl_off,
                  "table_method": tbl_method, "intersection": got}
    chk("control_positive_same_off_intersection_1", got == 1, "got=%d" % got)

    # negative control: same corpus, two different offsets -> 0.
    tbl_off2, _m2 = offset_of_line(SYN_FILE, 2)   # = 5
    cn = [syn_site("C0", off=2)]
    tn = [syn_site("TABLE", off=tbl_off2, line=2)]
    got_n = len(universe(cn, key_off) & universe(tn, key_off))
    out["neg"] = {"c0_off": 2, "table_line": 2, "table_off": tbl_off2,
                  "intersection": got_n}
    chk("control_negative_diff_off_intersection_0", got_n == 0, "got=%d" % got_n)

    # operators must also behave on the other two grains, same corpus:
    # line grain keeps them apart as well (2 vs 5 -> different lines only if
    # C0 line is derived; here C0 line is explicitly set to 1).
    c0_l = [syn_site("C0", off=2, line=1)]
    tb_l = [syn_site("TABLE", off=tbl_off, line=1)]
    got_l = len(universe(c0_l, key_line) & universe(tb_l, key_line))
    out["line_same"] = got_l
    chk("control_line_grain_same_line_1", got_l == 1, "got=%d" % got_l)
    got_f = len(universe(c0_l, key_file) & universe(tb_l, key_file))
    out["file_same"] = got_f
    chk("control_file_grain_same_file_1", got_f == 1, "got=%d" % got_f)
    return out


# ------------------------------------------------------------- main
def main():
    c0 = load_c0()
    legal = load_legal()
    table = load_table()

    print("== inputs ==")
    print("C0    rows=%d files=%d" % (len(c0), len(set(s["file"] for s in c0))))
    print("LEGAL rows=%d files=%d (TAB=%d FF=%d)"
          % (len(legal), len(set(s["file"] for s in legal)),
             sum(1 for s in legal if s["bucket"] == "TAB"),
             sum(1 for s in legal if s["bucket"] == "FF")))
    print("TABLE rows=%d files=%d"
          % (len(table), len(set(s["file"] for s in table))))
    methods = {}
    for s in table:
        methods[s["method"]] = methods.get(s["method"], 0) + 1
    print("TABLE off derivation methods: %s" % json.dumps(methods, sort_keys=True))
    for s in table:
        print("  TABLE %-60s line=%-6d off=%d [%s]"
              % (s["file"], s["line"], s["off"], s["method"]))

    # ---- integrity checks on the derived/existing line numbers
    bad_c0 = [s for s in c0 if line_of_offset(s["file"], s["off"]) != s["line"]]
    chk("C0_line_field_consistent_with_off", not bad_c0,
        "mismatch=%d" % len(bad_c0))
    bad_tbl = [s for s in table
               if s["off"] is not None
               and line_of_offset(s["file"], s["off"]) != s["line"]]
    chk("TABLE_derived_off_maps_back_to_its_line", not bad_tbl,
        "mismatch=%d" % len(bad_tbl))
    bad_tb = [s for s in table if s["off"] is None]
    chk("TABLE_all_rows_offsets_resolved", not bad_tb,
        "unresolved=%d" % len(bad_tb))
    # structural note: a TABLE site is a line-boundary byte (0x0A), while C0/LEGAL
    # sites are interior bytes (their generators exclude 0x09/0x0A/0x0D), so
    # grain A overlap between TABLE and the other two is structurally ~impossible.
    nl_ok = all(file_bytes(s["file"])[s["off"]] == 0x0A
                for s in table if s["off"] is not None
                and s["off"] < len(file_bytes(s["file"])))
    chk("TABLE_every_off_lands_on_0x0A", nl_ok,
        "offends=%d" % len(table))
    interior = [s for s in c0
                if file_bytes(s["file"])[s["off"]] in (0x09, 0x0A, 0x0D)]
    chk("C0_offsets_never_hit_0x09_0x0A_0x0D", not interior,
        "hits=%d" % len(interior))
    legal_byte_ok = all(
        file_bytes(s["file"])[s["off"]] == (0x09 if s["bucket"] == "TAB" else 0x0C)
        for s in legal)
    chk("LEGAL_TAB_sites_on_0x09_and_FF_sites_on_0x0C", legal_byte_ok,
        "sites=%d" % len(legal))
    nofile = [s["file"] for s in c0 + legal + table
              if not os.path.isfile(os.path.join(ROOT, s["file"]))]
    chk("all_referenced_files_exist_on_disk", not nofile,
        "missing=%d" % len(nofile))

    # ---- LEGAL self-proof: TAB + FF merged cardinality by (file, off)
    tab = [s for s in legal if s["bucket"] == "TAB"]
    ff = [s for s in legal if s["bucket"] == "FF"]
    k_tab = universe(tab, key_off)
    k_ff = universe(ff, key_off)
    merged = k_tab | k_ff
    both = k_tab & k_ff
    chk("LEGAL_merged_cardinality_equals_TAB_plus_FF_minus_overlap",
        len(merged) == len(tab) + len(ff) - len(both),
        "merged=%d tab=%d ff=%d overlap=%d"
        % (len(merged), len(tab), len(ff), len(both)))
    print("== LEGAL self-proof ==")
    print("TAB sites=%d  FF sites=%d  TAB|FF keys=%d  TAB&FF keys=%d"
          % (len(tab), len(ff), len(merged), len(both)))

    # ---- three grains
    results = {}
    print("== grains ==")
    hdr = ("grain", "C0", "LEGAL", "TABLE", "C0nLEGAL", "C0nTABLE",
           "LEGALnTABLE", "UNION", "NAIVE_SUM")
    print("%-14s %5s %6s %6s %9s %9s %12s %6s %9s" % hdr)
    for gname, keyf in GRAINS:
        m = measure(c0, legal, table, keyf)
        results[gname] = m
        naive = m["C0"] + m["LEGAL"] + m["TABLE"]
        print("%-14s %5d %6d %6d %9d %9d %12d %6d %9d"
              % (gname, m["C0"], m["LEGAL"], m["TABLE"], m["C0nLEGAL"],
                 m["C0nTABLE"], m["LEGALnTABLE"], m["UNION"], naive))
        s0 = universe(c0, keyf)
        sl = universe(legal, keyf)
        st = universe(table, keyf)
        for lbl, members in (("C0nLEGAL", s0 & sl), ("C0nTABLE", s0 & st),
                             ("LEGALnTABLE", sl & st)):
            if members:
                print("    %s members: %s"
                      % (lbl, sorted(str(x) for x in members)))
        chk("union_%s_at_least_max_cardinality" % gname,
            m["UNION"] >= max(m["C0"], m["LEGAL"], m["TABLE"]),
            "union=%d" % m["UNION"])
        chk("union_%s_at_most_sum" % gname,
            m["UNION"] <= m["C0"] + m["LEGAL"] + m["TABLE"],
            "union=%d" % m["UNION"])

    # ---- controls
    print("== controls ==")
    ctl = run_controls()
    print("positive: C0 off=%d vs TABLE line=%d off=%d (%s) -> intersection=%d"
          % (ctl["pos"]["c0_off"], ctl["pos"]["table_line"],
             ctl["pos"]["table_off"], ctl["pos"]["table_method"],
             ctl["pos"]["intersection"]))
    print("negative: C0 off=%d vs TABLE line=%d off=%d -> intersection=%d"
          % (ctl["neg"]["c0_off"], ctl["neg"]["table_line"],
             ctl["neg"]["table_off"], ctl["neg"]["intersection"]))
    print("bonus: same site at line grain -> %d ; at file grain -> %d"
          % (ctl["line_same"], ctl["file_same"]))

    fails = [n for n, ok, _d in SELFTEST if not ok]
    print("SELFTEST items=%d FAIL=%d %s"
          % (len(SELFTEST), len(fails),
             ("failed=" + ",".join(fails)) if fails else "failed=none"))
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
