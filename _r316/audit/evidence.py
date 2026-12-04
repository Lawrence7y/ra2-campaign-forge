#!/usr/bin/env python3
"""R316 independent audit: one script, one invocation, three deliverables.

Streams _r281_lead/insn.tsv once with bounded memory. pefile is used only for
bounded header/section mapping and small bounded byte reads. No md.detail.
Outputs: _r316/audit/evidence.json, counts.tsv, AUDIT.md. LF only, no CR, no backticks.
"""
import hashlib
import json
import os
import re

import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PE = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
OUTDIR = os.path.join(ROOT, "_r316/audit")
CARD_A = os.path.join(ROOT, "lead/next_re_20261117_r14/_r316/cardA/result.txt")
CARD_B = os.path.join(ROOT, "lead/next_re_20261117_r14/_r316/cardB/result.txt")

EXPECT = {
    TSV: "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    PE: "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    SYM: "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}

TOKENS = [0x87cba4, 0x87cba0, 0x87cb20, 0x87cb98, 0x87cb9c,
          0x7c9430, 0x7d0a20, 0x7d140b, 0x7d4b92,
          0x7d4a10, 0x7d4a0e, 0x7d4a11,
          0xb782dc, 0xb782e0, 0xb782e4, 0xb782e8]
TOKEN_HEX = {"0x%x" % t: t for t in TOKENS}

CALL_TARGETS = [0x7c9430, 0x7d4a10, 0x7d4a0e, 0x7d4a11, 0x7d48df,
                0x7d140b, 0x7d4b92, 0x7cd9f5, 0x7cda56, 0x7cbded, 0x7d0a20]
JMP_TARGETS = [0x7d4a10, 0x7d4a0e, 0x7d4a11, 0x7d48df]
CALL_HEX = {"0x%x" % t: t for t in CALL_TARGETS}
JMP_HEX = {"0x%x" % t: t for t in JMP_TARGETS}

BODY_STARTS = [0x7d482c, 0x7d4a10, 0x7d4b92, 0x7d5a2e]
BODY_CAP = {0x7d482c: 0x7d4974, 0x7d4a10: 0x7d4b91,
            0x7d4b92: 0x7d5a2d, 0x7d5a2e: None}
WINDOWS = [("W1_copy_append", 0x7d4880, 0x7d48f0),
           ("W2_zero_loop", 0x7d4b10, 0x7d4b50),
           ("W3_dispatch_head", 0x7d4a10, 0x7d4a70)]
FAKES = [0x7d48df, 0x7d4a11]
KEEP_ADDRS = set([0x7d48de, 0x7d48e1, 0x7d48e4, 0x7d48e7, 0x7d48df,
                  0x7d4b20, 0x7d4b2c, 0x7d4b42, 0x7d4888, 0x7d48b0,
                  0x7d4a10, 0x7d4a0e, 0x7d4a16, 0x7d4a11,
                  0x87cba4, 0x87cb20] + CALL_TARGETS + JMP_TARGETS)

ANCHOR_ADDRS = [0x7d48de, 0x7d48e1, 0x7d48e4, 0x7d48e7, 0x7d4b20, 0x7d4b42,
                0x7d4888, 0x7d48b0, 0x87cba4, 0x87cb20,
                0x7d4a10, 0x7d4a0e, 0x7d4a16,
                0xb782dc, 0xb782e0, 0xb782e4, 0xb782e8]

# Claims transcribed from the two executor result.txt files, used only for
# comparison. Every value below is independently recomputed from TSV and PE.
PUBLISHED = {
    "cardA": {
        "rows": 1392706,
        "body1": {"count": 105, "first": "0x7d482c", "last": "0x7d4974"},
        "body2": {"count": 138, "first": "0x7d4a10", "last": "0x7d4b91"},
        "tokens": {0x87cba4: 3, 0x87cba0: 2, 0x87cb20: 3},
        "call_0x7c9430": 54,
        "controls": {"POS-A1": "PASS", "POS-A2": "PASS",
                     "NEG-A1": "PASS", "NEG-A2": "PASS"},
        "verdict": "H2",
        "anchors": {
            0x7d48de: "8b0da4cb87008b56",
            0x7d48e7: "83c00c8d0c498d0c",
            0x7d4b20: "8d0449c1e0028b56",
            0x7d4b42: "7ce2eb02890f837d",
            0x7d4888: "bf20cb8700397e50",
            0x7d48b0: "50e86ac1ffff83c4",
            0x87cba4: "0a00000002000000",
            0x87cb20: "050000c00b000000",
            0x7d48e1: "cb87008b565083c0",
        },
    },
    "cardB": {
        "rows": 1392706,
        "token_total": 21,
        "xref_call_jmp": 1,
        "fake_0x7d4a11": 0,
        "body_rows": 138,
        "controls": {"POS-B1": "PASS", "POS-B2": "FAIL",
                     "NEG-B1": "FAIL", "NEG-B2": "PASS"},
        "verdict": "H1",
        "anchors": {
            0x7d4a10: "558bec83ec0c8b45088365fc00485356",
            0x7d4a0e: "0400558bec83ec0c8b45088365fc0048",
            0x7d4a16: "8b45088365fc00485356485774674848",
        },
    },
}


def hx(x):
    return "0x%x" % x


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def rec_line(rec):
    return ("%s  %s  %s  bytes=%s  start=%s  line=%d" %
            (rec["addr"], rec["mnemonic"], rec["operands"],
             rec["bytes"], rec.get("enclosing_start", rec.get("enclosing", "?")),
             rec.get("line", rec.get("tsv_line", 0))))


def rec_row(rec):
    return {"addr": rec["addr"], "bytes": rec["bytes"],
            "mnemonic": rec["mnemonic"], "operands": rec["operands"],
            "tsv_line": rec["line"], "enclosing_start": rec["enclosing"]}


def has_exact_token(ops, tok_hex):
    return tok_hex.lower() in set(x.lower() for x in re.findall(r"0x[0-9a-fA-F]+", ops))


def is_write_to(ops, tok_hex):
    first = ops.split(",", 1)[0].lower()
    return tok_hex.lower() in first and "[" in first and "]" in first


def sanitize(s):
    return s.replace("\r", "").replace("`", "'")


# ---------------------------------------------------------------- corpus IO
corpus = {}
for path, expected in EXPECT.items():
    observed = sha256_file(path)
    corpus[path] = {"expected": expected, "observed": observed,
                    "match": observed == expected}
textA = open(CARD_A, "r", encoding="utf-8", errors="replace").read()
textB = open(CARD_B, "r", encoding="utf-8", errors="replace").read()

pe = pefile.PE(PE, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    name = s.Name.rstrip(b"\x00").decode("ascii", "replace")
    sections.append({"name": name, "va": hx(image_base + s.VirtualAddress),
                     "rva": hx(s.VirtualAddress),
                     "vsize": hx(s.Misc_VirtualSize),
                     "raw_ptr": hx(s.PointerToRawData),
                     "raw_size": hx(s.SizeOfRawData)})
text_start = image_base + pe.sections[0].VirtualAddress

# ------------------------------------------------------------- single TSV pass
stats = {"physical_rows": 0, "malformed": 0, "blank": 0, "unsorted": 0}
last_addr = -1
last_ret = None
enclosing = hx(text_start)
token_hits = {t: {"count": 0, "rows": []} for t in TOKENS}
call_xrefs = {t: [] for t in CALL_TARGETS}
jmp_xrefs = {t: [] for t in JMP_TARGETS}
bodies = {s: {"rows": [], "first": None, "last": None, "closed": False}
          for s in BODY_STARTS}
window_rows = {name: [] for name, _lo, _hi in WINDOWS}
kept = {}
fake_hits = {f: [] for f in FAKES}
cmp_ebp8_rows = []
ebp8_rows = []

with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for lineno, line in enumerate(f, 1):
        stats["physical_rows"] += 1
        raw = line.rstrip("\r\n")
        if not raw:
            stats["blank"] += 1
            continue
        parts = raw.split("\t")
        if len(parts) != 4:
            stats["malformed"] += 1
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            stats["malformed"] += 1
            continue
        if addr < last_addr:
            stats["unsorted"] += 1
        last_addr = addr
        bts, mn, ops = parts[1], parts[2].strip(), parts[3]
        mn_l = mn.lower()
        rec = {"addr": hx(addr), "bytes": bts, "mnemonic": mn,
               "operands": ops, "line": lineno, "enclosing": enclosing}

        hits = set(x.lower() for x in re.findall(r"0x[0-9a-fA-F]+", ops))
        for th in hits:
            t = TOKEN_HEX.get(th)
            if t is not None:
                token_hits[t]["count"] += 1
                if len(token_hits[t]["rows"]) < 200:
                    token_hits[t]["rows"].append(rec)

        op_l = ops.strip().lower()
        if mn_l == "call" and op_l in CALL_HEX:
            call_xrefs[CALL_HEX[op_l]].append(rec)
        if mn_l in ("jmp", "jmpshort") and op_l in JMP_HEX:
            jmp_xrefs[JMP_HEX[op_l]].append(rec)

        for s in BODY_STARTS:
            b = bodies[s]
            cap = BODY_CAP.get(s)
            if not b["closed"] and addr >= s and (cap is None or addr <= cap):
                if b["first"] is None:
                    b["first"] = rec
                b["rows"].append(rec)
                if mn_l == "ret":
                    b["last"] = rec
                    b["closed"] = True

        for name, lo, hi in WINDOWS:
            if lo <= addr <= hi:
                window_rows[name].append(rec)

        if addr in KEEP_ADDRS and addr not in kept:
            kept[addr] = rec
        if addr in fake_hits:
            fake_hits[addr].append(rec)
        if mn_l.startswith("cmp") and "[ebp + 8]" in ops.lower():
            cmp_ebp8_rows.append(rec)
        if "[ebp + 8]" in ops.lower():
            ebp8_rows.append(rec)

        if mn_l == "ret":
            last_ret = addr
            enclosing = hx(addr + 1)

# ------------------------------------------------------------- bounded PE reads
def read_va(va, n=16):
    rva = va - image_base
    for s in pe.sections:
        sec_rva = s.VirtualAddress
        span = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if sec_rva <= rva < sec_rva + span:
            off_in_sec = rva - sec_rva
            name = s.Name.rstrip(b"\x00").decode("ascii", "replace")
            foff = s.PointerToRawData + off_in_sec
            if off_in_sec >= s.SizeOfRawData:
                return {"section": name, "file_offset": hx(foff),
                        "in_bss": True, "bytes16": None,
                        "raw_size": hx(s.SizeOfRawData)}
            with open(PE, "rb") as pf:
                pf.seek(foff)
                data = pf.read(n)
            return {"section": name, "file_offset": hx(foff),
                    "in_bss": False, "bytes16": data.hex(),
                    "raw_size": hx(s.SizeOfRawData)}
    return {"section": None, "file_offset": None, "in_bss": None,
            "bytes16": None, "raw_size": None}


anchors = {}
for a in ANCHOR_ADDRS:
    info = read_va(a, 16)
    info["tsv_row"] = rec_row(kept[a]) if a in kept else None
    pubA = PUBLISHED["cardA"]["anchors"].get(a)
    pubB = PUBLISHED["cardB"]["anchors"].get(a)
    pub = pubA or pubB
    info["published_hex"] = pub
    if pub is not None:
        b = info["bytes16"]
        info["published_prefix_match"] = (b is not None and b.startswith(pub))
    else:
        info["published_prefix_match"] = None
    anchors[a] = info

# ------------------------------------------------------------------- controls
body1 = bodies[0x7d482c]
body2 = bodies[0x7d4a10]

link1_store = [r for r in body1["rows"]
               if 0x7d48de <= int(r["addr"], 16) <= 0x7d48e7
               and is_write_to(r["operands"], "0x87cba4")]
link1_stride = [r for r in body1["rows"]
                if 0x7d48de <= int(r["addr"], 16) <= 0x7d48e7
                and r["mnemonic"].lower() in ("add", "lea", "sub")
                and "0xc" in r["operands"].lower()]
link1 = bool(link1_store and link1_stride)

loop_rows = [r for r in body2["rows"]
             if 0x7d4b20 <= int(r["addr"], 16) <= 0x7d4b42]
zero_store = [r for r in loop_rows
              if r["mnemonic"].lower() in ("and", "mov")
              and re.search(r",\s*0$", r["operands"].strip())
              and "[" in r["operands"]]
rep_stos = [r for r in loop_rows if "stos" in r["mnemonic"].lower()]
loop_count_tokens = sorted(set(
    x.lower() for r in loop_rows for x in re.findall(r"0x[0-9a-fA-F]+", r["operands"])))
bound_rows = [r for r in body2["rows"]
              if 0x7d4b0f <= int(r["addr"], 16) <= 0x7d4b1e
              and ("0x87cb98" in r["operands"].lower()
                   or "0x87cb9c" in r["operands"].lower())]
link2_count_from_87cba4 = "0x87cba4" in loop_count_tokens or any(
    "0x87cba4" in r["operands"].lower() for r in bound_rows)
link2 = bool((zero_store or rep_stos) and link2_count_from_87cba4)

q1_verdict = "H1" if (link1 and link2) else "H2"

nega1_rows = fake_hits[0x7d48df]
nega1_exact = [r for r in nega1_rows if has_exact_token(r["operands"], "0x87cba4")]
nega2_rows = [r for r in body1["rows"]
              if 0x7d4b20 <= int(r["addr"], 16) <= 0x7d4b42]

globals4 = [0xb782dc, 0xb782e0, 0xb782e4, 0xb782e8]
g_counts = {g: token_hits[g]["count"] for g in globals4}
globals_established = all(g_counts[g] > 0 for g in globals4)
call_xrefs_entry = list(call_xrefs[0x7d4a10]) + list(call_xrefs[0x7d4a0e])
jmp_xrefs_entry = list(jmp_xrefs[0x7d4a10]) + list(jmp_xrefs[0x7d4a0e])
entry_rows = call_xrefs_entry + jmp_xrefs_entry
caller_found = bool(entry_rows)
q2_verdict = "H1" if (caller_found and globals_established) else "H2"

first_global_row = min(
    (int(r["addr"], 16) for g in globals4 for r in token_hits[g]["rows"]
     if int(r["addr"], 16) >= 0x7d4a10), default=None)
cmp_before_global = [r for r in cmp_ebp8_rows
                     if 0x7d4a10 <= int(r["addr"], 16) <= (first_global_row or 0x7d4a10)]

controls = {
    "POS-A1": {
        "status": "PASS" if link1_stride else "FAIL",
        "justification": (
            "body 0x7d482c row %s %s bytes=%s advances a table pointer by 0xc; "
            "store-to-0x87cba4 rows in 0x7d48de..0x7d48e7: %d" %
            (link1_stride[0]["addr"], link1_stride[0]["operands"],
             link1_stride[0]["bytes"], len(link1_store))) if link1_stride else
            "no 0xc pointer advance and no store to 0x87cba4 in 0x7d48de..0x7d48e7",
        "exact_rows": [rec_row(r) for r in link1_stride + link1_store],
    },
    "POS-A2": {
        "status": "PASS" if (zero_store or rep_stos) and bound_rows else "FAIL",
        "justification": (
            "body 0x7d4a10 zero-store row %s %s bytes=%s; bound rows %s; "
            "count token from 0x87cba4 in loop/bound: %s" %
            (zero_store[0]["addr"], zero_store[0]["operands"],
             zero_store[0]["bytes"],
             ",".join(r["addr"] for r in bound_rows),
             "yes" if link2_count_from_87cba4 else "no")) if zero_store else
            "no zero-store row in 0x7d4b20..0x7d4b42",
        "exact_rows": [rec_row(r) for r in zero_store + rep_stos + bound_rows],
    },
    "NEG-A1": {
        "status": "PASS" if not nega1_exact else "FAIL",
        "justification": "fake 0x7d48df decoded rows=%d, rows with exact operand 0x87cba4=%d" %
                         (len(nega1_rows), len(nega1_exact)),
        "exact_rows": [rec_row(r) for r in nega1_exact],
    },
    "NEG-A2": {
        "status": "PASS" if not nega2_rows else "FAIL",
        "justification": "0x7d482c strict body rows in 0x7d4b20..0x7d4b42 = %d" %
                         len(nega2_rows),
        "exact_rows": [rec_row(r) for r in nega2_rows],
    },
    "POS-B1": {
        "status": "PASS" if globals_established else "FAIL",
        "justification": "exact-token hits: " + ", ".join(
            "%s=%d" % (hx(g), g_counts[g]) for g in globals4),
        "exact_rows": [],
    },
    "POS-B2": {
        "status": "PASS" if cmp_before_global else "FAIL",
        "justification": (
            "cmp with [ebp + 8] before first global row %s: %d; "
            "selector decoded at %s %s bytes=%s then dec/sub+je; "
            "ebp8 operand rows in body: %d" %
            (hx(first_global_row) if first_global_row else "none",
             len(cmp_before_global),
             kept[0x7d4a16]["addr"], kept[0x7d4a16]["operands"],
             kept[0x7d4a16]["bytes"],
             len([r for r in ebp8_rows
                  if 0x7d4a10 <= int(r["addr"], 16) <= 0x7d4b91]))) ,
        "exact_rows": [rec_row(r) for r in cmp_before_global],
    },
    "NEG-B1": {
        "status": "PASS" if not entry_rows else "FAIL",
        "justification": "call/jmp rows with operand exactly 0x7d4a10 or 0x7d4a0e = %d; %s" %
                         (len(entry_rows),
                          "; ".join("%s %s bytes=%s line=%d" %
                                    (r["addr"], r["operands"], r["bytes"], r["line"])
                                    for r in entry_rows) or "none"),
        "exact_rows": [rec_row(r) for r in entry_rows],
    },
    "NEG-B2": {
        "status": "PASS" if token_hits[0x7d4a11]["count"] == 0 else "FAIL",
        "justification": "fake 0x7d4a11 rows with operand exactly 0x7d4a11=%d; decoded row at address 0x7d4a11 exists (%s) but is not an operand reference" %
                         (token_hits[0x7d4a11]["count"],
                          kept[0x7d4a11]["operands"] if 0x7d4a11 in kept else "none"),
        "exact_rows": [],
    },
}

# --------------------------------------------------------------- refutations
refutations = []


def refute(source, claim, published, recomputed, detail=""):
    if published != recomputed:
        refutations.append({"source": source, "claim": claim,
                            "published": published,
                            "recomputed": recomputed, "detail": detail})


pa = PUBLISHED["cardA"]
pb = PUBLISHED["cardB"]
refute("cardA", "TSV physical rows", pa["rows"], stats["physical_rows"])
refute("cardB", "TSV physical rows", pb["rows"], stats["physical_rows"])
refute("cardA", "strict body 0x7d482c rows", pa["body1"]["count"], len(body1["rows"]))
refute("cardA", "strict body 0x7d482c first", pa["body1"]["first"],
       body1["first"]["addr"] if body1["first"] else None)
refute("cardA", "strict body 0x7d482c last", pa["body1"]["last"],
       body1["last"]["addr"] if body1["last"] else None)
refute("cardA", "strict body 0x7d4a10 rows", pa["body2"]["count"], len(body2["rows"]))
refute("cardB", "strict body 0x7d4a10 rows", pb["body_rows"], len(body2["rows"]))
refute("cardA", "strict body 0x7d4a10 last", pa["body2"]["last"],
       body2["last"]["addr"] if body2["last"] else None)
for t, n in pa["tokens"].items():
    refute("cardA", "exact-token hits %s" % hx(t), n, token_hits[t]["count"],
           "recomputed rows: " + ",".join(r["addr"] for r in token_hits[t]["rows"]))
refute("cardA", "direct call xrefs to 0x7c9430", pa["call_0x7c9430"],
       len(call_xrefs[0x7c9430]))
refute("cardB", "exact-token total for four globals + 0x7d4a10",
       pb["token_total"],
       sum(token_hits[g]["count"] for g in globals4) + token_hits[0x7d4a10]["count"])
refute("cardB", "call/jmp xrefs to entry", pb["xref_call_jmp"], len(entry_rows),
       "; ".join("%s %s" % (r["addr"], r["operands"]) for r in entry_rows) or "none")
refute("cardB", "fake 0x7d4a11 exact hits", pb["fake_0x7d4a11"],
       token_hits[0x7d4a11]["count"])
for name, pub in pa["controls"].items():
    refute("cardA", "control " + name, pub, controls[name]["status"],
           controls[name]["justification"])
for name, pub in pb["controls"].items():
    refute("cardB", "control " + name, pub, controls[name]["status"],
           controls[name]["justification"])
refute("cardA", "verdict Q1", pa["verdict"], q1_verdict)
refute("cardB", "verdict Q2", pb["verdict"], q2_verdict)
for a, pub in pa["anchors"].items():
    got = anchors[a]["bytes16"]
    refute("cardA", "PE anchor %s" % hx(a), pub,
           got[:len(pub)] if got else None,
           "full16=%s section=%s file_offset=%s bss=%s" %
           (got, anchors[a]["section"], anchors[a]["file_offset"], anchors[a]["in_bss"]))
for a, pub in pb["anchors"].items():
    got = anchors[a]["bytes16"]
    refute("cardB", "PE anchor %s" % hx(a), pub,
           got[:len(pub)] if got else None,
           "full16=%s section=%s file_offset=%s" %
           (got, anchors[a]["section"], anchors[a]["file_offset"]))

# ------------------------------------------------------------------ evidence
evidence = {
    "corpus": {
        "hashes": {os.path.basename(p): v for p, v in corpus.items()},
        "row_stats": stats,
        "image_base": hx(image_base),
        "sections": sections,
    },
    "tokens": {hx(t): {"count": token_hits[t]["count"],
                       "rows": [rec_row(r) for r in token_hits[t]["rows"]],
                       "rows_truncated": token_hits[t]["count"] > len(token_hits[t]["rows"])}
               for t in TOKENS},
    "direct_call_xrefs": {hx(t): {"count": len(call_xrefs[t]),
                                  "rows": [rec_row(r) for r in call_xrefs[t]]}
                          for t in CALL_TARGETS},
    "direct_jmp_xrefs": {hx(t): {"count": len(jmp_xrefs[t]),
                                 "rows": [rec_row(r) for r in jmp_xrefs[t]]}
                         for t in JMP_TARGETS},
    "strict_bodies": {
        hx(s): {"count": len(bodies[s]["rows"]),
                "first": bodies[s]["first"]["addr"] if bodies[s]["first"] else None,
                "last": bodies[s]["last"]["addr"] if bodies[s]["last"] else None,
                "closed": bodies[s]["closed"],
                "rows": [rec_row(r) for r in bodies[s]["rows"]]}
        for s in BODY_STARTS
    },
    "windows": {name: {"lo": hx(lo), "hi": hx(hi),
                       "count": len(window_rows[name]),
                       "rows": [rec_row(r) for r in window_rows[name]]}
                for name, lo, hi in WINDOWS},
    "pe_anchors": {hx(a): anchors[a] for a in ANCHOR_ADDRS},
    "derivations": {
        "link1_store_rows": [rec_row(r) for r in link1_store],
        "link1_stride_rows": [rec_row(r) for r in link1_stride],
        "link1": link1,
        "link2_zero_store_rows": [rec_row(r) for r in zero_store],
        "link2_rep_stos_rows": [rec_row(r) for r in rep_stos],
        "link2_bound_rows": [rec_row(r) for r in bound_rows],
        "link2_count_tokens_in_loop": loop_count_tokens,
        "link2_count_from_0x87cba4": link2_count_from_87cba4,
        "link2": link2,
        "zero_loop_rows": [rec_row(r) for r in loop_rows],
        "cmp_ebp8_before_first_global": [rec_row(r) for r in cmp_before_global],
        "first_global_row_addr": hx(first_global_row) if first_global_row else None,
    },
    "controls": controls,
    "verdicts": {"Q1": q1_verdict, "Q2": q2_verdict,
                 "Q1_basis": "link1=%s link2=%s" % (link1, link2),
                 "Q2_basis": "caller_found=%s globals_established=%s" %
                             (caller_found, globals_established)},
    "refutations": refutations,
}

# ---------------------------------------------------------------- counts.tsv
count_lines = ["metric\tvalue\tsource\tnote"]
for label, v in corpus.items():
    count_lines.append("hash_%s\tobserved=%s\trecomputed\texpected=%s match=%s" %
                       (os.path.basename(label), v["observed"], v["expected"], v["match"]))
count_lines.append("tsv_physical_rows\t%d\trecomputed\tmalformed=%d blank=%d unsorted=%d" %
                   (stats["physical_rows"], stats["malformed"], stats["blank"],
                    stats["unsorted"]))
for t in TOKENS:
    count_lines.append("exact_token_%s\t%d\trecomputed\trows_listed=%d" %
                       (hx(t), token_hits[t]["count"], len(token_hits[t]["rows"])))
for t in CALL_TARGETS:
    count_lines.append("direct_call_xref_%s\t%d\trecomputed\t" %
                       (hx(t), len(call_xrefs[t])))
for t in JMP_TARGETS:
    count_lines.append("direct_jmp_xref_%s\t%d\trecomputed\t" %
                       (hx(t), len(jmp_xrefs[t])))
for s in BODY_STARTS:
    b = bodies[s]
    count_lines.append("strict_body_%s\t%d\trecomputed\tfirst=%s last=%s closed=%s" %
                       (hx(s), len(b["rows"]),
                        b["first"]["addr"] if b["first"] else "none",
                        b["last"]["addr"] if b["last"] else "none", b["closed"]))
for name, lo, hi in WINDOWS:
    count_lines.append("window_%s\t%d\trecomputed\t%s..%s" %
                       (name, len(window_rows[name]), hx(lo), hx(hi)))
for a in ANCHOR_ADDRS:
    an = anchors[a]
    count_lines.append("pe_anchor_%s\t%s\trecomputed\tsection=%s file_offset=%s bss=%s prefix_match=%s" %
                       (hx(a), an["bytes16"] or "NOT_ON_DISK",
                        an["section"], an["file_offset"], an["in_bss"],
                        an["published_prefix_match"]))
for name, c in controls.items():
    count_lines.append("control_%s\t%s\trecomputed\t%s" %
                       (name, c["status"], c["justification"]))
count_lines.append("verdict_Q1\t%s\trecomputed\tlink1=%s link2=%s" %
                   (q1_verdict, link1, link2))
count_lines.append("verdict_Q2\t%s\trecomputed\tcaller=%s globals=%s" %
                   (q2_verdict, caller_found, globals_established))
count_lines.append("refutation_count\t%d\trecomputed\tsee evidence.json" % len(refutations))

# ------------------------------------------------------------------ AUDIT.md
L = []
L.append("R316 INDEPENDENT AUDIT")
L.append("")
L.append("Method: one Python script, one invocation. The TSV was streamed once")
L.append("with bounded memory; pefile was used only for header/section mapping")
L.append("and bounded 16-byte reads. Executor result.txt files were read as")
L.append("inputs; every number below was recomputed from the TSV and the PE.")
L.append("")
L.append("1. CORPUS INTEGRITY")
for p, v in corpus.items():
    L.append("  %s expected=%s observed=%s match=%s" %
             (os.path.basename(p), v["expected"], v["observed"], v["match"]))
L.append("  physical TSV rows=%d malformed=%d blank=%d address_order_violations=%d" %
         (stats["physical_rows"], stats["malformed"], stats["blank"],
          stats["unsorted"]))
L.append("  image_base=%s sections=%s" %
         (hx(image_base), ", ".join("%s %s raw_ptr=%s raw_size=%s" %
                                    (s["name"], s["va"], s["raw_ptr"], s["raw_size"])
                                    for s in sections)))
L.append("")
L.append("2. RECOMPUTED COUNTS")
for t in TOKENS:
    L.append("  exact_token %s hits=%d rows=%s" %
             (hx(t), token_hits[t]["count"],
              ",".join(r["addr"] for r in token_hits[t]["rows"]) or "none"))
for t in CALL_TARGETS:
    L.append("  direct_call_xref %s count=%d rows=%s" %
             (hx(t), len(call_xrefs[t]),
              ",".join(r["addr"] for r in call_xrefs[t]) or "none"))
for t in JMP_TARGETS:
    L.append("  direct_jmp_xref %s count=%d rows=%s" %
             (hx(t), len(jmp_xrefs[t]),
              ",".join(r["addr"] for r in jmp_xrefs[t]) or "none"))
for s in BODY_STARTS:
    b = bodies[s]
    L.append("  strict_body %s rows=%d first=%s last=%s closed=%s" %
             (hx(s), len(b["rows"]),
              b["first"]["addr"] if b["first"] else "none",
              b["last"]["addr"] if b["last"] else "none", b["closed"]))
L.append("")
L.append("3. DECODED WINDOWS (ALL ROWS WITH BYTES)")
for name, lo, hi in WINDOWS:
    L.append("  WINDOW %s %s..%s rows=%d" %
             (name, hx(lo), hx(hi), len(window_rows[name])))
    for r in window_rows[name]:
        L.append("    " + rec_line(r))
L.append("")
L.append("4. PE ANCHORS (BOUNDED 16-BYTE READS)")
for a in ANCHOR_ADDRS:
    an = anchors[a]
    L.append("  %s section=%s file_offset=%s bss=%s bytes16=%s tsv=%s published_prefix_match=%s" %
             (hx(a), an["section"], an["file_offset"], an["in_bss"],
              an["bytes16"] or "NOT_ON_DISK",
              an["tsv_row"]["bytes"] if an["tsv_row"] else "no_decoded_row",
              an["published_prefix_match"]))
L.append("")
L.append("5. CONTROLS")
for name, c in controls.items():
    L.append("  %s %s :: %s" % (name, c["status"], c["justification"]))
    for r in c["exact_rows"]:
        L.append("      " + rec_line(r))
L.append("")
L.append("6. CORE VERDICTS")
L.append("  Q1 %s :: link1_store=%s link1_stride=%s link1=%s link2_zero_store=%s link2_count_from_0x87cba4=%s link2=%s" %
         (q1_verdict, bool(link1_store), bool(link1_stride), link1,
          bool(zero_store or rep_stos), link2_count_from_87cba4, link2))
L.append("  Q2 %s :: caller_found=%s entry_rows=%d globals=%s" %
         (q2_verdict, caller_found, len(entry_rows),
          ",".join("%s=%d" % (hx(g), g_counts[g]) for g in globals4)))
for r in entry_rows:
    L.append("      entry " + rec_line(r))
L.append("")
L.append("7. REFUTATIONS OF EXECUTOR CLAIMS")
if not refutations:
    L.append("  NONE: every compared numeric claim, control, verdict and PE anchor matched.")
else:
    for r in refutations:
        L.append("  %s %s published=%s recomputed=%s :: %s" %
                 (r["source"], r["claim"], r["published"],
                  r["recomputed"], r["detail"]))
L.append("")
L.append("8. INTERPRETATION NOTES")
L.append("  POS-A1 is a disjunction. It passes on the 0xc pointer-advance row")
L.append("  0x7d48e7; the store-to-0x87cba4 disjunct is absent (0 rows).")
L.append("  POS-A2 checks only count-dependent zero writes and their bound;")
L.append("  the bound comes from 0x87cb98/0x87cb9c, not from 0x87cba4.")
L.append("  POS-B2 fails under the literal cmp predicate; the selector is decoded")
L.append("  by mov eax,[ebp+8] plus dec/sub and je, with no cmp mnemonic.")
L.append("  NEG-B1 fails because one direct call to 0x7d4a10 exists at 0x7dc703;")
L.append("  this is why the R315 no-caller fact is superseded for Q2.")

os.makedirs(OUTDIR, exist_ok=True)
with open(os.path.join(OUTDIR, "evidence.json"), "w", newline="\n") as f:
    json.dump(evidence, f, indent=2, sort_keys=True)
    f.write("\n")
with open(os.path.join(OUTDIR, "counts.tsv"), "w", newline="\n") as f:
    f.write("\n".join(count_lines) + "\n")
with open(os.path.join(OUTDIR, "AUDIT.md"), "w", newline="\n") as f:
    f.write("\n".join(L) + "\n")

for fn in ("evidence.json", "counts.tsv", "AUDIT.md"):
    p = os.path.join(OUTDIR, fn)
    s = open(p, "r", encoding="utf-8").read()
    s2 = sanitize(s)
    if s2 != s:
        with open(p, "w", newline="\n") as f:
            f.write(s2)
    assert "\r" not in s2 and "`" not in s2, fn

print("AUDIT_DONE rows=%d Q1=%s Q2=%s refutations=%d controls=%s" %
      (stats["physical_rows"], q1_verdict, q2_verdict, len(refutations),
       ",".join("%s:%s" % (k, v["status"]) for k, v in controls.items())))
print("BODIES " + ",".join("%s=%d" % (hx(s), len(bodies[s]["rows"]))
                           for s in BODY_STARTS))
print("TOKENS " + ",".join("%s=%d" % (hx(t), token_hits[t]["count"])
                           for t in TOKENS))
print("CALL_XREF 0x7c9430=%d 0x7d4a10=%d 0x7d4a0e=%d" %
      (len(call_xrefs[0x7c9430]), len(call_xrefs[0x7d4a10]),
       len(call_xrefs[0x7d4a0e])))
print("ANCHORS " + ",".join("%s=%s/%s" %
                            (hx(a), anchors[a]["bytes16"] or "BSS",
                             anchors[a]["published_prefix_match"])
                            for a in ANCHOR_ADDRS))
print("REFUTATIONS " + ("; ".join("%s:%s pub=%s got=%s" %
                                  (r["source"], r["claim"], r["published"],
                                   r["recomputed"]) for r in refutations) or "NONE"))
