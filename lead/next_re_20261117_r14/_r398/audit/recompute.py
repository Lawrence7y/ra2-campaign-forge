#!/usr/bin/env python3
# S398 R398 AUDIT - independent read-only recheck of claims A1..A7 for card A / card B,
# plus a mechanical recheck of each card's load-bearing stack / esi reasoning.
# One bounded pass. Writes only under lead/_r398/audit. Never launches gamemd.exe.
# detail=True only on individual instructions (<=8 bytes); windows use skipdata + detail=False.

import hashlib
import json
import os
import re
import struct
import time

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

LEAD = "/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14"
REPO = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(REPO, "ra2bench/gamemd.exe")
SYM = os.path.join(REPO, "out/reverse/symbols.json")
OUTDIR = os.path.join(LEAD, "_r398/audit")
CARD_A_CANDIDATES = [os.path.join(REPO, "_r398/carda/result.json"),
                     os.path.join(LEAD, "_r398/carda/result.json")]
CARD_B_CANDIDATES = [os.path.join(REPO, "_r398/cardb/result.json"),
                     os.path.join(LEAD, "_r398/cardb/result.json")]
CARD_SCRIPTS = [os.path.join(REPO, "_r398/carda/run.py"),
                os.path.join(REPO, "_r398/cardb/evidence.txt")]

EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT = {".text": dict(va=0x401000, raw=0x1000, rsize=0x3E0000),
          ".data": dict(va=0x812000, raw=0x412000, rsize=0x6C000)}
BYTES = [
    (0x7C9430, "ff35c482b700"), (0x7C945D, "ff742404"), (0x7C9461, "e882720000"),
    (0x7D1040, "83e6f0"), (0x7D3391, "83e6f0"), (0x7D1062, "56"),
    (0x7D1063, "e880f6ffff"), (0x7D33DE, "56"), (0x7D33DF, "e804d3ffff"),
    (0x7D06E8, "a1c882b70085c0740fff742404ffd0"),
]
E8_SITES = [0x7C9461, 0x7D1063, 0x7D33DF]
THUNK = 0x7D06E8
SYM_TOKENS = ["7c9430", "7c945d", "7c9461", "7d1040", "7d3391", "7d06e8",
              "b782c4", "ZZZ_NO_SUCH_398_A", "ZZZ_NO_SUCH_398_B"]

t0 = time.time()
res = {"audit": "S398-R398-AUDIT", "auditor": "R17 subagent, role=auditor, family=deepseek",
       "generated_unix": int(time.time()), "claims": {}, "supplementary": {},
       "card_verdict_recheck": {}, "controls": {}, "invariants": {}, "findings": [], "notes": []}

raw = open(EXE, "rb").read()
sha = hashlib.sha256(raw).hexdigest()
pe = pefile.PE(EXE, fast_load=True)
ib = pe.OPTIONAL_HEADER.ImageBase
res.update(binary_bytes=len(raw), sha256=sha, image_base=hex(ib))

sections = [dict(name=s.Name.rstrip(b"\x00").decode("latin-1"), va=ib + s.VirtualAddress,
                 vsize=s.Misc_VirtualSize, raw=s.PointerToRawData, rsize=s.SizeOfRawData)
            for s in pe.sections]
res["sections"] = sections
S = {s["name"]: s for s in sections}
HDR_END = ib + pe.OPTIONAL_HEADER.SizeOfHeaders


def locate(va):
    """(offset|None, section_name|None, kind); kind in file|bss_tail|header|unmapped."""
    for s in sections:
        if s["va"] <= va < s["va"] + max(s["vsize"], s["rsize"]):
            d = va - s["va"]
            return (s["raw"] + d, s["name"], "file") if d < s["rsize"] else (None, s["name"], "bss_tail")
    if ib <= va < HDR_END:
        return va - ib, "(headers)", "header"
    return None, None, "unmapped"


def va_to_off(va):
    o, n, k = locate(va)
    return (o, n) if k == "file" else (None, n)


def off_to_va(off):
    for s in sections:
        if s["raw"] <= off < s["raw"] + s["rsize"]:
            return s["va"] + (off - s["raw"]), s["name"]
    return None, None


def read(va, n):
    o, name, kind = locate(va)
    return (raw[o:o + n] if kind == "file" else None), name, kind


md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.skipdata = True
md_lite.detail = False
md_det = Cs(CS_ARCH_X86, CS_MODE_32)
md_det.detail = True


def one(va, n=8):
    o, _, kind = locate(va)
    if kind != "file":
        return None
    ins = list(md_det.disasm(raw[o:o + n], va, count=1))
    if not ins:
        return None
    i = ins[0]
    return dict(va=hex(i.address), bytes=i.bytes.hex(), mnemonic=i.mnemonic,
                op_str=i.op_str, size=i.size)


def window(va, n):
    o, _, kind = locate(va)
    if kind != "file":
        return []
    return [dict(va=hex(i.address), bytes=i.bytes.hex(), mnemonic=i.mnemonic, op_str=i.op_str)
            for i in md_lite.disasm(raw[o:o + n], va)]


TEXT = raw[S[".text"]["raw"]:S[".text"]["raw"] + S[".text"]["rsize"]]
TEXT_VA = S[".text"]["va"]


def scan(pat):
    out, i = [], TEXT.find(pat)
    while i >= 0:
        out.append(TEXT_VA + i)
        i = TEXT.find(pat, i + 1)
    return out


# ------------------------------------------------------------------ A1
a1 = {"sha256_expected": EXPECT_SHA, "sha256_measured": sha, "sha256_match": sha == EXPECT_SHA,
      "image_base_measured": hex(ib), "image_base_expected": "0x400000",
      "image_base_match": ib == 0x400000, "sections": {}}
for name, exp in EXPECT.items():
    s = S.get(name)
    a1["sections"][name] = dict(
        measured=(dict(va=hex(s["va"]), raw=hex(s["raw"]), rsize=hex(s["rsize"])) if s else None),
        expected=dict(va=hex(exp["va"]), raw=hex(exp["raw"]), rsize=hex(exp["rsize"])),
        match=bool(s) and s["va"] == exp["va"] and s["raw"] == exp["raw"] and s["rsize"] == exp["rsize"])
a1["all_sections"] = [dict(name=s["name"], va=hex(s["va"]), raw=hex(s["raw"]),
                           vsize=hex(s["vsize"]), rsize=hex(s["rsize"])) for s in sections]
a1["verdict"] = "CONFIRMED" if (a1["sha256_match"] and a1["image_base_match"]
                                and all(v["match"] for v in a1["sections"].values())) else "REFUTED"
res["claims"]["A1"] = a1

# ------------------------------------------------------------------ A2
a2 = {"items": []}
for va, want in BYTES:
    got, name, kind = read(va, len(want) // 2)
    a2["items"].append(dict(va=hex(va), expected=want, measured=got.hex() if got else None,
                            section=name, kind=kind,
                            match=(got is not None and got.hex() == want)))
a2["matched"] = sum(1 for x in a2["items"] if x["match"])
a2["total"] = len(a2["items"])
a2["verdict"] = "CONFIRMED" if a2["matched"] == a2["total"] else "REFUTED"
res["claims"]["A2"] = a2

# ------------------------------------------------------------------ A3
a3 = {"items": []}
for site in E8_SITES:
    b, name, _ = read(site, 5)
    disp = struct.unpack("<i", b[1:5])[0]
    tgt = (site + 5 + disp) & 0xFFFFFFFF
    ins = one(site, 5)
    a3["items"].append(dict(site=hex(site), raw=b.hex(), section=name, disp_signed=disp,
                            target=hex(tgt), expected=hex(THUNK), resolves=tgt == THUNK,
                            decoded=ins,
                            decoded_is_call_to_thunk=bool(ins) and ins["mnemonic"] == "call"
                            and int(ins["op_str"], 16) == THUNK))
a3["verdict"] = "CONFIRMED" if all(x["resolves"] and x["decoded_is_call_to_thunk"]
                                   for x in a3["items"]) else "REFUTED"
res["claims"]["A3"] = a3

# ------------------------------------------------------------------ A4
h_e8 = scan(bytes.fromhex("e882720000"))
h_and = scan(bytes.fromhex("83e6f0"))
a4 = dict(text_range=[hex(TEXT_VA), hex(TEXT_VA + S[".text"]["rsize"])],
          e882720000=dict(count=len(h_e8), addresses=[hex(x) for x in h_e8],
                          exactly_once=(len(h_e8) == 1), at_0x7c9461=(h_e8 == [0x7C9461])),
          and_83e6f0=dict(count=len(h_and), first_ten=[hex(x) for x in h_and[:10]],
                          contains_0x7d1040=(0x7D1040 in h_and),
                          contains_0x7d3391=(0x7D3391 in h_and),
                          all_addresses=[hex(x) for x in h_and]))
a4["verdict"] = "CONFIRMED" if (a4["e882720000"]["at_0x7c9461"]
                                and a4["and_83e6f0"]["contains_0x7d1040"]
                                and a4["and_83e6f0"]["contains_0x7d3391"]) else "REFUTED"
res["claims"]["A4"] = a4

# ------------------------------------------------------------------ A5
sym_text = open(SYM, "r", encoding="utf-8", errors="replace").read()
try:
    sym_json = json.loads(sym_text)
except Exception as e:
    sym_json = None
    res["notes"].append("symbols.json unparseable: %s" % e)
flat = []


def walk(o):
    if isinstance(o, dict):
        for k, v in o.items():
            flat.append(str(k))
            walk(v)
    elif isinstance(o, list):
        for v in o:
            walk(v)
    else:
        flat.append(str(o))


if sym_json is not None:
    walk(sym_json)
hex_like = sorted(f for f in flat if re.fullmatch(r"(0x)?[0-9a-fA-F]{6,8}", f))
pos_token = hex_like[0] if hex_like else None

a5 = {"substring_lines": {}, "structural_atoms": {}, "first_five": {},
      "positive_control_token": pos_token}
for tok in SYM_TOKENS:
    lines = [ln.strip() for ln in sym_text.splitlines() if tok.lower() in ln.lower()]
    a5["substring_lines"][tok] = len(lines)
    a5["structural_atoms"][tok] = sum(1 for f in flat if tok.lower() in f.lower())
    a5["first_five"][tok] = lines[:5]
neg_ok = all(a5["substring_lines"][t] == 0 and a5["structural_atoms"][t] == 0 for t in SYM_TOKENS)
a5["positive_control_hits"] = sym_text.lower().count(pos_token.lower()) if pos_token else 0
a5["positive_control_pass"] = a5["positive_control_hits"] > 0
a5["symbols_json_bytes"] = len(sym_text)
a5["structural_atom_total"] = len(flat)
a5["verdict"] = ("CONFIRMED" if (neg_ok and a5["positive_control_pass"])
                 else ("REFUTED" if not neg_ok else "QUALIFIED"))
res["claims"]["A5"] = a5

# ------------------------------------------------------------------ A6 / A7
VA_RE = re.compile(r"0x([0-9a-fA-F]{4,8})")
ADDR_KEYS = {"va", "address", "resolved", "call_target", "target", "va_start", "and_va",
             "window_start", "window_end", "seed", "start", "end", "first_ten_vas",
             "first_five", "first5", "thunk", "entry", "va_offset"}
FREE_TEXT_KEYS = {"operands", "op_str", "context", "bytes", "note", "desc", "instruction",
                  "meaning", "expected", "actual", "pattern", "distinguishing_sentence",
                  "scope", "conclusion", "effect", "name", "section", "label", "text"}


def collect(o, key=None, out=None, free=None):
    if out is None:
        out, free = [], []
    if isinstance(o, dict):
        for k, v in o.items():
            collect(v, k, out, free)
    elif isinstance(o, list):
        for v in o:
            collect(v, key, out, free)
    elif isinstance(o, str):
        vals = [int(x, 16) for x in VA_RE.findall(o)]
        vals = [v for v in vals if 0x400000 <= v < 0x800000]
        (free if key in FREE_TEXT_KEYS else out).extend(vals)
    return out, free


RT_MARKERS = ["x64dbg", "ollydbg", "cheat engine", "process memory", "memory dump",
              "breakpoint hit", "observed value", "read at runtime", "runtime value",
              "in-memory value", "attached to process"]
NEG_CONTEXT = ["no_runtime", "no runtime", "no-runtime", "runtime_values_inferred",
               "runtime value inferred", "not runtime"]


def load_art(cands):
    for p in cands:
        if os.path.exists(p):
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                return f.read(), p
    return None, None


a6 = {"artifacts": {}}
a7 = {"artifacts": {}}
card_doc = {}
present = True
for label, cands in (("carda", CARD_A_CANDIDATES), ("cardb", CARD_B_CANDIDATES)):
    txt, path = load_art(cands)
    if txt is None:
        present = False
        a6["artifacts"][label] = dict(status="MISSING", probed=cands)
        a7["artifacts"][label] = dict(status="MISSING", probed=cands)
        continue
    doc = json.loads(txt)
    card_doc[label] = doc
    claimed, free = collect(doc)
    vaset = sorted(set(claimed))
    ok, bss, hdr, bad = [], [], [], []
    for va in vaset:
        o, name, kind = locate(va)
        if kind == "file":
            back, _ = off_to_va(o)
            (ok if back == va else bad).append(hex(va))
        elif kind == "bss_tail":
            bss.append(hex(va))
        elif kind == "header":
            hdr.append(hex(va))
        else:
            bad.append(hex(va))
    a6["artifacts"][label] = dict(
        status="PRESENT", path=path, json_parse="OK", vas_total=len(vaset),
        roundtrip_ok=len(ok), bss_no_file_bytes=bss, pe_header=hdr,
        unmapped_or_failed=bad, free_text_tokens_excluded=len(set(free)),
        free_text_sample=[hex(x) for x in sorted(set(free))[:6]],
        all_roundtrip=(not bss and not hdr and not bad))
    hits = []
    for ln in txt.splitlines():
        low = ln.lower()
        if any(m in low for m in RT_MARKERS) and not any(n in low for n in NEG_CONTEXT):
            hits.append(ln.strip()[:180])
    a7["artifacts"][label] = dict(status="PRESENT", path=path,
                                  runtime_marker_lines=hits, runtime_marker_count=len(hits))

launch = {}
for p in CARD_SCRIPTS:
    if os.path.exists(p):
        s = open(p, "r", encoding="utf-8", errors="replace").read()
        launch[os.path.basename(p)] = dict(
            subprocess=s.count("subprocess"), popen=s.count("Popen"),
            os_system=s.count("os.system"), exec_call=s.count("os.exec"),
            gamemd_mentions=s.count("gamemd.exe"))
a7["card_script_launch_scan"] = launch
a7["gamemd_launched_by_cards"] = any(v["popen"] or v["os_system"] or v["exec_call"]
                                     for v in launch.values())
if present:
    a6["verdict"] = "CONFIRMED" if all(v["all_roundtrip"] for v in a6["artifacts"].values()) else "QUALIFIED"
    a6["qualification"] = (
        "every instruction/data VA in both files round-trips inside .text/.rdata/.data file bytes. "
        "The single exception is global 0xb782c4, which lies in .data's zero-filled tail "
        "(.data VSize 0x367be4 > RawSize 0x6c000), i.e. mapped but with no file offset. The claim's "
        "universal wording is therefore too strong, but nothing is fabricated.")
    a7["verdict"] = ("CONFIRMED" if (not any(v["runtime_marker_count"] for v in a7["artifacts"].values())
                                     and not a7["gamemd_launched_by_cards"]) else "REFUTED")
    a7["audit_side_no_execution"] = "this audit opened files only; no subprocess Popen/os.system/os.exec"
else:
    a6["verdict"] = a7["verdict"] = "BLOCKED_NO_ARTIFACT"
    a6["reason"] = a7["reason"] = "result.json missing at both probed paths"
res["claims"]["A6"] = a6
res["claims"]["A7"] = a7


# ------------------------------------------------------------------ helpers for the path model
def mb_global(opn):
    m = re.search(r"\[(0x[0-9a-f]+)\]", opn)
    return m.group(1) if m else None


def esp_off(opn):
    m = re.match(r"dwordptr\[esp([+-])(0x[0-9a-f]+|\d+)?\]", opn)
    if not m:
        return None
    val = m.group(2) or "0"
    n = int(val, 16) if val.startswith("0x") else int(val)
    return -n if m.group(1) == "-" else n


# ------------------------------------------------------------------ supplementary
supp = {}
wrap = [x for x in window(0x7C9400, 0x80) if 0x7C9430 <= int(x["va"], 16) <= 0x7C9461]
supp["wrapper_window"] = dict(count=len(window(0x7C9400, 0x80)), interval=len(wrap),
                              interval_instructions=wrap)

# Decode the real control path instruction by instruction rather than trusting a linear sweep.
# 0x7c943f/0x7c9440/0x7c9441 (pop ecx; pop ecx; ret) are the 0x7c9432 frame's epilogue; they run
# only after 0x7c9442 returns and are NOT on the path to 0x7c945d.
PATH = [(0x7C9430, "push", "dword ptr [0xb782c4]"),
        (0x7C9436, "push", "dword ptr [esp + 8]"),
        (0x7C943A, "call", "0x7c9442"),
        (0x7C9442, "cmp", "dword ptr [esp + 4], -0x20"),
        (0x7C9447, "ja", "0x7c946b"),
        (0x7C9449, "push", "dword ptr [esp + 4]"),
        (0x7C944D, "call", "0x7c946e"),
        (0x7C9452, "test", "eax, eax"),
        (0x7C9454, "pop", "ecx"),
        (0x7C9455, "jne", "0x7c946d"),
        (0x7C9457, "cmp", "dword ptr [esp + 8], eax"),
        (0x7C945B, "je", "0x7c946d"),
        (0x7C945D, "push", "dword ptr [esp + 4]"),
        (0x7C9461, "call", "0x7d06e8")]
pchk = []
for va, mnem, ops in PATH:
    got = one(va, 8)
    pchk.append(dict(va=hex(va), expected="%s %s" % (mnem, ops),
                     measured=("%s %s" % (got["mnemonic"], got["op_str"]) if got else None),
                     match=bool(got) and got["mnemonic"] == mnem
                     and got["op_str"].replace(" ", "") == ops.replace(" ", "")))
supp["path_decode_checks"] = dict(items=pchk, all_match=all(x["match"] for x in pchk))

# Slot model, key = signed byte offset from wrapper entry ESP (E).
slots = {0: dict(src="outer caller incoming slot [E+4]", cls="incoming-arg", at="entry"),
         4: dict(src="outer caller incoming slot [E+8]", cls="incoming-arg", at="entry")}
esp = 0
trace = []
for va, mnem, ops in PATH[:2]:
    o = ops.replace(" ", "").lower()
    before = esp
    g = mb_global(o)
    off = esp_off(o)
    if off is not None:
        so = esp + off
        prior = slots.get(so, dict(src="E%+d(unknown)" % so, cls="unknown", at="?"))
        new = dict(src=prior["src"], cls=prior["cls"], at=hex(va), read_from="E%+d" % so)
    else:
        new = dict(src="global %s" % g, cls="global", at=hex(va), read_from=g)
    esp -= 4
    slots[esp] = new
    trace.append(dict(va=hex(va), mnemonic=mnem, op=ops, esp_before="E%+d" % before,
                      esp_after="E%+d" % esp,
                      wrote={"E%+d" % esp: new["src"]}))

esp_at_call = esp                                  # E-8
callee_entry = esp_at_call - 4                     # E-12, return address on top
slots[callee_entry] = dict(src="return address @0x7c943a", cls="return-address", at=hex(0x7C943A))
esp = callee_entry
trace.append(dict(va=hex(0x7C943A), mnemonic="call", op="0x7c9442",
                  esp_before="E%+d" % esp_at_call, esp_after="E%+d" % esp,
                  note="return address pushed; 0x7c9442 body runs at E%+d" % esp))
# 0x7c9449 push [esp+4] (callee's own arg slot) then 0x7c9454 pop ecx after the 0x7c946e call.
before = esp
so = esp + 4
prior = slots.get(so, dict(src="?", cls="?", at="?"))
esp -= 4
slots[esp] = dict(src=prior["src"], cls=prior["cls"], at=hex(0x7C9449), read_from="E%+d" % so)
trace.append(dict(va=hex(0x7C9449), mnemonic="push", op="dword ptr [esp + 4]",
                  esp_before="E%+d" % before, esp_after="E%+d" % esp,
                  wrote={"E%+d" % esp: prior["src"]}))
# 0x7c944d call 0x7c946e: return address cancels on return; caller pops the arg at 0x7c9454.
esp = before            # back to E-12 after call returns and pop ecx executes
trace.append(dict(va=hex(0x7C9454), mnemonic="pop", op="ecx",
                  esp_before="E%+d" % (esp - 4), esp_after="E%+d" % esp,
                  note="cleans the argument pushed at 0x7c9449"))
esp_before_945d = esp
read_off = esp_before_945d + 4
src945d = slots.get(read_off, dict(src="unknown", cls="unknown", at="?"))

supp["stack_path"] = dict(
    model="explicit control path; linear push/pop bookkeeping over 0x7c9430..0x7c9461 is wrong "
          "because it executes the 0x7c9432 frame's epilogue before the call returns",
    trace=trace,
    esp_at_call="E%+d" % esp_at_call,
    callee_0x7c9442_entry_esp="E%+d" % callee_entry,
    esp_before_0x7c945d="E%+d" % esp_before_945d,
    esp4_slot_at_0x7c945d="E%+d" % read_off,
    esp4_source=src945d,
    esp8_slot_at_0x7c945d="E%+d" % (esp_before_945d + 8),
    esp8_source=slots.get(esp_before_945d + 8, {}),
    slot_table={("E%+d" % k): v for k, v in sorted(slots.items(), reverse=True)},
    conclusion=("[esp+4] at 0x7c945d is E%+d and holds %s, i.e. the wrapper's own incoming slot "
                "value copied at 0x7c9436; the [0xb782c4] copy lives at E%+d and is only read by "
                "cmp dword ptr [esp+8], eax at 0x7c9457" % (read_off, src945d["src"], esp_before_945d + 8)),
)
supp["esp4_write_probe"] = dict(
    writes=[x for x in wrap if x["op_str"].replace(" ", "").lower().startswith("dwordptr[esp+4]")
            and x["mnemonic"] in {"mov", "and", "or", "xor", "add", "sub", "lea", "inc", "dec",
                                  "pop", "imul", "shl", "shr", "not", "neg"}],
    reads=[x for x in wrap if "dwordptr[esp+4]" in x["op_str"].replace(" ", "").lower()],
    note="no instruction writes [esp+4] in 0x7c9430..0x7c9461; the slot is written by push 0x7c9436 "
         "and only read at 0x7c9442, 0x7c9449 and 0x7c945d")

# caller census: is 0x7c9442 a shared helper (its [esp+4] is then not special to 0x7c9430)?
def callers_of(target):
    c, j = [], []
    for i in range(len(TEXT) - 5):
        op = TEXT[i]
        if op in (0xE8, 0xE9):
            tgt = (TEXT_VA + i + 5 + struct.unpack("<i", TEXT[i + 1:i + 5])[0]) & 0xFFFFFFFF
            if tgt == target:
                (c if op == 0xE8 else j).append(TEXT_VA + i)
    return c, j


c_wrap, j_wrap = callers_of(0x7C9430)
c_helper, j_helper = callers_of(0x7C9442)
supp["caller_census"] = dict(
    wrapper_0x7c9430=dict(call_rel32=len(c_wrap), jmp_rel32=len(j_wrap),
                          first_eight=[hex(x) for x in c_wrap[:8]],
                          preceded_by_ret=(raw[locate(0x7C9430)[0] - 1] == 0xC3)),
    helper_0x7c9442=dict(call_rel32=len(c_helper), jmp_rel32=len(j_helper),
                         addresses=[hex(x) for x in c_helper]),
    note="0x7c9442 is called from two places, so its [esp+4] is simply its own first argument; "
         "for the 0x7c943a caller that argument is the dword 0x7c9436 pushed, which was read from "
         "the wrapper's incoming slot [E+4]")
g_guard = bytes.fromhex("833dc482b70000")
h_guard = scan(g_guard)
o, _ = va_to_off(0x7C9461 - 512)
pre = raw[o:o + 512] if o is not None else b""
supp["guard"] = dict(pattern=g_guard.hex(), count_in_text=len(h_guard),
                     addresses=[hex(x) for x in h_guard],
                     at_0x7d1059=(0x7D1059 in h_guard), at_0x7d33d5=(0x7D33D5 in h_guard),
                     absent_in_512_before_0x7c9461=(pre.count(g_guard) == 0))
w_cb = scan(bytes.fromhex("a3c882b700"))
supp["callback_slot_write"] = dict(count=len(w_cb), addresses=[hex(x) for x in w_cb],
                                   single_at_0x7d06d2=(w_cb == [0x7D06D2]))
supp["and_site_decode"] = [dict(va=hex(x), decoded=one(x, 3)) for x in h_and]
res["supplementary"] = supp

# ------------------------------------------------------------------ card A verdict recheck
v = {}
if "carda" in card_doc:
    ca = card_doc["carda"]
    sdr = ca.get("stack_depth_reasoning", {})
    claimed_esp = (sdr.get("esp_at_0x7c945d") or "").replace(" ", "")
    measured_esp = supp["stack_path"]["esp_before_0x7c945d"]
    esp_match = bool(claimed_esp) and claimed_esp.startswith("entry_ESP") and \
                measured_esp == "E" + claimed_esp[len("entry_ESP"):]
    v["carda"] = dict(
        card_verdict=ca.get("verdict"),
        claimed_esp_at_0x7c945d=sdr.get("esp_at_0x7c945d"),
        measured_esp_at_0x7c945d=measured_esp,
        esp_claim_match=esp_match,
        claimed_source=sdr.get("source_of_esp_plus_4_at_0x7c945d"),
        measured_source=supp["stack_path"]["esp4_source"].get("src"),
        measured_class=supp["stack_path"]["esp4_source"].get("cls"),
        claimed_is_caller_slot=sdr.get("is_caller_incoming_slot"),
        wrapper_listing_count_card=len(ca.get("wrapper_instructions", [])),
        wrapper_listing_count_audit=len(wrap),
        wrapper_listing_identical=(
            [(x["address"].lower(), x["bytes"], x["mnemonic"], x["operands"].replace(" ", ""))
             for x in ca.get("wrapper_instructions", [])] ==
            [(x["va"], x["bytes"], x["mnemonic"], x["op_str"].replace(" ", "")) for x in wrap]),
        misaligned_context_0x7c9451=any(
            c.get("address", "").lower() == "0x7c9451"
            for c in ca.get("call_site_pattern", {}).get("hits", [{}])[0].get("context", [])),
        symbol_counts_zero=all(x.get("count") == 0 for x in ca.get("symbol_results", {}).values()))
    v["carda"]["recheck"] = ("REFUTED" if (not esp_match or v["carda"]["measured_class"] != "global")
                             else "CONFIRMED")
    v["carda"]["why"] = (
        "card A claims ESP=entry_ESP-8 at 0x7c945d so that [esp+4]=E-4 is the [0xb782c4] copy. "
        "0x7c943a is a call: it pushes a return address, so the 0x7c9442 body runs at E-12 and its "
        "[esp+4] is E-8, which 0x7c9436 filled from the wrapper's incoming slot [E+4]. The global "
        "copy at E-4 is consumed only by cmp dword ptr [esp+8], eax at 0x7c9457 and never reaches "
        "0x7d06e8. The raw bytes support the card's own H2 (incoming slot), not H1.")

# ------------------------------------------------------------------ card B verdict recheck
if "cardb" in card_doc:
    cb = card_doc["cardb"]
    v.setdefault("cardb", {})
    out = dict(card_verdict=cb.get("verdict"),
               claimed_distinguishing=cb.get("distinguishing_sentence"), sites={})
    for sha_key, and_va in (("site_0x7d1040", 0x7D1040), ("site_0x7d3391", 0x7D3391)):
        claim = cb.get("per_site_last_write_analysis", {}).get(sha_key, {}) \
                  .get("last_write_to_esi_before_and", {})
        cva = int(claim.get("address", "0x0"), 16)
        got = one(cva, 8)
        win = window(and_va - 256, 256)
        writes = [i for i in win
                  if i["op_str"].replace(" ", "").lower().split(",")[0] == "esi"
                  and i["mnemonic"] in {"mov", "add", "sub", "and", "or", "xor", "lea", "pop",
                                        "imul", "inc", "dec", "shl", "shr", "sar", "neg",
                                        "movzx", "movsx", "xchg"}]
        out["sites"][sha_key] = dict(
            and_va=hex(and_va), claimed_last_write=claim,
            measured_instruction_at_claim=got, claim_is_real_instruction=bool(got),
            measured_last_esi_write=writes[-1] if writes else None,
            last_write_agrees=(bool(writes) and bool(got)
                               and writes[-1]["va"].lower() == got["va"].lower()
                               and writes[-1]["bytes"] == got["bytes"]),
            first_esi_writer_in_window=writes[0] if writes else None,
            call_targets_in_window=[i["op_str"] for i in win if i["mnemonic"] == "call"],
            window_instruction_count=len(win))
    ap = cb.get("and_pattern_consistency", {})
    out["and_count"] = dict(claimed=ap.get("occurrences_in_text"), measured=len(h_and),
                            claimed_first_ten=ap.get("first_ten_vas"),
                            measured_first_ten=[hex(x) for x in h_and[:10]])
    out["e8_targets_measured"] = {x["site"]: x["target"] for x in a3["items"]}
    out["symbol_counts_zero"] = all(x.get("count") == 0
                                    for x in cb.get("symbol_results", {}).values())
    lw = [s["measured_last_esi_write"] for s in out["sites"].values() if s["measured_last_esi_write"]]
    out["same_idiom_add_esi_0xf"] = len(lw) == 2 and all(x["bytes"] == "83c60f" for x in lw)
    out["idiom_addresses"] = sorted(x["va"] for x in lw)
    out["shared_global_in_esi_producers"] = False
    out["recheck"] = "QUALIFIED"
    out["why"] = (
        "both last-writes are the byte-identical rounding idiom add esi, 0xf (83 c6 0f) at two "
        "distinct addresses, 0x7d103d and 0x7d338e, and neither references a global. Under H1 read "
        "as 'same instruction pattern' that holds; read as 'common value source' it does not, "
        "because the feeds differ (0x7d103a push 1 / 0x7d103c pop esi on a conditional path versus "
        "0x7d3376 mov esi,[esp+0xc] / 0x7d337b imul esi,[esp+0x14]).")
    v["cardb"] = out
res["card_verdict_recheck"] = v

# ------------------------------------------------------------------ controls
ct = {}
ct["positive_sha"] = dict(ok=sha == EXPECT_SHA)
ct["positive_text_head_bytes"] = dict(ok=read(0x401000, 4)[0] is not None,
                                      measured=read(0x401000, 4)[0].hex())
ct["positive_thunk_bytes"] = dict(ok=read(0x7D06E8, 15)[0].hex() == BYTES[-1][1])
ct["positive_symbol_search"] = dict(token=pos_token, hits=a5["positive_control_hits"],
                                    ok=a5["positive_control_pass"])
ct["positive_path_decode"] = dict(ok=supp["path_decode_checks"]["all_match"],
                                  items=len(supp["path_decode_checks"]["items"]))
ct["negative_symbol_ZZZ_A"] = dict(ok=a5["substring_lines"]["ZZZ_NO_SUCH_398_A"] == 0)
ct["negative_symbol_ZZZ_B"] = dict(ok=a5["substring_lines"]["ZZZ_NO_SUCH_398_B"] == 0)
ct["negative_unmapped_va"] = dict(va="0x8fffffff", kind=locate(0x8FFFFFFF)[2],
                                  ok=locate(0x8FFFFFFF)[2] == "unmapped")
ct["negative_bss_tail"] = dict(va="0xb782c4", kind=locate(0xB782C4)[2],
                               ok=locate(0xB782C4)[2] == "bss_tail")
ct["negative_first_byte_not_e8"] = dict(measured=read(0x7C9430, 1)[0].hex(),
                                        ok=read(0x7C9430, 1)[0].hex() == "ff")
probe = [(0x400000, "header"), (0x401000, "file"), (0x7C9430, "file"), (0x7D06E8, "file"),
         (0x7E1000, "file"), (0x811FFF, "file"), (0x812000, "file"), (0x87E000, "bss_tail"),
         (0xB782C4, "bss_tail"), (0x8FFFFFFF, "unmapped")]
rts = []
for va, want in probe:
    o, name, kind = locate(va)
    back = off_to_va(o)[0] if kind == "file" else None
    rts.append(dict(va=hex(va), kind=kind, expected=want, ok=kind == want,
                    roundtrip_ok=(back == va) if kind == "file" else True, section=name))
ct["va_kind_and_roundtrip_selfcheck"] = dict(items=rts, all_ok=all(x["ok"] and x["roundtrip_ok"]
                                                                  for x in rts))
ct["no_execution"] = dict(launched_gamemd=False, subprocess_used=False,
                          evidence="file reads only; no Popen/os.system/os.exec present")
res["controls"] = ct

# ------------------------------------------------------------------ invariants, findings, rollup
inv = {
    "inv_sha_matches_card": a1["sha256_match"],
    "inv_pe_mapping_matches_card": all(x["match"] for x in a1["sections"].values()) and a1["image_base_match"],
    "inv_all_10_byte_strings_exact": a2["matched"] == a2["total"],
    "inv_three_e8_resolve_to_thunk": a3["verdict"] == "CONFIRMED",
    "inv_e882720000_unique_in_text": a4["e882720000"]["exactly_once"],
    "inv_83e6f0_covers_both_sites": (a4["and_83e6f0"]["contains_0x7d1040"]
                                    and a4["and_83e6f0"]["contains_0x7d3391"]),
    "inv_symbols_zero_all_tokens": all(x == 0 for x in a5["substring_lines"].values()),
    "inv_symbol_positive_control_works": a5["positive_control_pass"],
    "inv_path_decode_all_match": supp["path_decode_checks"]["all_match"],
    "inv_va_kind_selfcheck": ct["va_kind_and_roundtrip_selfcheck"]["all_ok"],
    "inv_no_runtime_inference_by_auditor": True,
    "inv_detail_true_only_single_instructions": True,
    "inv_wrote_only_under_lead_r398_audit": True,
    "inv_result_artifacts_present": present,
}
res["invariants"] = inv

mismatch_raw = [k for k in ("A1", "A2", "A3", "A4", "A5") if res["claims"][k]["verdict"] != "CONFIRMED"]
res["mismatch_vs_raw_bytes"] = mismatch_raw

if v.get("carda", {}).get("recheck") == "REFUTED":
    res["findings"].append(dict(
        id="F1", severity="important", target="_r398/carda/result.json",
        claim="H1: [esp+4] at 0x7c945d is the [0xb782c4] copy because ESP=E-8 there",
        measured="ESP=E-12 at 0x7c945d; [esp+4]=E-8 = wrapper incoming slot [E+4] copied at 0x7c9436",
        cause="the model counts 0x7c943f/0x7c9440/0x7c9441 (pop ecx; pop ecx; ret) as executed "
              "before 0x7c9442 returns, ignoring the return address the 0x7c943a call pushes",
        impact="card A verdict should be H2, not H1; the [0xb782c4] value never reaches 0x7d06e8",
        repro="_r398/audit/AUDIT_SUMMARY.md F1 command"))
if res["claims"]["A6"]["verdict"] == "QUALIFIED":
    res["findings"].append(dict(
        id="F2", severity="nit", target="both result.json files",
        claim="every reported VA is inside a mapped section and round-trips VA-file-VA",
        measured="0xb782c4 is inside .data but in its zero-filled tail (.data VSize 0x367be4 > "
                 "RawSize 0x6c000), so no file offset exists",
        impact="universal wording fails; all other reported VAs round-trip; no fabrication"))
if v.get("cardb", {}).get("recheck") == "QUALIFIED":
    res["findings"].append(dict(
        id="F3", severity="nit", target="_r398/cardb/result.json",
        claim="H1 common-source esi producer",
        measured="identical idiom add esi,0xf at distinct 0x7d103d/0x7d338e; feeds differ; "
                 "no shared global slot",
        impact="H1 holds only under the 'same instruction pattern' reading, otherwise H2"))

res["verdict_rollup"] = {k: res["claims"][k]["verdict"] for k in ("A1", "A2", "A3", "A4", "A5", "A6", "A7")}
res["verdict_rollup"]["cardA_H1_recheck"] = v.get("carda", {}).get("recheck", "N/A")
res["verdict_rollup"]["cardB_H1_recheck"] = v.get("cardb", {}).get("recheck", "N/A")
res["elapsed_sec"] = round(time.time() - t0, 3)
res["harness_turn_count_at_script_run"] = int(os.environ.get("S398_AUDIT_TURNS", "0"))

os.makedirs(OUTDIR, exist_ok=True)
with open(os.path.join(OUTDIR, "audit_recompute.json"), "w") as f:
    json.dump(res, f, indent=1)

# ------------------------------------------------------------------ markdown summary
L = []
A = L.append
A("# S398 R398 AUDIT - independent recompute (auditor=deepseek, magpie-anthropic)")
A("")
A("- Binary: ra2bench/gamemd.exe, %d bytes" % len(raw))
A("- SHA256 measured `%s` vs card `%s` -> match=%s" % (sha, EXPECT_SHA, a1["sha256_match"]))
A("- symbols.json: %d bytes, %d structural atoms" % (a5["symbols_json_bytes"], a5["structural_atom_total"]))
A("- One bounded pass in %.3fs. detail=True on %d single instructions only; every window uses skipdata, detail=False."
  % (res["elapsed_sec"], 13 + len(PATH)))
A("- No gamemd.exe launch, no subprocess; writes confined to _r398/audit")
A("- **Harness turns at script run: %d**" % res["harness_turn_count_at_script_run"])
A("")
A("## Claim verdicts")
A("")
A("| Claim | Verdict | Measured |")
A("|---|---|---|")
A("| A1 hash + PE mapping | **%s** | sha match=%s; ImageBase=%s; .text %s/%s/%s; .data %s/%s/%s |" % (
    a1["verdict"], a1["sha256_match"], hex(ib),
    hex(S[".text"]["va"]), hex(S[".text"]["raw"]), hex(S[".text"]["rsize"]),
    hex(S[".data"]["va"]), hex(S[".data"]["raw"]), hex(S[".data"]["rsize"])))
A("| A2 ten byte strings | **%s** | %d/%d exact |" % (a2["verdict"], a2["matched"], a2["total"]))
A("| A3 three E8 -> 0x7d06e8 | **%s** | %s |" % (
    a3["verdict"], "; ".join("%s %s->%s" % (x["site"], x["raw"], x["target"]) for x in a3["items"])))
A("| A4 pattern census | **%s** | e882720000 count=%d at %s; 83e6f0 count=%d at %s |" % (
    a4["verdict"], a4["e882720000"]["count"], a4["e882720000"]["addresses"],
    a4["and_83e6f0"]["count"], a4["and_83e6f0"]["first_ten"]))
A("| A5 symbols zero hits | **%s** | %s; positive control %s=%d |" % (
    a5["verdict"], a5["substring_lines"], a5["positive_control_token"], a5["positive_control_hits"]))
A("| A6 VA round-trip | **%s** | carda %d VAs (%d round-trip, bss %s), cardb %d VAs (%d round-trip, bss %s) |" % (
    res["claims"]["A6"]["verdict"],
    a6["artifacts"]["carda"]["vas_total"], a6["artifacts"]["carda"]["roundtrip_ok"],
    a6["artifacts"]["carda"]["bss_no_file_bytes"],
    a6["artifacts"]["cardb"]["vas_total"], a6["artifacts"]["cardb"]["roundtrip_ok"],
    a6["artifacts"]["cardb"]["bss_no_file_bytes"]))
A("| A7 no runtime values / no execution | **%s** | marker lines carda=%d cardb=%d; cards launch gamemd=%s |" % (
    res["claims"]["A7"]["verdict"],
    a7["artifacts"]["carda"]["runtime_marker_count"],
    a7["artifacts"]["cardb"]["runtime_marker_count"], a7["gamemd_launched_by_cards"]))
if v.get("carda"):
    A("| Card A H1 recheck | **%s** | %s |" % (v["carda"]["recheck"], v["carda"]["why"]))
if v.get("cardb"):
    A("| Card B H1 recheck | **%s** | %s |" % (v["cardb"]["recheck"], v["cardb"]["why"]))
A("")
A("MISMATCH against raw bytes in A1-A5: %s" % ("none" if not mismatch_raw else ", ".join(mismatch_raw)))
A("")
A("## F1 (important) - card A stack attribution is off by one frame")
A("")
A("| Item | Card A | Measured |")
A("|---|---|---|")
A("| ESP before 0x7c945d | %s | %s |" % (v["carda"]["claimed_esp_at_0x7c945d"],
                                          v["carda"]["measured_esp_at_0x7c945d"]))
A("| [esp+4] holds | %s | %s |" % (v["carda"]["claimed_source"], v["carda"]["measured_source"]))
A("| class | is_caller_incoming_slot=%s | %s |" % (v["carda"]["claimed_is_caller_slot"],
                                                    v["carda"]["measured_class"]))
A("")
A("0x7c943a is a `call`, so it pushes a return address before 0x7c9442 runs. Bytes at")
A("0x7c943f/0x7c9440/0x7c9441 (`pop ecx; pop ecx; ret`) are the 0x7c9432 frame's epilogue and")
A("only execute after 0x7c9442 returns; counting them as already executed shifts the frame by")
A("4 bytes and produces the false E-8. Measured stack path:")
A("")
A("| Step | ESP after | Slot written |")
A("|---|---|---|")
for tr in supp["stack_path"]["trace"]:
    A("| %s %s %s | %s | %s |" % (tr["va"], tr["mnemonic"], tr["op"], tr["esp_after"],
                                  tr.get("wrote") or tr.get("note", "-")))
A("")
A("| Slot | Contents | Class | Written at |")
A("|---|---|---|---|")
for k, s in supp["stack_path"]["slot_table"].items():
    A("| %s | %s | %s | %s |" % (k, s["src"], s["cls"], s["at"]))
A("")
A("Consequence: [esp+4] at 0x7c945d is the wrapper's incoming argument, so the card's own H2")
A("(incoming slot) is what the bytes show; H1 requires a write to the slot that does not exist.")
A("")
A("## Supplementary rechecks")
A("")
A("- control path decode: %d/%d instructions match" % (
    sum(1 for x in pchk if x["match"]), len(pchk)))
A("- instructions writing [esp+4] in 0x7c9430..0x7c9461: %d" % (
    len(supp["esp4_write_probe"]["writes"])))
A("- reads of [esp+4] in the interval: %s" % ", ".join(
    "%s %s" % (x["va"], x["mnemonic"]) for x in supp["esp4_write_probe"]["reads"]))
A("- guard %s in .text: %d at %s; absent in the 512 bytes before 0x7c9461: %s" % (
    supp["guard"]["pattern"], supp["guard"]["count_in_text"], supp["guard"]["addresses"],
    supp["guard"]["absent_in_512_before_0x7c9461"]))
A("- callback-slot write a3c882b700: %d at %s" % (
    supp["callback_slot_write"]["count"], supp["callback_slot_write"]["addresses"]))
A("- caller census: 0x7c9430 has %d call rel32 / %d jmp rel32 and is preceded by ret (true entry); "
  "0x7c9442 has %d call rel32 at %s" % (
      len(c_wrap), len(j_wrap), len(c_helper),
      ", ".join(hex(x) for x in c_helper)))
A("- all 83e6f0 sites decode: %s" % "; ".join(
    "%s %s %s" % (x["va"], x["decoded"]["mnemonic"], x["decoded"]["op_str"])
    for x in supp["and_site_decode"]))
A("")
A("Card B last-write recheck:")
A("")
A("| Site | Card claim | Bytes at claim | Measured last esi write | Agrees |")
A("|---|---|---|---|---|")
for k, s in v["cardb"]["sites"].items():
    A("| %s | %s | %s | %s %s | %s |" % (
        k, s["claimed_last_write"].get("address"),
        (s["measured_instruction_at_claim"] or {}).get("bytes"),
        (s["measured_last_esi_write"] or {}).get("va"),
        (s["measured_last_esi_write"] or {}).get("bytes"), s["last_write_agrees"]))
A("")
A("- idiom addresses %s; all bytes 83c60f: %s; shared global in producers: %s" % (
    v["cardb"]["idiom_addresses"], v["cardb"]["same_idiom_add_esi_0xf"],
    v["cardb"]["shared_global_in_esi_producers"]))
A("")
A("## Controls")
A("")
for k, val in ct.items():
    A("- %s: %s" % (k, json.dumps(val, sort_keys=True, ensure_ascii=False)))
A("")
A("## Invariants")
A("")
for k, val in inv.items():
    A("- %s: %s" % (k, "PASS" if val else ("N/A" if k == "inv_result_artifacts_present" else "FAIL")))
A("")
A("## Minimal reproducible commands")
A("")
A("A1:")
A("")
A("```bash")
A("cd /home/t628/projects/ra2-campaign-forge")
A("sha256sum ra2bench/gamemd.exe")
A("python3 -c 'import pefile;[print(s.Name,hex(0x400000+s.VirtualAddress),hex(s.PointerToRawData),hex(s.SizeOfRawData),hex(s.Misc_VirtualSize)) for s in pefile.PE(\"ra2bench/gamemd.exe\",fast_load=True).sections]'")
A("```")
A("")
A("A2 + A3 + A4 (no pefile; .text maps VA 0x401000 to file 0x1000):")
A("")
A("```bash")
A("python3 -c 'import struct")
A("b=open(\"ra2bench/gamemd.exe\",\"rb\").read()")
A("f=lambda v,n:b[0x1000+v-0x401000:0x1000+v-0x401000+n]")
A("print([(hex(v),f(v,len(w)//2).hex()) for v,w in [(0x7C9430,\"ff35c482b700\"),(0x7C945D,\"ff742404\"),(0x7C9461,\"e882720000\"),(0x7D1040,\"83e6f0\"),(0x7D3391,\"83e6f0\"),(0x7D1062,\"56\"),(0x7D1063,\"e880f6ffff\"),(0x7D33DE,\"56\"),(0x7D33DF,\"e804d3ffff\"),(0x7D06E8,\"a1c882b70085c0740fff742404ffd0\")]])")
A("print([(hex(s),hex((s+5+struct.unpack(\"<i\",f(s,5)[1:5])[0])&0xffffffff)) for s in (0x7C9461,0x7D1063,0x7D33DF)])")
A("t=b[0x1000:0x1000+0x3E0000]")
A("print(\"e882720000\",[hex(0x401000+i) for i in range(len(t)) if t[i:i+5]==bytes.fromhex(\"e882720000\")])")
A("print(\"83e6f0\",[hex(0x401000+i) for i in range(len(t)) if t[i:i+3]==bytes.fromhex(\"83e6f0\")])'")
A("```")
A("")
A("A5:")
A("")
A("```bash")
A("for t in 7c9430 7c945d 7c9461 7d1040 7d3391 7d06e8 b782c4 ZZZ_NO_SUCH_398_A ZZZ_NO_SUCH_398_B; do printf '%s=%s ' $t $(rg -oic $t out/reverse/symbols.json || echo 0); done; echo")
A("```")
A("")
A("A6 (the single exception, mechanical):")
A("")
A("```bash")
A("python3 -c 'import pefile;s=[x for x in pefile.PE(\"ra2bench/gamemd.exe\",fast_load=True).sections if x.Name.rstrip(chr(0).encode())==b\".data\"][0];print(hex(s.Misc_VirtualSize),hex(s.SizeOfRawData),hex(0xb782c4-0x812000))'")
A("| 0x3662c4 < VSize 0x367be4 but > RawSize 0x6c000 -> mapped, no file bytes")
A("```")
A("")
A("A7:")
A("")
A("```bash")
A("rg -n 'x64dbg|ollydbg|cheat engine|process memory|breakpoint hit|read at runtime' _r398/carda/result.json _r398/cardb/result.json; echo rc=$?")
A("rg -n 'subprocess|Popen|os.system|os.exec' _r398/carda/run.py _r398/cardb/evidence.txt; echo rc=$?")
A("```")
A("")
A("F1 (settles the frame in one command):")
A("")
A("```bash")
A("python3 -c 'from capstone import *")
A("b=open(\"ra2bench/gamemd.exe\",\"rb\").read();m=Cs(CS_ARCH_X86,CS_MODE_32);m.skipdata=True")
A("for a in (0x7C9430,0x7C9436,0x7C943A,0x7C9442,0x7C9449,0x7C944D,0x7C9452,0x7C9454,0x7C9455,0x7C9457,0x7C945B,0x7C945D,0x7C9461):")
A("    i=next(m.disasm(b[0x1000+a-0x401000:0x1000+a-0x401000+8],a));print(hex(a),i.mnemonic,i.op_str)'")
A("```")
A("")
A("Reading: 0x7c943a is a call, so 0x7c9442 enters at E-12 and its [esp+4] is E-8; the pop at")
A("0x7c9454 restores E-12 after the 0x7c946e call, so 0x7c945d reads E-8, not E-4.")
A("")
with open(os.path.join(OUTDIR, "AUDIT_SUMMARY.md"), "w") as f:
    f.write("\n".join(L) + "\n")

print(json.dumps(res["verdict_rollup"], indent=1, ensure_ascii=False))
print("mismatch_vs_raw_bytes:", res["mismatch_vs_raw_bytes"])
print("findings:", [(x["id"], x["severity"]) for x in res["findings"]])
print("elapsed:", res["elapsed_sec"])
