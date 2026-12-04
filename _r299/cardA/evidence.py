#!/usr/bin/env python3
"""R299 Card A evidence: one streaming pass over insn.tsv, one symbols load,
bounded PE seeks. Emits result.txt with all required sections and its own sha256.
"""
import hashlib
import json
import os
import re
import struct
import sys

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PE = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
OUT = os.path.join(ROOT, "_r299/cardA/result.txt")

EXP_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_ROWS = 1392706

STARTS = [0x7cbec1, 0x7cbeca, 0x7cbed3, 0x7cbde4, 0x7cbdf5]
HELPERS = [0x7cbec1, 0x7cbeca, 0x7cbed3]
FAKE_TGTS = [0x7cbec2, 0x7cbecb, 0x7cbed4]
TGT_SET = set(HELPERS) | set(FAKE_TGTS)
GLOBALS = [0xb78bc0, 0xb78bbc]
FAKE_GLOBALS = [0xb78bc1, 0xb78bbd]
VTABLES = [0x7e195c, 0x7edfac, 0x7f108c]

HEXRE = re.compile(r"0x([0-9a-fA-F]+)")
ABSRE = re.compile(r"ptr\s*\[\s*0x[0-9a-fA-F]+\s*\]")
STORE_MNEM = {
    "mov", "movq", "movl", "movw", "movb", "movabs", "stos", "stosb", "stosd",
    "and", "or", "xor", "add", "sub", "adc", "sbb", "inc", "dec", "xchg",
    "bts", "btr", "btc", "xadd", "cmpxchg", "neg", "not", "shl", "shr",
    "sar", "rol", "ror", "imul", "mul", "lea", "push", "pop",
}

lines = []
def emit(s=""):
    lines.append(str(s))

def sha_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while True:
            c = f.read(1 << 20)
            if not c:
                break
            h.update(c)
    return h.hexdigest()

def operand_hexes(s):
    return [int(x, 16) for x in HEXRE.findall(s)]

def is_ret(m):
    return m == "ret" or m.startswith("retn") or m.startswith("retf") or m == "ret"

def decode_e8(addr, bs):
    b = bs.lower()
    if len(b) >= 10 and b.startswith("e8"):
        try:
            rel = int.from_bytes(bytes.fromhex(b[2:10]), "little", signed=True)
            return addr + 5 + rel
        except ValueError:
            return None
    return None

# ---------- hashes ----------
emit("=== SECTION 1 INPUT VERIFICATION ===")
h_tsv = sha_file(TSV)
h_pe = sha_file(PE)
h_sym = sha_file(SYM)
emit("TSV_SHA256 " + h_tsv + " EXPECTED " + EXP_TSV + " MATCH " + str(h_tsv == EXP_TSV))
emit("PE_SHA256 " + h_pe + " EXPECTED " + EXP_PE + " MATCH " + str(h_pe == EXP_PE))
emit("SYM_SHA256 " + h_sym)

# ---------- symbols (one load) ----------
sym = json.load(open(SYM, "r", encoding="utf-8", errors="replace"))
emit("=== SECTION 2 SYMBOLS SUMMARY ===")
emit("SYM_TYPE " + type(sym).__name__)
if isinstance(sym, dict):
    emit("SYM_KEYS " + " ".join(sorted(sym.keys())))
    emit("SYM_IMAGE_BASE " + str(sym.get("image_base")))
    emit("SYM_SOURCE " + str(sym.get("source")))
    cls = sym.get("classes")
    emit("SYM_CLASSES_TYPE " + type(cls).__name__)
    if isinstance(cls, dict):
        emit("SYM_CLASSES_KEYS " + " ".join(sorted(str(k) for k in cls.keys()))[:2000])
    elif isinstance(cls, list):
        emit("SYM_CLASSES_LEN " + str(len(cls)))
    # bounded textual hits for addresses of interest
    raw = json.dumps(sym)
    for tok in ["7cbec1", "7cbeca", "7cbed3", "7cbde4", "7cbdf5", "7cbe1c",
                "b78bc0", "b78bbc", "7c970c"]:
        emit("SYM_HIT " + tok + " COUNT " + str(raw.lower().count(tok)))
else:
    emit("SYM_NON_DICT")

# ---------- single streaming pass ----------
WIN_LO, WIN_HI = 0x7cb000, 0x7cc600
win = {}                      # addr -> (bytes, mnem, ops)
row_count = 0
in_edges = {t: [] for t in TGT_SET}
fake_global_refs = {g: 0 for g in FAKE_GLOBALS}
fake_global_sample = {g: [] for g in FAKE_GLOBALS}
prev_ret_before_de4 = None    # last ret row address strictly before 0x7cbde4
next_ret_after_13 = None      # first ret row address strictly after 0x7cbe13

with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        row_count += 1
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 4:
            continue
        try:
            a = int(parts[0], 16)
        except ValueError:
            continue
        bs, mn, ops = parts[1], parts[2], parts[3]
        # window capture for body/containing-function analysis
        if WIN_LO <= a <= WIN_HI:
            win[a] = (bs, mn, ops)
        # ret boundaries for containing function
        if is_ret(mn):
            if a < 0x7cbde4:
                prev_ret_before_de4 = a
            if a > 0x7cbe13 and next_ret_after_13 is None:
                next_ret_after_13 = a
        # whole-corpus exact E8 in-edge census
        tgt = decode_e8(a, bs)
        if tgt is not None and tgt in TGT_SET:
            in_edges[tgt].append((a, bs, mn, ops))
        # whole-corpus fake global operand reference scan
        hs = operand_hexes(ops)
        for g in FAKE_GLOBALS:
            if g in hs:
                fake_global_refs[g] += 1
                if len(fake_global_sample[g]) < 5:
                    fake_global_sample[g].append((a, bs, mn, ops))

emit("=== SECTION 3 STREAM COUNTS ===")
emit("ROW_COUNT " + str(row_count) + " EXPECTED " + str(EXP_ROWS) + " MATCH " + str(row_count == EXP_ROWS))
emit("WINDOW_ROWS " + str(len(win)) + " RANGE " + hex(WIN_LO) + ".." + hex(WIN_HI))

addrs = sorted(win.keys())
def exists(a):
    return a in win

def strict_body(start):
    if start not in win:
        return None
    out = []
    for a in addrs:
        if a < start:
            continue
        bs, mn, ops = win[a]
        out.append((a, bs, mn, ops))
        if is_ret(mn):
            break
    return out

bodies = {}
for s in STARTS:
    bodies[s] = strict_body(s)

# ---------- strict body tables ----------
emit("=== SECTION 4 STRICT BODY TABLES (first-real-instruction, ret-bounded) ===")
for s in STARTS:
    b = bodies[s]
    emit("BODY_START " + hex(s))
    if b is None:
        emit("BODY_MISSING " + hex(s))
        continue
    end = b[-1][0]
    nbytes = sum(len(x[1]) // 2 for x in b)
    emit("BODY_RANGE " + hex(s) + ".." + hex(end) + " ROWS " + str(len(b)) + " BYTES " + str(nbytes))
    for (a, bs, mn, ops) in b:
        emit("ROW " + hex(a) + " " + bs + " " + mn + " " + ops)

# ---------- per-body pattern analysis ----------
emit("=== SECTION 5 PER-BODY PATTERN ANALYSIS ===")
def analyze(s, b):
    emit("PAT_START " + hex(s))
    if b is None:
        emit("PAT_MISSING " + hex(s))
        return
    # global refs
    for g in GLOBALS:
        hits = []
        for (a, bs, mn, ops) in b:
            if g in operand_hexes(ops):
                opl = ops.split(",")
                idx = next((i for i, o in enumerate(opl) if g in operand_hexes(o)), -1)
                cls = "WRITE" if (mn in STORE_MNEM and idx == 0) else "READ"
                hits.append((a, cls, bs, mn, ops))
        emit("GLOBAL " + hex(g) + " COUNT " + str(len(hits)))
        for (a, cls, bs, mn, ops) in hits:
            emit("GLOBAL_HIT " + hex(a) + " " + cls + " " + bs + " " + mn + " " + ops)
    # E8 direct calls
    e8h = []
    for (a, bs, mn, ops) in b:
        t = decode_e8(a, bs)
        if t is not None:
            e8h.append((a, t, bs, mn, ops))
    emit("E8_DIRECT_COUNT " + str(len(e8h)))
    for (a, t, bs, mn, ops) in e8h:
        emit("E8_HIT " + hex(a) + " DECODED " + hex(t) + " " + bs + " " + mn + " " + ops)
    # indirect call slots
    ind = [(a, bs, mn, ops) for (a, bs, mn, ops) in b
           if mn.startswith("call") and not bs.lower().startswith("e8")]
    emit("INDIRECT_CALL_COUNT " + str(len(ind)))
    for (a, bs, mn, ops) in ind:
        emit("INDIRECT_CALL_HIT " + hex(a) + " " + bs + " " + mn + " " + ops)
    # rep movs
    rep = [(a, bs, mn, ops) for (a, bs, mn, ops) in b
           if "rep" in mn and "movs" in mn]
    emit("REP_MOVS_COUNT " + str(len(rep)))
    for (a, bs, mn, ops) in rep:
        emit("REP_MOVS_HIT " + hex(a) + " " + bs + " " + mn + " " + ops)
    # vtable literal stores
    vt = []
    for (a, bs, mn, ops) in b:
        hs = operand_hexes(ops)
        for v in VTABLES:
            if v in hs:
                vt.append((a, v, bs, mn, ops))
    emit("VTABLE_LITERAL_COUNT " + str(len(vt)))
    for (a, v, bs, mn, ops) in vt:
        emit("VTABLE_HIT " + hex(a) + " " + hex(v) + " " + bs + " " + mn + " " + ops)
    # 0x5518 operand writes
    w5518 = [(a, bs, mn, ops) for (a, bs, mn, ops) in b if 0x5518 in operand_hexes(ops)]
    emit("W5518_COUNT " + str(len(w5518)))
    for (a, bs, mn, ops) in w5518:
        emit("W5518_HIT " + hex(a) + " " + bs + " " + mn + " " + ops)
    # sub esp
    se = [(a, bs, mn, ops) for (a, bs, mn, ops) in b
          if mn == "sub" and ops.strip().split(",")[0].strip() == "esp"]
    emit("SUB_ESP_COUNT " + str(len(se)))
    for (a, bs, mn, ops) in se:
        emit("SUB_ESP_HIT " + hex(a) + " " + bs + " " + mn + " " + ops)
    # stores through absolute addresses
    ab = [(a, bs, mn, ops) for (a, bs, mn, ops) in b
          if mn in STORE_MNEM and ABSRE.search(ops)]
    emit("ABS_STORE_COUNT " + str(len(ab)))
    for (a, bs, mn, ops) in ab:
        emit("ABS_STORE_HIT " + hex(a) + " " + bs + " " + mn + " " + ops)

for s in STARTS:
    analyze(s, bodies[s])

# ---------- E8 in-edge census ----------
emit("=== SECTION 6 EXACT E8 IN-EDGE CENSUS (whole corpus) ===")
for t in HELPERS:
    emit("INEDGE_TARGET " + hex(t) + " COUNT " + str(len(in_edges[t])))
    for (a, bs, mn, ops) in in_edges[t]:
        emit("INEDGE " + hex(t) + " FROM " + hex(a) + " " + bs + " " + mn + " " + ops)
for t in FAKE_TGTS:
    emit("INEDGE_FAKE_TARGET " + hex(t) + " COUNT " + str(len(in_edges[t])))
    for (a, bs, mn, ops) in in_edges[t]:
        emit("INEDGE_FAKE " + hex(t) + " FROM " + hex(a) + " " + bs + " " + mn + " " + ops)

# ---------- PE anchors ----------
def load_pe_anchors():
    with open(PE, "rb") as f:
        f.seek(0x3c)
        lfa = struct.unpack("<I", f.read(4))[0]
        f.seek(lfa)
        sig = f.read(4)
        coff = f.read(20)
        nsec = struct.unpack("<H", coff[2:4])[0]
        optsz = struct.unpack("<H", coff[16:18])[0]
        opt = f.read(optsz)
        magic = struct.unpack("<H", opt[:2])[0]
        imagebase = struct.unpack("<I", opt[28:32])[0] if magic == 0x10b else struct.unpack("<Q", opt[24:32])[0]
        sect = []
        for _ in range(nsec):
            s = f.read(40)
            name = s[:8].rstrip(b"\x00").decode("ascii", "replace")
            vsize = struct.unpack("<I", s[8:12])[0]
            vaddr = struct.unpack("<I", s[12:16])[0]
            rawsz = struct.unpack("<I", s[16:20])[0]
            rawptr = struct.unpack("<I", s[20:24])[0]
            sect.append((name, vaddr, vsize, rawptr, rawsz))
        def va2off(va):
            rva = va - imagebase
            for (name, vaddr, vsize, rawptr, rawsz) in sect:
                span = max(vsize, rawsz)
                if vaddr <= rva < vaddr + span:
                    off = rawptr + (rva - vaddr)
                    if off < rawptr + rawsz:
                        return off, name
            return None, None
        def anchor(va, n=32):
            with open(PE, "rb") as g:
                off, name = va2off(va)
                if off is None:
                    return None, name
                g.seek(off)
                data = g.read(n)
                return data, name
        return imagebase, sect, anchor

emit("=== SECTION 7 PE ANCHORS (32 bytes each) ===")
ib, sects, anchor = load_pe_anchors()
emit("PE_IMAGE_BASE " + hex(ib))
for (name, vaddr, vsize, rawptr, rawsz) in sects:
    emit("PE_SECTION " + name + " VA " + hex(ib + vaddr) + " VSIZE " + hex(vsize) + " RAWPTR " + hex(rawptr) + " RAWSZ " + hex(rawsz))
anchor_vas = []
for s in STARTS:
    anchor_vas.append(s)
    b = bodies[s]
    if b:
        anchor_vas.append(b[-1][0])   # first ret
for t in HELPERS:
    for (a, bs, mn, ops) in in_edges[t]:
        anchor_vas.append(a)
seen = set()
for va in anchor_vas:
    if va in seen:
        continue
    seen.add(va)
    data, name = anchor(va, 32)
    if data is None:
        emit("ANCHOR " + hex(va) + " UNAVAILABLE SECTION " + str(name))
    else:
        emit("ANCHOR " + hex(va) + " SECT " + str(name) + " BYTES " + data.hex())

# ---------- containing function ----------
emit("=== SECTION 8 CONTAINING FUNCTION ANALYSIS ===")
emit("PREV_RET_BEFORE_7cbde4 " + (hex(prev_ret_before_de4) if prev_ret_before_de4 is not None else "NONE"))
emit("NEXT_RET_AFTER_7cbe13 " + (hex(next_ret_after_13) if next_ret_after_13 is not None else "NONE"))
emit("CALL_SITES E8 7cbde4 7cbdf5 7cbe04 7cbe13 ALL_DECODE_7cbe1c")
cf_hits = []
if prev_ret_before_de4 is not None and next_ret_after_13 is not None:
    cf = [(a, bs, mn, ops) for (a, bs, mn, ops) in
          [(a, win[a][0], win[a][1], win[a][2]) for a in addrs]
          if prev_ret_before_de4 < a <= next_ret_after_13]
    emit("CF_RANGE " + hex(prev_ret_before_de4) + ".." + hex(next_ret_after_13) + " ROWS " + str(len(cf)))
    for (a, bs, mn, ops) in cf:
        emit("CF_ROW " + hex(a) + " " + bs + " " + mn + " " + ops)
    abs_st = [(a, bs, mn, ops) for (a, bs, mn, ops) in cf
              if mn in STORE_MNEM and ABSRE.search(ops)]
    emit("CF_ABS_STORE_COUNT " + str(len(abs_st)))
    for (a, bs, mn, ops) in abs_st:
        emit("CF_ABS_STORE " + hex(a) + " " + bs + " " + mn + " " + ops)
    pushimm = [(a, bs, mn, ops) for (a, bs, mn, ops) in cf
               if mn == "push" and re.match(r"^\s*(0x[0-9a-fA-F]+|[0-9]+)\b", ops)]
    emit("CF_PUSH_IMM_COUNT " + str(len(pushimm)))
    for (a, bs, mn, ops) in pushimm:
        emit("CF_PUSH_IMM " + hex(a) + " " + bs + " " + mn + " " + ops)
    cfe8 = []
    for (a, bs, mn, ops) in cf:
        t = decode_e8(a, bs)
        if t is not None:
            cfe8.append((a, t, bs, mn, ops))
    emit("CF_E8_COUNT " + str(len(cfe8)))
    for (a, t, bs, mn, ops) in cfe8:
        emit("CF_E8 " + hex(a) + " -> " + hex(t) + " " + bs + " " + mn + " " + ops)
else:
    emit("CF_UNAVAILABLE missing ret boundary")

# ---------- controls ----------
emit("=== SECTION 9 CONTROLS ===")
for s in STARTS:
    if exists(s):
        bs, mn, ops = win[s]
        emit("POS_ROW " + hex(s) + " EXISTS " + bs + " " + mn + " " + ops)
    else:
        emit("POS_ROW " + hex(s) + " MISSING")
if exists(0x7cbde4):
    t = decode_e8(0x7cbde4, win[0x7cbde4][0])
    emit("POS_E8_DECODE 7cbde4 -> " + (hex(t) if t is not None else "NONE") + " EXPECT 0x7cbe1c MATCH " + str(t == 0x7cbe1c))
for t in FAKE_TGTS:
    emit("NEG_FAKE_TARGET " + hex(t) + " E8_INEDGE_COUNT " + str(len(in_edges[t])))
for g in FAKE_GLOBALS:
    emit("NEG_FAKE_GLOBAL " + hex(g) + " OPERAND_REF_COUNT " + str(fake_global_refs[g]))
    for (a, bs, mn, ops) in fake_global_sample[g]:
        emit("NEG_FAKE_GLOBAL_SAMPLE " + hex(a) + " " + bs + " " + mn + " " + ops)

# ---------- result hash ----------
body_text = "\n".join(lines) + "\n"
result_sha = hashlib.sha256(body_text.encode("utf-8")).hexdigest()
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write(body_text)
    f.write("RESULT_SHA256 " + result_sha + " COVERS_ALL_LINES_ABOVE\n")
print("RESULT_SHA256 " + result_sha)
print("WROTE " + OUT + " LINES " + str(len(lines)))
print("ROW_COUNT " + str(row_count))
print("CF_PREV_RET " + str(prev_ret_before_de4) + " CF_NEXT_RET " + str(next_ret_after_13))
for t in HELPERS:
    print("INEDGE " + hex(t) + " " + str(len(in_edges[t])))
for t in FAKE_TGTS:
    print("FAKE_INEDGE " + hex(t) + " " + str(len(in_edges[t])))
for s in STARTS:
    b = bodies[s]
    print("BODY " + hex(s) + " " + ("MISSING" if b is None else (hex(b[-1][0]) + " ROWS " + str(len(b)))))
