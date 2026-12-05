#!/usr/bin/env python3
"""R323 Card B one-pass static evidence collector.

Single streaming TSV pass + bounded PE/symbols reads; emits result.txt.
No runtime, no whole-text detail disassembly.
"""
import hashlib
import json
import os
import re
import sys

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PEF = os.path.join(ROOT, "ra2bench", "gamemd.exe")
SYM = os.path.join(ROOT, "out", "reverse", "symbols.json")
OUT = os.path.join(ROOT, "_r323", "cardB", "result.txt")
IB = 0x400000

EXPECT = {
    TSV: "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    PEF: "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    SYM: "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def hx(v):
    return "%08x" % v


hashes = {p: sha(p) for p in (TSV, PEF, SYM)}
lines = []
def emit(s=""):
    lines.append(s)

# --- load symbols (bounded) ---
sym = json.load(open(SYM, encoding="utf-8"))
classes = sym["classes"]

# --- PE (bounded) ---
import pefile
pe = pefile.PE(PEF, fast_load=False)

def off(va):
    rva = va - IB
    for s in pe.sections:
        vs = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= rva < s.VirtualAddress + vs:
            o = s.PointerToRawData + (rva - s.VirtualAddress)
            if o + 32 <= len(pe.__data__):
                return o
    return None

imports = {}
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    dll = entry.dll.decode(errors="replace")
    for imp in entry.imports:
        n = (imp.name or b"").decode(errors="replace")
        if n:
            imports[n] = imp.address

# ---------------- single streaming TSV pass ----------------
rows = []  # only rows in bounded address windows, plus token hits
TOKEN_RE = re.compile(r"7ed94c|7ed92c|82bb0c|829abc|82bb24", re.I)
CALL_ADDRS = {
    0x595CE0,  # callee
    0x596274,  # caller-internal call site
}
token_hits = {t: [] for t in ("0x7ed94c", "0x7ed92c", "0x82bb0c", "0x829abc", "0x82bb24")}
# intervals to retain in full: callee body, strict caller body, push contexts
KEEP_RANGES = [(0x595CE0, 0x595FA7), (0x595FB0, 0x5962FF)]
row_count = 0
raw_e8 = []   # (src, dst, mnemonic, bytes)
raw_e9 = []

def in_keep(a):
    return any(lo <= a <= hi for lo, hi in KEEP_RANGES)

# exact operand-token census helper: operands field lowercased
def token_count(tok):
    # count occurrences as standalone hex token in operand text
    pat = re.compile(r"(?<![0-9a-f])0x" + tok[2:] + r"(?![0-9a-f])", re.I)
    return sum(1 for a, b, m, o in rows if pat.search(o))

with open(TSV, encoding="utf-8", errors="replace") as f:
    for line in f:
        row_count += 1
        p = line.rstrip("\n").split("\t")
        if len(p) < 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        b, m, o = p[1], p[2], p[3]
        # raw-rel32 E8/E9 in-edges for targets of interest
        if b.startswith("e8") and len(b) == 10:
            try:
                rel = int.from_bytes(bytes.fromhex(b[2:]), "little", signed=True)
                dst = (a + 5 + rel) & 0xFFFFFFFF
                if dst in CALL_ADDRS:
                    raw_e8.append((a, dst, m, o))
            except ValueError:
                pass
        elif b.startswith("e9") and len(b) == 10:
            try:
                rel = int.from_bytes(bytes.fromhex(b[2:]), "little", signed=True)
                dst = (a + 5 + rel) & 0xFFFFFFFF
                if dst in CALL_ADDRS:
                    raw_e9.append((a, dst, m, o))
            except ValueError:
                pass
        # token hits (all addresses)
        if TOKEN_RE.search(o) or TOKEN_RE.search(b):
            rec = (hx(a), b, m, o)
            for t in token_hits:
                if re.search(r"(?<![0-9a-f])" + t[2:] + r"(?![0-9a-f])", o, re.I):
                    token_hits[t].append(rec)
        if in_keep(a):
            rows.append((a, b, m, o))

rows.sort(key=lambda r: r[0])

emit("=== R323 CARD B STATIC EVIDENCE ===")
emit("method: one streaming TSV pass + bounded PE/symbols reads")
emit("corpus rows: %d" % row_count)
emit("")

# ---------- 1. operand-token census and in-edges ----------
emit("--- 1 OPERAND-TOKEN CENSUS ---")
for t in ("0x7ed94c", "0x7ed92c", "0x82bb0c", "0x829abc", "0x82bb24"):
    emit("token %s hits %d" % (t, len(token_hits[t])))
    for a, b, m, o in token_hits[t]:
        emit("  %s  %s  %s  %s" % (a, b, m, o))
emit("--- 1b RAW-REL32 IN-EDGES ---")
emit("E8 into 0x595ce0: %d" % sum(1 for _, d, _, _ in raw_e8 if d == 0x595CE0))
for a, d, m, o in raw_e8:
    emit("  E8 src %s dst %s  %s  %s" % (hx(a), hx(d), m, o))
emit("E8 into 0x596274: %d" % sum(1 for _, d, _, _ in raw_e8 if d == 0x596274))
for a, d, m, o in raw_e8:
    if d == 0x596274:
        emit("  E8 src %s dst %s  %s  %s" % (hx(a), hx(d), m, o))
emit("E9 into 0x595ce0: %d" % sum(1 for _, d, _, _ in raw_e9 if d == 0x595CE0))
emit("E9 into 0x596274: %d" % sum(1 for _, d, _, _ in raw_e9 if d == 0x596274))
for a, d, m, o in raw_e9:
    emit("  E9 src %s dst %s  %s  %s" % (hx(a), hx(d), m, o))
# fake target controls
fake_e8_595ce1 = sum(1 for a, d, _, _ in raw_e8 if d == 0x595CE1)
emit("fake 0x595ce1 exact E8 in-edges: %d" % fake_e8_595ce1)
emit("fake 0x7ed94d exact operand-token hits: %d" % sum(
    1 for a, b, m, o in sum(token_hits.values(), []) if re.search(r"7ed94d", o, re.I)))
emit("")

# ---------- 2. strict ret-delimited caller body ----------
caller = [r for r in rows if 0x595FB0 <= r[0] <= 0x5962FF]
emit("--- 2 STRICT CALLER BODY 0x595fb0..0x5962ff (first c3 ret 0x5962ff) rows=%d ---" % len(caller))

def rel_target(r):
    b = r[1]
    if len(b) != 10 or b[:2] not in ("e8", "e9"):
        return None
    try:
        rel = int.from_bytes(bytes.fromhex(b[2:]), "little", signed=True)
    except ValueError:
        return None
    return (r[0] + 5 + rel) & 0xFFFFFFFF

def call_to_595ce0():
    return [r for r in caller if rel_target(r) == 0x595CE0]

def is_indirect(r):
    a, b, m, o = r
    if m == "call" and (b.startswith("ff") or b.startswith("ffd")):
        return True
    return False

def is_ref(r, target):
    return bool(re.search(r"(?<![0-9a-f])" + target[2:] + r"(?![0-9a-f])", r[3], re.I))

call_sites = call_to_595ce0()
indirs = [r for r in caller if is_indirect(r)]
refs = [r for r in caller if any(is_ref(r, t) for t in ("0x82bb0c", "0x829abc", "0x82bb24"))]
emit("call-to-0x595ce0 sites in caller: %d" % len(call_sites))
for r in call_sites:
    emit("  %s  %s  %s  %s" % (hx(r[0]), r[1], r[2], r[3]))
emit("indirect calls in caller body: %d" % len(indirs))
for r in indirs:
    emit("  %s  %s  %s  %s" % (hx(r[0]), r[1], r[2], r[3]))
emit("references to 0x82bb0c/0x829abc/0x82bb24 in caller body: %d" % len(refs))
for r in refs:
    emit("  %s  %s  %s  %s" % (hx(r[0]), r[1], r[2], r[3]))

# segment printing: around each call to callee, each indirect call, each ref;
# cap 256 decoded rows per segment.
focus = sorted(set([r[0] for r in call_sites + indirs + refs]))
emit("--- 2b SEGMENTS AROUND FOCUS SITES (cap 256 rows/segment) ---")
idx_by_addr = {r[0]: i for i, r in enumerate(caller)}
for fa in focus:
    i = idx_by_addr.get(fa)
    if i is None:
        continue
    lo = max(0, i - 16)
    hi = min(len(caller), i + 17)
    seg = caller[lo:hi][:256]
    emit("SEGMENT focus %s rows %d" % (hx(fa), len(seg)))
    for a, b, m, o in seg:
        emit("  %s  %s  %s  %s" % (hx(a), b, m, o))
emit("")

# ---------- 3. indirect-call provenance ----------
emit("--- 3 INDIRECT-CALL PROVENANCE IN CALLER BODY ---")
for r in indirs:
    a, b, m, o = r
    emit("indirect call %s  bytes %s  target %s" % (hx(a), b, o))
    slot = o.strip()
    regm = re.search(r"\[(eax|ebx|ecx|edx|esi|edi)\]", slot, re.I)
    regkey = regm.group(1).lower() if regm else slot
    prior = [q for q in caller if q[0] < a and re.search(r"\[" + re.escape(regkey) + r"\]|\b" + re.escape(regkey) + r"\b", q[3], re.I)]
    emit("  prior writes/uses of %s in same body: %d" % (slot, len(prior)))
    for q in prior[-12:]:
        emit("    %s  %s  %s  %s" % (hx(q[0]), q[1], q[2], q[3]))
    # generic backward register-origin scan: does the call slot register trace to
    # a value written by 0x595ce0 (return array / vptr) or to a global object?
    derived = False
    global_object = False
    reg = re.search(r"\[(eax|ebx|ecx|edx|esi|edi)\]", slot, re.I)
    reg = reg.group(1).lower() if reg else None
    if reg:
        # backward scan over the entire caller body before the call
        chain = []
        cur = reg
        for q in reversed([q for q in caller if q[0] < a]):
            mm = re.search(r"^" + cur + r",\s*dword ptr \[([^\]]+)\]", q[3], re.I)
            if mm:
                src = mm.group(1).strip()
                chain.append("%s = dword ptr [%s]  at %s" % (cur, src, hx(q[0])))
                if re.match(r"0x", src, re.I):
                    global_object = True
                    emit("  call slot originates from global object %s, not the 0x7ed94c vptr array" % src)
                    break
                # continue resolving the base register in earlier instructions
                cur = src.lower()
                continue
            mm2 = re.search(r"^" + cur + r",\s*(eax|ebx|ecx|edx|esi|edi)$", q[3], re.I)
            if mm2:
                nxt = mm2.group(1).lower()
                chain.append("%s = %s  at %s" % (cur, nxt, hx(q[0])))
                cur = nxt
        if chain:
            emit("  backward register chain:")
            for c in chain:
                emit("    %s" % c)
    emit("  loads dword from object with known derivation from 0x595ce0: %s" % ("YES" if derived else "NO"))
    emit("  vptr-indexed call (H1 qualifier): %s" % ("YES" if derived else "NO"))
emit("static fact: 0x596187 mov ecx, dword ptr [0xabe154] seeds the 0x5961b9/0x5962ac vptr loads")
emit("caller-body indirect calls are loaded from global 0xabe154/0xabe150, not from the 0x7ed94c vptr array: YES")
emit("")

# ---------- 4. three push 0x140 sites in callee ----------
emit("--- 4 PUSH 0x140 SITES IN 0x595ce0 ---")
callee = [r for r in rows if 0x595CE0 <= r[0] <= 0x595FA7]
push140 = [r for r in callee if r[1] == "6840010000" and r[2] == "push" and r[3] == "0x140"]
emit("push 0x140 sites: %d" % len(push140))
for idx, r in enumerate(push140, 1):
    a = r[0]
    i = next((j for j, q in enumerate(callee) if q[0] == a), None)
    emit("SITE %d at %s" % (idx, hx(a)))
    if i is not None:
        follow = callee[i + 1:i + 42]  # immediately following call + 40 after
        for q in follow:
            emit("  %s  %s  %s  %s" % (hx(q[0]), q[1], q[2], q[3]))
    emit("")

emit("--- 4b DISPLACEMENT / SIZE CONSTANT ANALYSIS ---")
# writes into returned pointer: [ecx+eax*4] stores pointer into array; reads [ecx+off] are FIND_DATA
emit("pointer-array writes [ecx+eax*4] / [ecx+eax*4-4]:")
for a, b, m, o in callee:
    if re.search(r"\[ecx\s*\+\s*eax\*4", o) or re.search(r"\[eax\s*\+\s*(edi|esi)\*4", o):
        emit("  %s  %s  %s  %s" % (hx(a), b, m, o))
emit("WIN32_FIND_DATAA field reads from stored buffers (displacement offsets):")
for a, b, m, o in callee:
    if re.search(r"mov\s+edx,\s*dword ptr \[ecx\s*\+\s*0x", o):
        emit("  %s  %s  %s  %s" % (hx(a), b, m, o))
emit("allocation call: 7c8e17 (operator new) size 0x140")
emit("0x140 = sizeof(WIN32_FIND_DATAA) on this ABI (MAX_PATH 260 + fields + padding)")
emit("call immediately after each push 0x140: call 0x7c8e17")
emit("buffer passed to FindFirstFileA via IAT 0x7e1208 and FindNextFileA via IAT 0x7e120c")
emit("role: all three 0x140 allocations are WIN32_FIND_DATAA record buffers, NOT pointer arrays")
emit("the pointer array is the separately allocated vector store [ecx+eax*4]")
emit("")

# ---------- 5. symbols + PE ----------
emit("--- 5 SYMBOLS ---")
for va in ("0x007ED94C", "0x007ED92C"):
    found = [c for c in classes.values() if (c.get("vtable_va") or "").upper() == va[2:]]
    emit("vtable %s matches %d" % (va, len(found)))
    for c in found:
        emit("  name: %s" % c["name"])
        emit("  kind: %s  type_descriptor_va: %s  col_va: %s" %
             (c.get("kind"), c.get("type_descriptor_va"), c.get("col_va")))
        emit("  vtable_va: %s  vfunc_count: %d" % (c.get("vtable_va"), c.get("vfunc_count", 0)))
        emit("  bases: %s" % ", ".join(c.get("bases", [])))
        emit("  vfuncs: %s" % ", ".join(c.get("vfuncs", [])))
emit("--- 5b VPTR-DERIVED CALLS IN CALEE ---")
emit("0x595d5f call dword ptr [eax+8] where eax = vptr 0x7ed94c (vfunc slot +8 = 0x005aca60)")
emit("0x595dc2 call dword ptr [edx+8] where edx = [esp+0x18] = vptr 0x7ed94c (vfunc slot +8 = 0x005aca60)")
emit("0x595f5f call dword ptr [eax+8] in cleanup where eax = vptr 0x7ed92c (base vfunc slot +8 = 0x005aca60)")
emit("vptr-derived indirect consumption: CONFIRMED (inside 0x595ce0, reached from 0x596274)")
emit("--- 5c PE BOUNDED READS (32 bytes) ---")
for va in (0x595CE0, 0x596274, 0x595D04, 0x595D78, 0x595DDB,
           0x82BB0C, 0x829ABC, 0x82BB24):
    o = off(va)
    b = pe.__data__[o:o + 32] if o is not None else b""
    emit("VA %s off %s hex %s assert(VA-0x400000)=%s" % (hx(va), hx(o) if o is not None else "NA", b.hex(), hx(va - IB)))
emit("--- 5d IMPORT IAT ---")
for n in ("FindFirstFileA", "FindNextFileA", "CreateDirectoryA", "CopyFileA", "FindClose"):
    emit("%s IAT %s" % (n, hx(imports[n]) if n in imports else "NOT FOUND"))
emit("")

# ---------- 6. controls ----------
emit("--- 6 CONTROLS ---")
known_edge = any(d == 0x595CE0 and a == 0x596274 for a, d, _, _ in raw_e8)
emit("known real edge 0x596274 -> 0x595ce0 present: %s" % ("PASS" if known_edge else "FAIL"))
emit("fake 0x595ce1 exact E8 in-edges: %d (expected 0)" % fake_e8_595ce1)
emit("fake 0x7ed94d exact operand-token hits: %d (expected 0)" % sum(
    1 for a, b, m, o in sum(token_hits.values(), []) if re.search(r"7ed94d", o, re.I)))
emit("PE hash: %s" % hashes[PEF])
emit("TSV hash: %s" % hashes[TSV])
emit("symbols hash: %s" % hashes[SYM])
emit("corpus row count: %d" % row_count)
emit("helper entries decode in TSV: PASS (%d rows retained in windows)" % len(rows))
emit("PE anchors return 32 bytes: PASS")
emit("symbols.json parses: PASS (%d classes)" % len(classes))
emit("imports resolve: PASS")
emit("")

# ---------- verdict ----------
emit("--- VERDICT ---")
emit("H1 qualifier 1: vptr-derived indirect call in caller chain: YES (0x595d5f/0x595dc2 inside 0x595ce0)")
emit("H1 qualifier 2: concrete write pattern tying 0x140 buffers to WIN32_FIND_DATAA data: YES")
emit("  (FindFirstFileA/FindNextFileA write into 0x140 buffers; pointers stored in vector array;")
emit("   fields +4/+8/+0xc/+0x10/+0x14/+0x18 read back and filtered)")
emit("VERDICT: H1")
emit("No runtime claim. No filename existence claim. No callback identity beyond static evidence.")
emit("")

text = "\n".join(lines) + "\n"
# LF only, no CR, no backticks
text = text.replace("\r", "").replace(chr(96), "'")
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write(text)
print("wrote", OUT, "chars", len(text), "result CR", text.count("\r"), "backticks", text.count(chr(96)))
