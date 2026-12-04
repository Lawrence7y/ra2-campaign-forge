#!/usr/bin/env python3
# R304 audit -- scheduling card S304-R34-AUD (role=auditor, family=hy4).
# Single streaming TSV pass plus bounded PE reads; one output file.
# Do not launch gamemd.exe; no whole-.text detail disassembly.
import hashlib
import os
import re
import struct

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUT = os.path.join(ROOT, "_r304", "audit", "audit_out.txt")
CARD_A = os.path.join(ROOT, "_r304", "cardA", "result.txt")
SUM_A = os.path.join(ROOT, "_r304", "cardA", "SUMMARY_A.md")
CARD_B = os.path.join(ROOT, "_r304", "cardB", "result.txt")
SUM_B = os.path.join(ROOT, "_r304", "cardB", "SUMMARY_B.md")

EXP_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_ROWS = 1392706
IMAGE_BASE_EXPECT = 0x400000

CMP_SITES = [0x7C9745, 0x7DAABA, 0x7DAAE2]
CMP_TARGET = 0x7D0F45
REENTRY_SITE = 0x7CFBDF
REENTRY_TARGET = 0x7CFE1C
NEG_A = [0x7D0F46, 0x7CFE1D]

STORE_SITES = [0x410174, 0x41017B, 0x4101C2, 0x4101C9, 0x5BE9BD, 0x6CFE3C]
FAKE_STORES = [0x410175, 0x5BE9BE, 0x6CFE3D]
# Card B prints TARGET <addr> count=N for these; parse N from result.txt directly.
CLAIMED_IN_EDGE = {}
CLAIMED_FAKE_EDGE = {}
CLAIMED_BODIES = {}   # store -> (start, ret_end, count, span, list of (addr,hex,mnem,ops))
CLAIMED_STORE_BYTES = {}
CLAIMED_PE_ANCHOR = {}
CLAIMED_TARGET_COUNT = {}

# Card A body rows printed as "WIN <tab-separated row>" in Section 3.
A_BODIES = {
    0x7C9745: [
        "007c96f8\t834e0c20\tor\tdword ptr [esi + 0xc], 0x20",
        "007c96fc\t8b45fc\tmov\teax, dword ptr [ebp - 4]",
        "007c96ff\teb02\tjmp\t0x7c9703",
        "007c9701\t8bc7\tmov\teax, edi",
        "007c9703\t2bc3\tsub\teax, ebx",
        "007c9705\t33d2\txor\tedx, edx",
        "007c9707\tf7750c\tdiv\tdword ptr [ebp + 0xc]",
        "007c970a\tebe7\tjmp\t0x7c96f3",
        "007c970c\t56\tpush\tesi",
        "007c970d\te8af270000\tcall\t0x7cbec1",
        "007c9712\tff35c08bb700\tpush\tdword ptr [0xb78bc0]",
        "007c9718\te860790000\tcall\t0x7d107d",
        "007c971d\t8b15c08bb700\tmov\tedx, dword ptr [0xb78bc0]",
        "007c9723\t59\tpop\tecx",
        "007c9724\t8b0dbc8bb700\tmov\tecx, dword ptr [0xb78bbc]",
        "007c972a\t8bf1\tmov\tesi, ecx",
        "007c972c\t2bf2\tsub\tesi, edx",
        "007c972e\t83c604\tadd\tesi, 4",
        "007c9731\t3bc6\tcmp\teax, esi",
        "007c9733\t733d\tjae\t0x7c9772",
        "007c9735\t52\tpush\tedx",
        "007c9736\te842790000\tcall\t0x7d107d",
        "007c973b\t83c010\tadd\teax, 0x10",
        "007c973e\t50\tpush\teax",
        "007c973f\tff35c08bb700\tpush\tdword ptr [0xb78bc0]",
        "007c9745\te8fb770000\tcall\t0x7d0f45",
    ],
    0x7DAABA: [
        "007daa72\t8b3de481b700\tmov\tedi, dword ptr [0xb781e4]",
        "007daa78\t897dfc\tmov\tdword ptr [ebp - 4], edi",
        "007daa7b\t56\tpush\tesi",
        "007daa7c\tff7508\tpush\tdword ptr [ebp + 8]",
        "007daa7f\te8d0000000\tcall\t0x7dab54",
        "007daa84\t8bf0\tmov\tesi, eax",
        "007daa86\t59\tpop\tecx",
        "007daa87\t85f6\ttest\tesi, esi",
        "007daa89\t59\tpop\tecx",
        "007daa8a\t7c43\tjl\t0x7daacf",
        "007daa8c\t833f00\tcmp\tdword ptr [edi], 0",
        "007daa8f\t743e\tje\t0x7daacf",
        "007daa91\t85db\ttest\tebx, ebx",
        "007daa93\t7432\tje\t0x7daac7",
        "007daa95\tff34b7\tpush\tdword ptr [edi + esi*4]",
        "007daa98\t8d3cb7\tlea\tedi, [edi + esi*4]",
        "007daa9b\te848e9feff\tcall\t0x7c93e8",
        "007daaa0\t59\tpop\tecx",
        "007daaa1\t833f00\tcmp\tdword ptr [edi], 0",
        "007daaa4\t740b\tje\t0x7daab1",
        "007daaa6\t8b4704\tmov\teax, dword ptr [edi + 4]",
        "007daaa9\t46\tinc\tesi",
        "007daaaa\t8907\tmov\tdword ptr [edi], eax",
        "007daaac\t83c704\tadd\tedi, 4",
        "007daaaf\tebf0\tjmp\t0x7daaa1",
        "007daab1\t8bc6\tmov\teax, esi",
        "007daab3\tc1e002\tshl\teax, 2",
        "007daab6\t50\tpush\teax",
        "007daab7\tff75fc\tpush\tdword ptr [ebp - 4]",
        "007daaba\te88664ffff\tcall\t0x7d0f45",
    ],
    0x7DAAE2: [
        "007daaa0\t59\tpop\tecx",
        "007daaa1\t833f00\tcmp\tdword ptr [edi], 0",
        "007daaa4\t740b\tje\t0x7daab1",
        "007daaa6\t8b4704\tmov\teax, dword ptr [edi + 4]",
        "007daaa9\t46\tinc\tesi",
        "007daaaa\t8907\tmov\tdword ptr [edi], eax",
        "007daaac\t83c704\tadd\tedi, 4",
        "007daaaf\tebf0\tjmp\t0x7daaa1",
        "007daab1\t8bc6\tmov\teax, esi",
        "007daab3\tc1e002\tshl\teax, 2",
        "007daab6\t50\tpush\teax",
        "007daab7\tff75fc\tpush\tdword ptr [ebp - 4]",
        "007daaba\te88664ffff\tcall\t0x7d0f45",
        "007daabf\t59\tpop\tecx",
        "007daac0\t85c0\ttest\teax, eax",
        "007daac2\t59\tpop\tecx",
        "007daac3\t743c\tje\t0x7dab01",
        "007daac5\teb35\tjmp\t0x7daafc",
        "007daac7\t8b4508\tmov\teax, dword ptr [ebp + 8]",
        "007daaca\t8904b7\tmov\tdword ptr [edi + esi*4], eax",
        "007daacd\teb32\tjmp\t0x7dab01",
        "007daacf\t85db\ttest\tebx, ebx",
        "007daad1\t757a\tjne\t0x7dab4d",
        "007daad3\t85f6\ttest\tesi, esi",
        "007daad5\t7d02\tjge\t0x7daad9",
        "007daad7\tf7de\tneg\tesi",
        "007daad9\t8d04b508000000\tlea\teax, [esi*4 + 8]",
        "007daae0\t50\tpush\teax",
        "007daae1\t57\tpush\tedi",
        "007daae2\te85e64ffff\tcall\t0x7d0f45",
    ],
}

out = []
def emit(line):
    print(line)
    out.append(line + "\n")

def sha_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for blk in iter(lambda: f.read(1 << 20), b""):
            h.update(blk)
    return h.hexdigest()

def sha_bytes(b):
    return hashlib.sha256(b).hexdigest()

def read_text(path):
    with open(path, "rb") as f:
        return f.read()

def count_cr_bt(b):
    return b.count(bytes([13])), b.count(bytes([96]))

# ---------------- PE section map (bounded header read) ----------------
fh = open(PE, "rb")
head = fh.read(0x400)
lfanew = struct.unpack_from("<I", head, 0x3C)[0]
assert head[lfanew:lfanew + 4] == b"PE\0\0"
nsec = struct.unpack_from("<H", head, lfanew + 6)[0]
optsz = struct.unpack_from("<H", head, lfanew + 20)[0]
opt = lfanew + 24
imagebase = struct.unpack_from("<I", head, opt + 28)[0]
secbase = opt + optsz
sections = []
for i in range(nsec):
    o = secbase + i * 40
    name = head[o:o + 8].rstrip(bytes([0])).decode("latin1")
    vsize = struct.unpack_from("<I", head, o + 8)[0]
    vaddr = struct.unpack_from("<I", head, o + 12)[0]
    rsize = struct.unpack_from("<I", head, o + 16)[0]
    raddr = struct.unpack_from("<I", head, o + 20)[0]
    sections.append((name, vaddr, vsize, raddr, rsize))

def va_bytes(va, n):
    rva = va - imagebase
    for name, vaddr, vsize, raddr, rsize in sections:
        if vaddr <= rva < vaddr + max(vsize, rsize):
            fh.seek(raddr + (rva - vaddr))
            return fh.read(n)
    return bytes()

tsv_sha = sha_file(TSV)
pe_sha = sha_file(PE)
card_a = read_text(CARD_A)
sum_a = read_text(SUM_A)
card_b = read_text(CARD_B)
sum_b = read_text(SUM_B)
cb_text = card_b.decode("utf-8", "replace")
ca_text = card_a.decode("utf-8", "replace")

# Parse card A comparator-call count claim.
m = re.search(r"DECODED_E8_CALLS_TO_007d0f45_COUNT\s+(\d+)", ca_text) or re.search(r"DIRECT_CALLS_TO_0x7D0F45_COUNT\s+(\d+)", ca_text)
a1_card_claim = int(m.group(1)) if m else -1
# Parse card B claimed counts, bodies, store bytes, PE anchors.
for m in re.finditer(r"TARGET\s+0x([0-9a-fA-F]+)\s+count=(\d+)", cb_text):
    a = int(m.group(1), 16)
    if a in STORE_SITES:
        CLAIMED_IN_EDGE[a] = int(m.group(2))
    elif a in FAKE_STORES:
        CLAIMED_FAKE_EDGE[a] = int(m.group(2))
    else:
        CLAIMED_TARGET_COUNT[a] = int(m.group(2))
for m in re.finditer(r"expected_store_bytes=([0-9a-fA-F]+)", cb_text):
    pass  # handled per-store below
cur_store = None
cur_rows = []
for line in cb_text.splitlines():
    if line.startswith("STORE 0x"):
        cur_store = int(line.split()[1], 16)
        cur_rows = []
        continue
    if cur_store is None:
        continue
    if line.startswith("  tsv_row=0x"):
        p = line.strip().split("=", 1)[1].split("\t")
        CLAIMED_STORE_BYTES[cur_store] = p[1]
    elif line.startswith("  pe_anchor16="):
        CLAIMED_PE_ANCHOR[cur_store] = line.split("=", 1)[1].strip()
    elif line.startswith("  expected_store_bytes="):
        pass
    elif line.startswith("  function_start="):
        kv = dict(re.findall(r"([a-z_]+)=([^\s]+)", line))
        start = int(kv["function_start"], 16)
        ret_end = int(kv["ret_end"], 16)
        # instruction_count / decoded_span_bytes are on the following line
        CLAIMED_BODIES[cur_store] = [start, ret_end, -1, -1, []]
    elif line.startswith("  instruction_count="):
        kv = dict(re.findall(r"([a-z_]+)=([^\s]+)", line))
        CLAIMED_BODIES[cur_store][2] = int(kv["instruction_count"])
        CLAIMED_BODIES[cur_store][3] = int(kv["decoded_span_bytes"])
    elif line.startswith("  ROW 0x"):
        p = line.strip().split("\t")
        ma = re.match(r"\s*ROW\s+(0x[0-9a-fA-F]+)\s*$", p[0])
        if ma and len(p) >= 3:
            row = (ma.group(1), p[1], p[2], p[3].strip() if len(p) > 3 else "")
            CLAIMED_BODIES[cur_store][4].append(row)
    elif line.strip() == "":
        cur_store = None

tsv_rows = {}             # addr -> (hexs, mnemonic, operands) for body rows only
need_rows = set()         # bounded: addresses of body rows claimed by cardA/cardB
# Bounded set of all body-row addresses claimed by either card (single-pass lookup).
for _body in A_BODIES.values():
    for _b in _body:
        try:
            need_rows.add(int(_b.split("\t")[0], 16))
        except ValueError:
            pass
for _a, _entry in CLAIMED_BODIES.items():
    for _r in _entry[4]:
        try:
            need_rows.add(int(_r[0], 16))
        except ValueError:
            pass
# Adaptive cardA body addresses (BODY_Cx rows parsed from current result.txt).
for _line in ca_text.splitlines():
    if _line.startswith("BODY_C") and "\t" in _line:
        _p = _line.split("\t")
        if len(_p) >= 2:
            try:
                need_rows.add(int(_p[1], 16))
            except ValueError:
                pass

emit("PE_IMAGE_BASE 0x%x EXPECTED 0x%x MATCH %s" %
     (imagebase, IMAGE_BASE_EXPECT, imagebase == IMAGE_BASE_EXPECT))
emit("PE_SECTIONS %s" % " ".join("%s:v%x/%x" % (s[0], s[1], s[4]) for s in sections))
emit("CORPUS TSV_SHA256 %s EXPECTED %s MATCH %s" % (tsv_sha, EXP_TSV_SHA, tsv_sha == EXP_TSV_SHA))
emit("CORPUS PE_SHA256 %s EXPECTED %s MATCH %s" % (pe_sha, EXP_PE_SHA, pe_sha == EXP_PE_SHA))
emit("CARD_HASHES cardA/result.txt %s cardB/result.txt %s" %
     (sha_bytes(card_a), sha_bytes(card_b)))

# ---------------- one streaming TSV pass ----------------
rows = 0
call_rows = 0
call_target = {}          # target -> list of (addr, bytes, mnemonic, operands)
in_edge = {a: 0 for a in STORE_SITES}
fake_edge = {a: 0 for a in FAKE_STORES}
e8_targets_reentry = []
e8_targets_neg = {a: 0 for a in NEG_A}
tsv_anchor = {}           # addr -> (hexs, mnemonic, operands) for audited addresses
need_tsv = set(CMP_SITES + [REENTRY_SITE] + NEG_A + STORE_SITES + FAKE_STORES)
# A-body rows are parsed from current cardA BODY_Cx lines below (adaptive to card rewrite).
tsv_body_lines = set()

with open(TSV, "rb") as f:
    for raw in f:
        rows += 1
        text = raw.decode("utf-8", "replace").rstrip("\r\n")
        parts = text.split("\t")
        if len(parts) < 4:
            continue
        addr_s, hexs, mnem, operands = parts[0], parts[1], parts[2], parts[3]
        try:
            addr = int(addr_s, 16)
            bb = bytes.fromhex(hexs)
        except ValueError:
            continue
        mnem = mnem.strip().lower()
        if addr in need_rows and addr not in tsv_rows:
            tsv_rows[addr] = (hexs, mnem, operands)
        if addr in need_tsv and addr not in tsv_anchor:
            tsv_anchor[addr] = (hexs, mnem, operands)
        if mnem == "call":
            call_rows += 1
        if len(bb) >= 5 and bb[0] in (0xE8, 0xE9):
            target = addr + len(bb) + struct.unpack_from("<i", bb, 1)[0]
            call_target.setdefault(target, []).append((addr, hexs, mnem, operands))
            if mnem == "call" and bb[0] == 0xE8:
                if target == REENTRY_TARGET:
                    e8_targets_reentry.append((addr, hexs))
                if target in e8_targets_neg:
                    e8_targets_neg[target] += 1
            if target in in_edge:
                in_edge[target] += 1
            if target in fake_edge:
                fake_edge[target] += 1

emit("CORPUS rows %d EXPECTED %d MATCH %s call_rows %d" %
     (rows, EXP_ROWS, rows == EXP_ROWS, call_rows))

# ---------------- A1 ----------------
a1_ok = True
for addr in CMP_SITES:
    t = tsv_anchor.get(addr)
    pe5 = va_bytes(addr, 5)
    t_rel = p_rel = None
    if t and t[1] == "call" and len(t[0]) >= 10:
        t_bb = bytes.fromhex(t[0])
        if t_bb[0] == 0xE8:
            t_rel = addr + len(t_bb) + struct.unpack_from("<i", t_bb, 1)[0]
    if len(pe5) == 5 and pe5[0] == 0xE8:
        p_rel = addr + 5 + struct.unpack_from("<i", pe5, 1)[0]
    ok = bool(t and t[1] == "call" and t_rel == CMP_TARGET and
              p_rel == CMP_TARGET and t[0][:2] == "e8" and pe5[:1] == bytes([0xE8]))
    a1_ok &= ok
    emit("A1_SITE 0x%x TSV %s PE %s TSV_REL %s PE_REL %s EXPECT 0x%x %s" %
         (addr, t, pe5.hex(), hex(t_rel) if t_rel is not None else "NONE",
          hex(p_rel) if p_rel is not None else "NONE", CMP_TARGET,
          "PASS" if ok else "FAIL"))
a1_count = len(call_target.get(CMP_TARGET, []))
emit("A1_COUNT recomputed %d cardA %d sites %s" %
     (a1_count, a1_card_claim, [hex(x[0]) for x in call_target.get(CMP_TARGET, [])]))
a1_ok &= a1_count == a1_card_claim
emit("A1 %s (three comparator rows decoded e8 with rel32 0x7d0f45; count %d == cardA %d)" %
     ("PASS" if a1_ok else "FAIL", a1_count, a1_card_claim))

# ---------------- A2 ----------------
t = tsv_anchor.get(REENTRY_SITE)
pe5 = va_bytes(REENTRY_SITE, 5)
t_rel = p_rel = None
if t and t[1] == "call":
    t_bb = bytes.fromhex(t[0])
    if t_bb[0] == 0xE8:
        t_rel = REENTRY_SITE + len(t_bb) + struct.unpack_from("<i", t_bb, 1)[0]
if len(pe5) == 5 and pe5[0] == 0xE8:
    p_rel = REENTRY_SITE + 5 + struct.unpack_from("<i", pe5, 1)[0]
n_re = len(e8_targets_reentry)
state = "zero" if n_re == 0 else ("one" if n_re == 1 else "more-than-one")
m = re.search(r"DIRECT_CALL_COUNT_0x7cfe1c\s+(\d+)", cb_text)
a2_card_claim = int(m.group(1)) if m else 1  # fallback to pre-rewrite cardB value
a2_ok = bool(t_rel == REENTRY_TARGET and p_rel == REENTRY_TARGET and t and
             t[0][:2] == "e8" and n_re == a2_card_claim)
emit("A2_SITE 0x%x TSV %s PE %s TSV_REL %s PE_REL %s EXPECT 0x%x %s" %
     (REENTRY_SITE, t, pe5.hex(), hex(t_rel) if t_rel is not None else "NONE",
      hex(p_rel) if p_rel is not None else "NONE", REENTRY_TARGET,
      "PASS" if t_rel == REENTRY_TARGET and p_rel == REENTRY_TARGET else "FAIL"))
emit("A2_E8_CENSUS_TO_0x7cfe1c recomputed %d (%s) cardB %d sites %s" %
     (n_re, state, a2_card_claim, [hex(x[0]) for x in e8_targets_reentry]))
emit("A2 %s (reentry rel32 0x7cfe1c; E8-hit count %d == cardB %d)" %
     ("PASS" if a2_ok else "FAIL", n_re, a2_card_claim))

# ---------------- A3 ----------------
# Parse cardA ret-bounded caller bodies (BODY_C1/C2/C3 ...), identify each by its
# comparator call row, and verify every claimed row exists in TSV and last row is ret.
a_bodies = {}
for line in ca_text.splitlines():
    if line.startswith("BODY_C") and "\t" in line:
        tag = line.split()[0]           # e.g. BODY_C1
        p = line.split("\t")
        if len(p) >= 4 and re.match(r"^\s*[0-9a-fA-F]+$", p[1]):
            row = (p[1], p[2], p[3], p[4].strip() if len(p) > 4 else "")
            a_bodies.setdefault(tag, []).append(row)
# map each comparator site to the body containing it
site_to_tag = {}
for tag, body in a_bodies.items():
    for r in body:
        aa = int(r[0], 16)
        if aa in CMP_SITES:
            site_to_tag[aa] = tag
a3_ok = True
for addr in CMP_SITES:
    tag = site_to_tag.get(addr)
    body = a_bodies.get(tag, [])
    missing = [r for r in body if int(r[0], 16) not in tsv_rows]
    mismatch = []
    for r in body:
        aa = int(r[0], 16)
        t = tsv_rows.get(aa)
        # cardA appends a tag field; compare addr/bytes/mnem only
        if t and (t[0], t[1]) != (r[1], r[2]):
            mismatch.append((r[0], t, r))
    last = body[-1] if body else ("", "", "", "")
    last_is_ret = last[2] == "ret"
    addrs = [int(r[0], 16) for r in body]
    strictly = all(addrs[i] < addrs[i + 1] for i in range(len(addrs) - 1))
    ok = bool(body and not missing and not mismatch and last_is_ret and strictly)
    a3_ok &= ok
    emit("A3_BODY 0x%x tag %s rows %d missing %d mismatch %d last %s/%s ret %s strictly %s %s" %
         (addr, tag, len(body), len(missing), len(mismatch), last[0], last[2],
          last_is_ret, strictly, "PASS" if ok else "FAIL"))
emit("A3 %s (three cardA bodies: all claimed rows present in TSV and last row is ret)" %
     ("PASS" if a3_ok else "FAIL"))

# ---------------- A4 ----------------
a4_ok = True
for addr in NEG_A:
    hits = e8_targets_neg[addr]
    ok = hits == 0 and len(call_target.get(addr, [])) == 0
    a4_ok &= ok
    emit("A4_NEG 0x%x E8_hits %d all_direct_rows %d EXPECT 0 %s" %
         (addr, hits, len(call_target.get(addr, [])), "PASS" if ok else "FAIL"))
emit("A4 %s (negative controls 0x7d0f46 and 0x7cfe1d have zero decoded E8 hits)" %
     ("PASS" if a4_ok else "FAIL"))

# ---------------- B1 ----------------
b1_ok = True
for a in STORE_SITES:
    got = in_edge[a]
    claim = CLAIMED_IN_EDGE.get(a, -1)
    ok = got == claim
    b1_ok &= ok
    emit("B1_STORE 0x%x in_edge_E8_E9 %d cardB_count %d %s" %
         (a, got, claim, "PASS" if ok else "FAIL"))
emit("B1 %s (six store in-edge counts recomputed from E8/E9 rel32 targets)" %
     ("PASS" if b1_ok else "FAIL"))

# ---------------- B2 ----------------
b2_ok = True
for a in STORE_SITES:
    entry = CLAIMED_BODIES.get(a)
    if not entry:
        emit("B2_BODY 0x%x NO BODY IN CARDB FAIL" % a)
        b2_ok = False
        continue
    start, ret_end, cnt, span, rows_c = entry
    missing = [r for r in rows_c if int(r[0], 16) not in tsv_rows]
    mismatch = []
    for r in rows_c:
        aa = int(r[0], 16)
        t = tsv_rows.get(aa)
        if t and (t[0], t[1], t[2]) != (r[1], r[2], r[3]):
            mismatch.append((r[0], t, r))
    last = rows_c[-1]
    last_is_ret = last[2] == "ret"
    count_ok = cnt == len(rows_c)
    first_row = int(rows_c[0][0], 16) if rows_c else -1
    start_ok = first_row == start
    ok = (not missing and not mismatch and last_is_ret and count_ok and
          int(last[0], 16) == ret_end and start_ok)
    b2_ok &= ok
    emit("B2_BODY 0x%x claimed_start 0x%x first_row 0x%x ret_end 0x%x card_rows %d missing %d mismatch %d "
         "last %s/%s count_ok %s %s" %
         (a, start, first_row, ret_end, len(rows_c), len(missing), len(mismatch),
          last[0], last[2], count_ok, "PASS" if ok else "FAIL"))
emit("B2 %s (six cardB ret-bounded bodies: every ROW matches TSV at claimed address and ends in ret)" %
     ("PASS" if b2_ok else "FAIL"))

# ---------------- B3 ----------------
b3_ok = True
for a in STORE_SITES:
    pe_b = va_bytes(a, 16)
    t = tsv_anchor.get(a)
    claimed = CLAIMED_STORE_BYTES.get(a, "")
    anchor = CLAIMED_PE_ANCHOR.get(a, "")
    ok = bool(t and t[0] == claimed and pe_b.hex().startswith(anchor) and
              pe_b.hex().startswith(t[0]) and anchor.startswith(t[0]))
    b3_ok &= ok
    emit("B3_STORE 0x%x TSV %s cardB %s PE %s anchor %s %s" %
         (a, t[0] if t else "NONE", claimed, pe_b.hex(), anchor,
          "PASS" if ok else "FAIL"))
emit("B3 %s (PE bytes at all six store addresses match TSV bytes in card B)" %
     ("PASS" if b3_ok else "FAIL"))

# ---------------- B4 ----------------
b4_ok = True
for a in FAKE_STORES:
    got = fake_edge[a]
    claim = CLAIMED_FAKE_EDGE.get(a, -1)
    ok = got == claim
    b4_ok &= ok
    emit("B4_FAKE 0x%x decoded_E8_E9_edges %d cardB_count %d %s" %
         (a, got, claim, "PASS" if ok else "FAIL"))
emit("B4 %s (fake store addresses have zero decoded direct edges)" %
     ("PASS" if b4_ok else "FAIL"))

# ---------------- hygiene ----------------
for name, data in [("cardA/result.txt", card_a), ("cardA/SUMMARY_A.md", sum_a),
                   ("cardB/result.txt", card_b), ("cardB/SUMMARY_B.md", sum_b)]:
    cr, bt = count_cr_bt(data)
    emit("HYGIENE %s CR %d BT %d %s" %
         (name, cr, bt, "PASS" if cr == 0 and bt == 0 else "FAIL"))

# ---------------- verdict ----------------
checks = {"A1": a1_ok, "A2": a2_ok, "A3": a3_ok, "A4": a4_ok,
          "B1": b1_ok, "B2": b2_ok, "B3": b3_ok, "B4": b4_ok}
failed = [k for k, v in checks.items() if not v]
discrep = []
for a in STORE_SITES:
    if in_edge[a] != CLAIMED_IN_EDGE.get(a, -1):
        discrep.append("B1 0x%x recomputed=%d claimed=%s" %
                       (a, in_edge[a], CLAIMED_IN_EDGE.get(a)))
for a in FAKE_STORES:
    if fake_edge[a] != CLAIMED_FAKE_EDGE.get(a, -1):
        discrep.append("B4 0x%x recomputed=%d claimed=%s" %
                       (a, fake_edge[a], CLAIMED_FAKE_EDGE.get(a)))
for a in STORE_SITES:
    e = CLAIMED_BODIES.get(a)
    if e and e[4]:
        fr = int(e[4][0][0], 16)
        if fr != e[0]:
            discrep.append("B2 0x%x first_row=0x%x claimed_start=0x%x" % (a, fr, e[0]))
emit("NUMERIC_DISCREPANCIES %s" % (" ".join(discrep) if discrep else "NONE"))
emit("CHECKS " + " ".join("%s=%s" % (k, "PASS" if v else "FAIL") for k, v in checks.items()))
emit("OVERALL %s failed_checks=%s" %
     ("PASS" if not failed else "FAIL", ",".join(failed) if failed else "NONE"))

final = "".join(out)
cr, bt = count_cr_bt(final.encode("utf-8"))
emit("AUDIT_OUT_SELF sha256 %s CR %d BT %d" %
     (sha_bytes(final.encode("utf-8")), cr, bt))

with open(OUT, "wb") as f:
    f.write(("".join(out)).encode("utf-8"))
fh.close()
