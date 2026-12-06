#!/usr/bin/env python3
"""R298FN2 lead recompute: streaming strict bodies, E8 in-edges, cursor census, PE anchors.

Single pass over insn.tsv. Only bounded per-target state is retained.
Positive and negative controls are explicit. No estimated numbers.
"""
import hashlib
import struct
import sys

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
PE = ROOT + "/ra2bench/gamemd.exe"
OUT = ROOT + "/_r298/lead_recompute.txt"

EXPECT_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
IMAGE_BASE = 0x400000

TARGET_A = 0x7ca090
FAKE_A = 0x7ca091
TARGET_B = 0x7cbe1c
FAKE_B = 0x7cbe1d
CURSOR_BASE = 0xb78bc0
CURSOR_END = 0xb78bbc
FAKE_BASE = 0xb78bc1
FAKE_END = 0xb78bbd
FAMILY = 0x7c970c
FAMILY2 = 0x7c979c
VTABLES = (0x7e195c, 0x7edfac, 0x7f108c)
IAT = {0x7e127c: "HeapFree", 0x7e1278: "HeapAlloc", 0x7e12a0: "HeapSize", 0x7e1190: "HeapDestroy"}
BODY_STARTS = (TARGET_A, TARGET_B, FAMILY, FAMILY2)
EDGE_TARGETS = (TARGET_A, FAKE_A, TARGET_B, FAKE_B, FAMILY, 0x7c970d)
CURSOR_GLOBALS = (CURSOR_BASE, CURSOR_END, FAKE_BASE, FAKE_END)

out = []
def emit(s=""):
    out.append(str(s))

def sha_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

class PEImage:
    def __init__(self, path):
        self.f = open(path, "rb")
        self.f.seek(0x3c)
        pe_off = struct.unpack("<I", self.f.read(4))[0]
        self.f.seek(pe_off)
        assert self.f.read(4) == b"PE\0\0"
        coff = self.f.read(20)
        nsec = struct.unpack("<H", coff[2:4])[0]
        opt_size = struct.unpack("<H", coff[16:18])[0]
        opt = self.f.read(opt_size)
        self.image_base = struct.unpack("<I", opt[28:32])[0]
        self.sections = []
        for _ in range(nsec):
            s = self.f.read(40)
            name = s[:8].rstrip(b"\0").decode("ascii", "replace")
            vsize, vaddr, rsize, raddr = struct.unpack("<IIII", s[8:24])
            self.sections.append((name, vaddr, vsize, raddr, rsize))

    def read_va(self, va, n):
        rva = va - self.image_base
        for name, vaddr, vsize, raddr, rsize in self.sections:
            span = max(vsize, rsize)
            if vaddr <= rva < vaddr + span:
                delta = rva - vaddr
                if delta >= rsize:
                    return None
                self.f.seek(raddr + delta)
                return self.f.read(n)
        return None

pe = PEImage(PE)

# ---- bounded single pass ------------------------------------------------------
# Only keep rows in a small window beyond each body start; strict bodies terminate
# at first ret. 0x1000-byte bound is intentionally generous but bounded.
windows = {s: {} for s in BODY_STARTS}
e8_edges = {t: [] for t in EDGE_TARGETS}
cursor_refs = {g: [] for g in CURSOR_GLOBALS}
total = 0
with open(TSV, "rb") as f:
    for raw in f:
        total += 1
        parts = raw.rstrip(b"\n").split(b"\t")
        if len(parts) < 4:
            continue
        try:
            a = int(parts[0], 16)
        except ValueError:
            continue
        b = parts[1].decode("ascii", "replace")
        m = parts[2].decode("ascii", "replace")
        o = parts[3].decode("ascii", "replace")
        row = (b, m, o)
        for s in BODY_STARTS:
            if s <= a <= s + 0x1000:
                windows[s][a] = row
        if m == "call" and b.startswith("e8") and len(b) >= 10:
            rel = struct.unpack("<i", bytes.fromhex(b[2:10]))[0]
            dest = (a + 5 + rel) & 0xffffffff
            if dest in e8_edges:
                e8_edges[dest].append((a, b[:10]))
        ol = o.lower()
        for g in CURSOR_GLOBALS:
            if ("0x%x" % g) in ol:
                cursor_refs[g].append((a, b, m, o))

emit("=== INPUTS ===")
tsv_sha = sha_file(TSV)
pe_sha = sha_file(PE)
emit("tsv_sha=" + tsv_sha)
emit("pe_sha=" + pe_sha)
emit("tsv_rows=" + str(total))
emit("image_base=" + hex(pe.image_base))
emit("sections=" + ";".join(n + ":" + hex(v) + "/" + hex(s) for n, v, s, r, z in pe.sections))

def strict_body(start):
    w = windows[start]
    a = start
    seq = []
    nbytes = 0
    while a <= start + 0x1000 and a in w:
        b, m, o = w[a]
        seq.append((a, b, m, o))
        step = len(b) // 2 or 1
        nbytes += step
        if m == "ret":
            return seq, nbytes, a
        a += step
    return seq, nbytes, (seq[-1][0] if seq else start)

def pattern_counts(seq):
    d = dict(global_writes=[], global_reads=[], e8_calls=[], indirect_iat=[],
             vtable_stores=[], off5518=[], sub_esp=0, rep_mov=0, esi_edi=0)
    for a, b, m, o in seq:
        ol = o.lower()
        if "dword ptr [0x" in ol:
            if "mov dword ptr [0x" in ol or ol.startswith("mov [0x") or ol.startswith("mov dword ptr [0x"):
                if "[" in ol and "," in ol and ol.index("[") < ol.index(","):
                    d["global_writes"].append((a, o))
            else:
                d["global_reads"].append((a, o))
        if m == "call" and b.startswith("e8") and len(b) >= 10:
            rel = struct.unpack("<i", bytes.fromhex(b[2:10]))[0]
            d["e8_calls"].append((a, hex((a + 5 + rel) & 0xffffffff)))
        if m == "call" and "dword ptr [0x" in ol:
            for slot, name in IAT.items():
                if ("0x%x" % slot) in ol:
                    d["indirect_iat"].append((a, name))
        for v in VTABLES:
            if ("0x%x" % v) in ol:
                d["vtable_stores"].append((a, hex(v)))
        if "0x5518" in ol:
            d["off5518"].append((a, m, o))
        if m.startswith("sub") and "esp" in ol:
            d["sub_esp"] += 1
        if "rep movs" in ol or m in ("rep movsd", "rep movsb"):
            d["rep_mov"] += 1
        if "esi" in ol or "edi" in ol:
            d["esi_edi"] += 1
    return d

def dump_body(tag, start):
    seq, nbytes, end = strict_body(start)
    emit("--- body %s start=%s end=%s rows=%d bytes=%d" % (tag, hex(start), hex(end), len(seq), nbytes))
    for a, b, m, o in seq:
        emit("  %s  %-20s %-8s %s" % (hex(a), b, m, o))
    d = pattern_counts(seq)
    for k, v in d.items():
        emit("  %s=%d" % (k, len(v)) if isinstance(v, list) else "  %s=%s" % (k, v))
        if isinstance(v, list) and v:
            emit("    " + ",".join(str(x) for x in v))
    return seq, nbytes, end

emit("=== BODY A 0x7ca090 ===")
seq_a, nbytes_a, end_a = dump_body("A", TARGET_A)
emit("=== BODY B 0x7cbe1c ===")
seq_b, nbytes_b, end_b = dump_body("B", TARGET_B)
emit("=== BODY FAMILY 0x7c970c ===")
seq_f, nbytes_f, end_f = dump_body("FAMILY", FAMILY)
emit("=== BODY FAMILY2 0x7c979c ===")
seq_f2, nbytes_f2, end_f2 = dump_body("FAMILY2", FAMILY2)

emit("=== E8 IN-EDGES ===")
for tag, target, fake in (("A", TARGET_A, FAKE_A), ("B", TARGET_B, FAKE_B), ("FAMILY", FAMILY, 0x7c970d)):
    real = e8_edges[target]
    fake_edges = e8_edges[fake]
    emit("%s target=%s edges=%d sources=%s" % (tag, hex(target), len(real), ",".join(hex(x[0]) for x in real)))
    emit("%s fake=%s edges=%d" % (tag, hex(fake), len(fake_edges)))
    for src, b in real:
        emit("  edge %s -> %s bytes=%s" % (hex(src), hex(target), b))

emit("=== CURSOR CENSUS ===")
for g in CURSOR_GLOBALS:
    refs = cursor_refs[g]
    emit("global %s refs=%d sites=%s" % (hex(g), len(refs), ",".join(hex(x[0]) for x in refs)))
    for r in refs:
        emit("  ref %s bytes=%s mnem=%s ops=%s" % (hex(r[0]), r[1], r[2], r[3]))

emit("=== PE ANCHORS ===")
anchors = {}
for va in (TARGET_A, 0x7cfad6, TARGET_B, end_b, FAMILY, FAMILY2, 0x7cf7bd, CURSOR_BASE):
    dat = pe.read_va(va, 16)
    anchors[va] = dat
    emit("%s %s" % (hex(va), dat.hex() if dat else "MISSING"))

emit("=== ASSERTIONS ===")
checks = []
def check(name, cond):
    checks.append((name, bool(cond)))
    emit(("PASS " if cond else "FAIL ") + name)

pa = pattern_counts(seq_a)
pb = pattern_counts(seq_b)
pf = pattern_counts(seq_f)
check("tsv_sha", tsv_sha == EXPECT_TSV)
check("pe_sha", pe_sha == EXPECT_PE)
check("tsv_rows", total == 1392706)
check("image_base", pe.image_base == IMAGE_BASE)
check("body_A_nonempty", len(seq_a) > 0)
check("body_B_nonempty", len(seq_b) > 0)
check("body_FAMILY_nonempty", len(seq_f) > 0)
check("body_A_ends_ret", seq_a[-1][2] == "ret" if seq_a else False)
check("body_B_ends_ret", seq_b[-1][2] == "ret" if seq_b else False)
check("fake_A_zero_edges", len(e8_edges[FAKE_A]) == 0)
check("fake_B_zero_edges", len(e8_edges[FAKE_B]) == 0)
check("call_7cfad6_to_A", any(src == 0x7cfad6 for src, b in e8_edges[TARGET_A]))
check("cursor_base_present", len(cursor_refs[CURSOR_BASE]) > 0)
check("cursor_end_present", len(cursor_refs[CURSOR_END]) > 0)
check("fake_cursor_base_zero", len(cursor_refs[FAKE_BASE]) == 0)
check("fake_cursor_end_zero", len(cursor_refs[FAKE_END]) == 0)
check("body_B_reads_base", any("0xb78bc0" in r[3].lower() for r in seq_b))
check("body_B_reads_end", any("0xb78bbc" in r[3].lower() for r in seq_b))
check("all_anchors_nonempty", all(anchors[v] for v in (TARGET_A, 0x7cfad6, TARGET_B, FAMILY, FAMILY2)))
check("no_vtable_store_A", len(pa["vtable_stores"]) == 0)
check("no_vtable_store_B", len(pb["vtable_stores"]) == 0)
check("no_off5518_A", len(pa["off5518"]) == 0)
check("no_off5518_B", len(pb["off5518"]) == 0)

np = sum(1 for _, c in checks if c)
emit("assertions=%d pass=%d fail=%d" % (len(checks), np, len(checks) - np))
text = "\n".join(out) + "\n"
result_sha = hashlib.sha256(text.encode()).hexdigest()
with open(OUT, "w", newline="\n") as f:
    f.write(text)
    f.write("result_sha256=" + result_sha + "\n")
print("wrote", OUT, "assertions", np, "/", len(checks), "sha", result_sha[:16])
sys.exit(0 if np == len(checks) else 1)
