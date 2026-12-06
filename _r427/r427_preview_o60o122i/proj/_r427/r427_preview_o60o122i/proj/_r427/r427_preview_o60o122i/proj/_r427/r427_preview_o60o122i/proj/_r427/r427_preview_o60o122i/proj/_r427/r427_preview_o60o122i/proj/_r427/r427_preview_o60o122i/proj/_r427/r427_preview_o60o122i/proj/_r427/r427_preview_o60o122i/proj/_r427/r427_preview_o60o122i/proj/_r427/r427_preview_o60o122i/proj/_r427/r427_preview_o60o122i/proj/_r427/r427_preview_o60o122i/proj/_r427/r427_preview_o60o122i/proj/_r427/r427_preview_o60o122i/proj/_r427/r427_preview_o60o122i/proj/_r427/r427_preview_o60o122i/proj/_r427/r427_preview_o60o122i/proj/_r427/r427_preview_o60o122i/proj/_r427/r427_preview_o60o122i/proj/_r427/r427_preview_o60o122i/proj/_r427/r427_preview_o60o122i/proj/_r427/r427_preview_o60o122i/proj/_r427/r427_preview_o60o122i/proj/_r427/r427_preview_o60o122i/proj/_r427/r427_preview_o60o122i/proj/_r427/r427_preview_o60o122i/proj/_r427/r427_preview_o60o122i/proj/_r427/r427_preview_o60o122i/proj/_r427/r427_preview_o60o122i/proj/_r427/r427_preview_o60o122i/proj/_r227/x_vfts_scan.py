#!/usr/bin/env python3
# R227-EXEC-VFTS one-shot forensic scan (read-only, streaming 64KB chunks)
import hashlib, struct, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
CHUNK = 0x10000

with open(EXE, "rb") as f:
    raw = f.read()
sha = hashlib.sha256(raw).hexdigest()
if sha != EXPECT_SHA:
    sys.stderr.write("ERROR sha256 mismatch: %s\n" % sha)
    sys.exit(2)
print("SHA256 " + sha)

pe = pefile.PE(EXE, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
secs = []
for s in pe.sections:
    nm = s.Name.rstrip(b"\x00").decode("ascii", "replace")
    secs.append({"name": nm, "va": base + s.VirtualAddress,
                 "vsize": s.Misc_VirtualSize, "rawsize": s.SizeOfRawData,
                 "off": s.PointerToRawData})

def getsec(name):
    for s in secs:
        if s["name"] == name:
            return s
    raise RuntimeError("missing " + name)

T, R = getsec(".text"), getsec(".rdata")
TEXT_VA, TEXT_VSIZE, TEXT_RAWSIZE = T["va"], T["vsize"], T["rawsize"]
TEXT_END = TEXT_VA + TEXT_VSIZE

def find_sec(va):
    for s in secs:
        if s["va"] <= va < s["va"] + max(s["rawsize"], s["vsize"]):
            return s
    return None

def va_to_off(va):
    s = find_sec(va)
    if s is None:
        return None
    off = s["off"] + (va - s["va"])
    return off if 0 <= off < len(raw) else None

def read_dword(va):
    off = va_to_off(va)
    if off is None or off + 4 > len(raw):
        return None
    return struct.unpack_from("<I", raw, off)[0]

def is_text_ptr(v):
    return v is not None and TEXT_VA <= v < TEXT_END

def contiguous_region(anchor):
    if read_dword(anchor) is None:
        return None
    start = end = anchor
    p = anchor - 4
    while va_to_off(p) is not None and is_text_ptr(read_dword(p)):
        start = p
        p -= 4
    p = anchor + 4
    while va_to_off(p) is not None and is_text_ptr(read_dword(p)):
        end = p
        p += 4
    return (start, end, (end - start) // 4 + 1)

def dwords_from(va, count):
    out = []
    for i in range(count):
        v = read_dword(va + 4 * i)
        out.append(v)
    return out

A_ANCHOR, B_ANCHOR = 0x7f6bf4, 0x7ed9bc
a12 = dwords_from(A_ANCHOR, 12)
b10 = dwords_from(B_ANCHOR, 10)
a_reg = contiguous_region(A_ANCHOR)
b_reg = contiguous_region(B_ANCHOR)
interesting = set(v for v in (a12 + b10) if v is not None)

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False

# imm32 write targets
IMM = {0x7f6bf4: "A3", 0x7ed9bc: "B3", 0x7be940: "C1", 0x401000: "C2"}
imm_hex = {t: "0x%x" % t for t in IMM}
hits = {t: [] for t in IMM}
seq_boundary = set()

# streaming sequential disasm over .text, 64KB chunks, carry at last complete insn
scan_start = TEXT_VA
scan_end = TEXT_VA + TEXT_RAWSIZE
while scan_start < scan_end:
    n = min(CHUNK, scan_end - scan_start)
    off = T["off"] + (scan_start - TEXT_VA)
    buf = raw[off:off + n]
    if not buf:
        break
    last_end = scan_start
    for (a, sz, mn, op) in md.disasm_lite(buf, scan_start):
        last_end = a + sz
        if a in interesting:
            seq_boundary.add(a)
        nos = op.replace(" ", "")
        imm_tok = nos.rsplit(",", 1)[-1]
        for t in IMM:
            if imm_tok == imm_hex[t]:
                hits[t].append((a, mn, op))
    if last_end <= scan_start:
        scan_start += 1
    else:
        scan_start = last_end

def fmt_addrs(lst, limit=12):
    return ",".join("0x%x" % x for x in lst[:limit]) or "NONE"

def local_first(v):
    off = va_to_off(v)
    if off is None:
        return "OUT_OF_RANGE"
    for (a, sz, mn, op) in md.disasm_lite(raw[off:off + 15], v):
        return "%s %s" % (mn, op.replace(" ", ""))
    return "UNDECODABLE"

def bytestr(v, n=8):
    off = va_to_off(v)
    if off is None:
        return "NA"
    return raw[off:off + n].hex()

def hits_line(t, form):
    hs = hits[t]
    addrs = [x[0] for x in hs]
    memwrites = [x[0] for x in hs if x[1] == "mov" and
                 x[2].replace(" ", "").startswith("dwordptr[") and
                 x[2].replace(" ", "").endswith("," + imm_hex[t])]
    esi = [x[0] for x in hs if x[2].replace(" ", "") == "dwordptr[esi]," + imm_hex[t]]
    return ("%s count=%d all_addrs=[%s] mem_mov_writes=%d[%s] mov_[esi]_form=%d[%s]" %
            (form, len(hs), fmt_addrs(addrs), len(memwrites), fmt_addrs(memwrites),
             len(esi), fmt_addrs(esi)))

# ---- A ----
secA = find_sec(A_ANCHOR)
secA_name = secA["name"] if secA else "NONE"
a1 = ("A1 anchor=0x%x section=%s(VA=0x%x..0x%x) contiguous_text_ptr_region=[0x%x,0x%x] items=%d "
      "evidence: anchor_val=0x%x before_prev=0x%x after_next=0x%x" %
      (A_ANCHOR, secA_name, secA["va"], secA["va"] + secA["rawsize"],
       a_reg[0], a_reg[1], a_reg[2], read_dword(A_ANCHOR),
       read_dword(A_ANCHOR - 4), read_dword(A_ANCHOR + 4)))
print("=== A: vftable 0x7f6bf4 ===")
print(a1)

a2_parts = []
for i, v in enumerate(a12):
    bnd = "SEQ_Y" if v in seq_boundary else "SEQ_N"
    a2_parts.append("#%d=0x%x[%s/local=%s/bytes=%s]" % (i, v, bnd, local_first(v), bytestr(v)))
print("A2 first12(index_from_anchor): " + " ".join(a2_parts))

print("A3 " + hits_line(0x7f6bf4, "imm32_writes_of_0x7f6bf4"))

a4_idx = [i for i in range(a_reg[2]) if read_dword(a_reg[0] + 4 * i) == 0x7c2590]
print("A4 vqa_factory_0x7c2590_in_table: found=%s indices=%s (region_items=%d region_start=0x%x)" %
      ("YES" if a4_idx else "NO", fmt_addrs(a4_idx, 12) if a4_idx else "NONE",
       a_reg[2], a_reg[0]))

# ---- B ----
secB = find_sec(B_ANCHOR)
secB_name = secB["name"] if secB else "NONE"
print("=== B: second interface table 0x7ed9bc ===")
b1 = ("B1 anchor=0x%x section=%s(VA=0x%x..0x%x) contiguous_text_ptr_region=[0x%x,0x%x] items=%d "
      "evidence: anchor_val=0x%x before_prev=0x%x after_next=0x%x" %
      (B_ANCHOR, secB_name, secB["va"], secB["va"] + secB["rawsize"],
       b_reg[0], b_reg[1], b_reg[2], read_dword(B_ANCHOR),
       read_dword(B_ANCHOR - 4), read_dword(B_ANCHOR + 4)))
print(b1)

b2_parts = []
for i, v in enumerate(b10):
    bnd = "SEQ_Y" if v in seq_boundary else "SEQ_N"
    b2_parts.append("#%d=0x%x[%s/local=%s/bytes=%s]" % (i, v, bnd, local_first(v), bytestr(v)))
print("B2 first10(index_from_anchor): " + " ".join(b2_parts))

print("B3 " + hits_line(0x7ed9bc, "imm32_writes_of_0x7ed9bc"))

b4_vals = [0x7be940, 0x7bea40, 0x7bf0b0, 0x7bf140, 0x7bf190]
b4_res = []
for v in b4_vals:
    idxs = [i for i in range(b_reg[2]) if read_dword(b_reg[0] + 4 * i) == v]
    if idxs:
        b4_res.append("0x%x@%s" % (v, ",".join(str(x) for x in idxs[:12])))
print("B4 targets=%s found=%s (region_items=%d region_start=0x%x)" %
      (",".join("0x%x" % v for v in b4_vals),
       "YES[" + ";".join(b4_res) + "]" if b4_res else "NO", b_reg[2], b_reg[0]))

# ---- C ----
print("=== C: controls ===")
print("C1 " + hits_line(0x7be940, "imm32_writes_of_0x7be940_positive_control"))
print("C2 " + hits_line(0x401000, "imm32_writes_of_0x401000_text_start_control"))

print("SUMMARY items=10")
