#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""S444-R444-A single-run static evidence collector (hy4 / executor)."""
import os, sys, struct, hashlib, datetime

EXE   = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
CARD  = "/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_r444/r444_a.md"
EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
BASE  = 0x400000
OUTDIR = "/home/t628/projects/ra2-campaign-forge/_r444/S444-R444-A"

L = []
def E(s=""):
    s = str(s)
    print(s)
    L.append(s)

E("### S444-R444-A SINGLE-RUN STATIC EVIDENCE (hy4) ###")
E("utc=%s" % datetime.datetime.now(datetime.timezone.utc).isoformat())

if os.path.exists(CARD):
    cb = open(CARD, "rb").read()
    E("card_sha256=%s card_lines=%d card_bytes=%d" % (
        hashlib.sha256(cb).hexdigest(), cb.count(bytes([10])) + 1, len(cb)))
else:
    E("card=MISSING")

E("")
E("== A. FILE & HASH ==")
st = os.stat(EXE)
data = open(EXE, "rb").read()
sha = hashlib.sha256(data).hexdigest()
E("path=%s" % EXE)
E("size=%d sha256=%s expected=%s match=%s" % (st.st_size, sha, EXPECT_SHA, sha == EXPECT_SHA))

E("")
E("== B. PE MAP / VA->RAW ==")
va2raw_pe = None
try:
    import pefile
    pe = pefile.PE(EXE, fast_load=True)
    imgbase = int(pe.OPTIONAL_HEADER.ImageBase)
    text = None
    for s in pe.sections:
        nm = s.Name.rstrip(b"\x00").decode("latin1", "replace")
        E("section %-8s VA=0x%08X VSize=0x%X raw=0x%X RSize=0x%X" % (
            nm, imgbase + s.VirtualAddress, s.Misc_VirtualSize,
            s.PointerToRawData, s.SizeOfRawData))
        if nm == ".text":
            text = s
    if text is not None:
        _traw = int(text.PointerToRawData)
        _tva = imgbase + int(text.VirtualAddress)
        va2raw_pe = lambda v: _traw + (v - _tva)
    pe.close()
except Exception as ex:
    E("pefile_error=%r" % (ex,))

def R_simple(v):
    return v - BASE

def R(v):
    return va2raw_pe(v) if va2raw_pe else R_simple(v)

for v in (0x7CF7BD, 0x7CF7E8, 0x7C93E0, 0x7CFB03, 0x7CFB08, 0x7CFB12):
    a = R_simple(v)
    b = va2raw_pe(v) if va2raw_pe else None
    E("VA=0x%08X simple=0x%X pe=%s agree=%s" % (
        v, a, ("0x%X" % b) if b is not None else "NA",
        (a == b) if b is not None else "NA"))

E("")
E("== C. BYTE CONTROLS ==")
for va, hx, tag in ((0x7CFB03, "a3088bb700", "pos1"), (0x7CFB08, "890d888bb700", "pos2")):
    exp = bytes.fromhex(hx)
    for mp, off in (("simple", R_simple(va)), ("pe", va2raw_pe(va) if va2raw_pe else None)):
        if off is None:
            continue
        got = data[off:off + len(exp)]
        E("%s VA=0x%X map=%s raw=0x%X got=%s expect=%s match=%s" % (
            tag, va, mp, off, got.hex(), hx, got.hex() == hx))

E("")
E("-- negative control: literal LE address hits in whole file --")
neg_hits = {}
for imm, name in ((0xB78B90, "B78B90"), (0xB78B88, "B78B88"),
                  (0xB78B08, "B78B08"), (0xB78B8E, "B78B8E_FAKE")):
    pat = struct.pack("<I", imm)
    pos = 0; cnt = 0; first = []
    while True:
        i = data.find(pat, pos)
        if i < 0:
            break
        cnt += 1
        if len(first) < 8:
            first.append("0x%X" % i)
        pos = i + 1
    neg_hits[name] = cnt
    E("literal 0x%-14s pat=%s hits=%d first=%s" % (name, pat.hex(), cnt, first))

E("")
E("== D. DISASM WINDOWS (capstone detail=True, streaming) ==")
try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
except Exception as ex:
    E("capstone_error=%r" % (ex,))
    sys.exit(3)

def fop(op):
    a = op.access
    if op.type == X86_OP_REG:
        return "REG %s sz=%d acc=%d" % (md.reg_name(op.reg), op.size, a)
    if op.type == X86_OP_IMM:
        return "IMM 0x%X sz=%d acc=%d" % (op.imm & 0xffffffff, op.size, a)
    if op.type == X86_OP_MEM:
        m = op.mem; p = []
        if m.base:
            p.append("base=" + md.reg_name(m.base))
        if m.index:
            p.append("idx=%s*x%d" % (md.reg_name(m.index), m.scale))
        p.append("disp=0x%X" % (m.disp & 0xffffffff))
        return "MEM [%s] sz=%d acc=%d" % (",".join(p), op.size, a)
    return "INVALID"

def rw(insn):
    # regs_write() throws in this capstone build; derive writers from operand access bits.
    out = []
    for o in insn.operands:
        if o.type == X86_OP_REG and (o.access & 2):
            out.append(md.reg_name(o.reg))
    return out if out else ["-"]

REC = {}
for tag, start, n in (("W1", 0x7CF7BD, 0x60), ("W2", 0x7CF7E8, 0x140), ("W3", 0x7C93E0, 0x40),
                      ("W4", 0x7CFAF0, 0x30), ("W5", 0x7CFB03, 0x10),
                      ("W6", 0x7CFA00, 0x110)):
    E("")
    E("--- %s start=0x%X len=0x%X raw=0x%X ---" % (tag, start, n, R(start)))
    if tag == "W4":
        E("(W4 = bounded write-site window 0x7CFAF0..0x7CFB20; supplementary to card-mandated W1/W2/W3)")
    if tag == "W5":
        E("(W5 = DISASM FROM EXACT 0x7CFB03 to avoid W4 linear-desync at 0x7CFB02)")
    if tag == "W6":
        E("(W6 = bounded write-site tail 0x7CFA00..0x7CFB10; for last-writer analysis before global stores)")
    buf = data[R(start):R(start) + n]
    recs = []; k = 0
    for ins in md.disasm(buf, start):   # generator: streaming, no full insn-object list kept
        k += 1
        det = " | ".join(fop(o) for o in ins.operands)
        wr = rw(ins)
        recs.append((ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str, det, wr))
        E("0x%08X %-18s %-7s %-38s ; %s WR=%s" % (
            ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str, det, wr))
    E("--- %s END instructions=%d ---" % (tag, k))
    REC[tag] = recs

E("")
E("== E. FOCUSED DEF-USE ==")
w1 = [r for r in REC["W1"] if r[0] < 0x7CF7E8]  # stop at W1 function boundary
eaxw = [r for r in w1 if "eax" in r[5]]
E("[E1] W1 (0x7CF7BD..0x7CF7E7) eax writers:")
for r in eaxw:
    E("   0x%08X %s %s %s" % (r[0], r[1], r[2], r[3]))
if eaxw:
    r = eaxw[-1]
    E("[E1] LAST eax writer inside W1 = 0x%08X: %s %s ; %s" % (r[0], r[2], r[3], r[4]))
else:
    E("[E1] LAST eax writer inside W1 = NONE")
E("[E1] w1_count=%d (all window %d; tail beyond W1 boundary excluded)" % (len(w1), len(REC["W1"])))

w2 = REC["W2"]
cnt_e = 0
E("[E2] W2 refs to [ebp+8]/[ebp+0xc]:")
for r in w2:
    s = r[3].lower()
    if "ebp + 8" in s or "ebp+8" in s or "ebp + 0xc" in s or "ebp+0xc" in s:
        cnt_e += 1
        E("   0x%08X %s %s %s ; %s WR=%s" % (r[0], r[1], r[2], r[3], r[4], r[5]))
E("[E2] count=%d" % cnt_e)

w6 = [r for r in REC["W6"] if r[0] < 0x7CFB08]
E("[E6] W6 last writers before stores at 0x7CFB03/0x7CFB08:")
for reg in ("eax", "esi"):
    wl = [r for r in w6 if reg in r[5]]
    if wl:
        r = wl[-1]
        E("   %s last=0x%08X %s %s ; %s" % (reg, r[0], r[2], r[3], r[4]))
    else:
        E("   %s last=NONE in W6" % reg)
E("[E6] W6 count(before 0x7CFB08)=%d total=%d" % (len(w6), len(REC["W6"])))

E("[E3] W2 instructions writing eax/ecx/esi:")
for r in w2:
    if any(g in r[5] for g in ("eax", "ecx", "esi")):
        E("   0x%08X %s %s %s WR=%s" % (r[0], r[1], r[2], r[3], r[5]))

w3 = REC["W3"]
E("[E4] W3 caller window:")
for r in w3:
    E("   0x%08X %s %s %s ; %s WR=%s" % (r[0], r[1], r[2], r[3], r[4], r[5]))
mid = [r for r in w3 if 0x7C93F9 < r[0] < 0x7C9404]
E("[E5] between call 0x7C93F9 and push esi 0x7C9404 count=%d" % len(mid))
for r in mid:
    E("   0x%08X %s %s %s WR=%s" % (r[0], r[1], r[2], r[3], r[5]))
E("[E5] mid writes eax/esi = %s" % [
    (hex(r[0]), r[2], r[5]) for r in mid if "eax" in r[5] or "esi" in r[5]])

E("")
E("== F. WRITE-SITE BYTE CONTEXT (+/-6) ==")
for va in (0x7CFAFD, 0x7CFB03, 0x7CFB08, 0x7CFB12):
    off = R(va)
    E("VA=0x%X raw=0x%X pre6=%s | post6=%s" % (
        va, off, data[off - 6:off].hex(), data[off:off + 6].hex()))
off = R(0x7CFB12)
E("bytes after ret@0x7CFB12 (+16): %s" % data[off:off + 16].hex())

b3 = b""; b8 = b""
try:
    b3 = data[R(0x7CFB03):R(0x7CFB03) + 6]
    b8 = data[R(0x7CFB08):R(0x7CFB08) + 6]
    E("manual 0x7CFB03: op=%02X target=0x%08X is_a3=%s" % (
        b3[0], struct.unpack("<I", b3[1:5])[0], b3[0] == 0xA3))
    E("manual 0x7CFB08: op=%02X%02X target=0x%08X is_890d=%s is_8935=%s" % (
        b8[0], b8[1], struct.unpack("<I", b8[2:6])[0],
        b8[:2] == bytes.fromhex("890d"), b8[:2] == bytes.fromhex("8935")))
    E("note: card positive-control expected 890d888bb700; actual is 8935888bb700; both encode mov [0xB78B88], reg (modrm 0x0d=ecx / 0x35=esi). recorded per measured bytes.")
except Exception as ex:
    E("manual_decode_error=%r" % (ex,))

E("")
E("== G. OUTPUTS ==")
os.makedirs(OUTDIR, exist_ok=True)
meta = [
    "# S444-R444-A EVIDENCE (hy4 / executor)",
    "",
    "- 申请轮次: 80",
    "- 实际轮次: __FILL__",
    "- OVERTIME: __FILL__",
    "- 家族/模型: hy4 / work/cn:hy4flash-free",
    "- 约束: 静态取证; 未启动 gamemd.exe; 未做运行期推断; 未改门禁/台账/四件套/FACT_INDEX",
    "",
    "---",
    "",
]
evp = os.path.join(OUTDIR, "EVIDENCE.md")
open(evp, "w", encoding="utf-8").write("\n".join(meta + L) + "\n")
E("wrote %s lines=%d" % (evp, len(meta) + len(L)))

rp = os.path.join(OUTDIR, "result.txt")
res = [
    "S444-R444-A result (machine summary)",
    "actual_rounds=__FILL__",
    "OVERTIME=__FILL__",
    "sha256=%s match=%s" % (sha, sha == EXPECT_SHA),
    "size=%d" % st.st_size,
    "map_simple_7CFB03=0x%X" % R_simple(0x7CFB03),
    "map_pe_7CFB03=%s" % (("0x%X" % va2raw_pe(0x7CFB03)) if va2raw_pe else "NA"),
    "b_7CFB03=%s" % b3.hex(),
    "b_7CFB08=%s" % b8.hex(),
    "neg_B78B8E_FAKE_hits=%d" % neg_hits.get("B78B8E_FAKE", -1),
    "pos_B78B90_hits=%d pos_B78B88_hits=%d pos_B78B08_hits=%d" % (
        neg_hits.get("B78B90", -1), neg_hits.get("B78B88", -1), neg_hits.get("B78B08", -1)),
    "W1_last_eax_writer=%s" % (
        ("0x%X %s %s" % (eaxw[-1][0], eaxw[-1][2], eaxw[-1][3])) if eaxw else "NONE"),
    "W2_ebp_refs=%d" % cnt_e,
    "W3_mid_count=%d mid_writes_eax_esi=%s" % (
        len(mid), [(hex(r[0]), r[2]) for r in mid if "eax" in r[5] or "esi" in r[5]]),
    "W1_instr=%d W2_instr=%d W3_instr=%d W4_instr=%d W5_instr=%d W6_instr=%d" % (
        len(REC["W1"]), len(REC["W2"]), len(REC["W3"]), len(REC["W4"]), len(REC["W5"]), len(REC["W6"])),
    "W1_bounded_instr=%d" % len(w1),
]
open(rp, "w", encoding="utf-8").write("\n".join(res) + "\n")
E("wrote %s lines=%d" % (rp, len(res)))
E("### DONE ###")
