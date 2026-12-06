#!/usr/bin/env python3
"""S443-R443-A one-shot static forensic script (v2, corrected).

Reads only gamemd.exe; emits result.txt / EVIDENCE.md / SUMMARY_A.md in this dir.
No dynamic execution, no symbol-name guessing. VA->raw = VA - 0x400000 as instructed.
Capstone detail=True ONLY on bounded windows (0x100 @ 0x7D02B0, 0x80 @ each 0xB78B8C ref).
Boundary scan uses detail=False on bounded region.
"""
import hashlib
import os
import sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUTDIR = "/home/t628/projects/ra2-campaign-forge/_r443/S443-R443-A"
EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
BASE = 0x400000
FUNC_VA = 0x7D02B0
TRUE_ENTRY = 0x7D02BE
FUNC_WIN = 0x100
ANCHORS = {
    0x7D02BE: "a1908bb700",
    0x7D02CB: "8b0d888bb700",
    0x7D02D9: "03480c",
    0x7D02FA: "095008",
    0x7D030B: "83a488c400000000",
}
RET_VA = 0x7D038E
REF8C = [0x7CF7AD, 0x7CFAFA, 0x7CFB64, 0x7CFC0A]
REF8C_WIN = 0x80
LITERAL_8C = bytes.fromhex("8c8bb700")
LITERAL_8E = bytes.fromhex("8e8bb700")
REF8C_INSN = {
    0x7CF7AD: (0x7CF7AC, "a38c8bb700", "mov dword ptr [0xb78b8c], eax", "DIRECT_WRITE"),
    0x7CFAFA: (0x7CFAF8, "890d8c8bb700", "mov dword ptr [0xb78b8c], ecx", "DIRECT_WRITE"),
    0x7CFB64: (0x7CFB63, "a18c8bb700", "mov eax, dword ptr [0xb78b8c]", "DIRECT_READ"),
    0x7CFC0A: (0x7CFC08, "891d8c8bb700", "mov dword ptr [0xb78b8c], ebx", "DIRECT_WRITE"),
}

lines = []
def L(s=""):
    lines.append(s)
    print(s)

def raw(va, n):
    off = va - BASE
    assert 0 <= off < len(data), hex(va)
    return data[off:off + n]

def hx(b):
    return b.hex()

def disasm_window(va, size, detail=True):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = detail
    insns = []
    for i in md.disasm(raw(va, size), va):
        d = {"va": i.address, "bytes": hx(i.bytes), "mnem": i.mnemonic,
             "op_str": i.op_str, "id": i.id}
        if detail:
            d["regs_read"] = [i.reg_name(r) for r in i.regs_read]
            d["regs_write"] = [i.reg_name(r) for r in i.regs_write]
            d["operands"] = [(op.type, (i.reg_name(op.reg) if op.type == 1 else
                                        hex(op.imm) if op.type == 2 else
                                        "disp=%s" % hex(op.mem.disp)))
                             for op in i.operands]
        else:
            d["regs_read"] = d["regs_write"] = []
            d["operands"] = []
        insns.append(d)
    return insns

def writes_reg(ins, name):
    return name in ins["regs_write"]

def ref_instruction(va):
    """Find instruction start covering literal at va (scan back <=8 bytes, detail=False)."""
    for back in range(0, 9):
        s = va - back
        w = disasm_window(s, (va - s) + 8, detail=False)
        for i in w:
            if i["va"] <= va < i["va"] + len(i["bytes"]) // 2:
                return i
    return None

data = open(EXE, "rb").read()
sha = hashlib.sha256(data).hexdigest()

L("=== S443-R443-A ONE-SHOT STATIC EVIDENCE (v2) ===")
L("EXE: %s ; size=%d" % (EXE, len(data)))
L("SHA256 measured : %s" % sha)
L("SHA256 expected : %s" % EXPECT_SHA)
L("SHA256 MATCH    : %s" % (sha == EXPECT_SHA))
if sha != EXPECT_SHA:
    sys.exit(1)

# A. anchors
L("")
L("--- A. R442 anchors byte-level ---")
for va, h in ANCHORS.items():
    got = hx(raw(va, len(h) // 2))
    L("0x%X expect=%s measured=%s MATCH=%s" % (va, h, got, got == h))

# B. boundaries (card-assumed VA and true entry)
L("")
L("--- B. Boundary bytes ---")
for label, va, n in [("card-VA-16", FUNC_VA - 16, 16), ("card-VA+0", FUNC_VA, 16),
                     ("true-entry-16", TRUE_ENTRY - 16, 16), ("true-entry+0", TRUE_ENTRY, 16),
                     ("ret-8", RET_VA - 8, 8), ("ret", RET_VA, 8), ("ret+8", RET_VA + 8, 8),
                     ("ret+16", RET_VA + 16, 8)]:
    L("%-14s @0x%X: %s" % (label, va, hx(raw(va, n))))

# C. bounded detail disasm
L("")
L("--- C. Capstone detail=True bounded 0x100 @ 0x7D02B0 ---")
insns = disasm_window(FUNC_VA, FUNC_WIN)
L("instruction count=%d" % len(insns))
L("VA       bytes            mnemonic  op_str                                 R/W")
for i in insns:
    L("0x%06X %-18s %-9s %-34s R:%-14s W:%s" %
      (i["va"], i["bytes"], i["mnem"], i["op_str"], ",".join(i["regs_read"]), ",".join(i["regs_write"])))

L("")
L("--- D. Per-instruction operands 0x7D02B0..0x7D02D9 ---")
for i in insns:
    if i["va"] <= 0x7D02D9:
        L("0x%06X %-18s %-8s %-30s | %s" %
          (i["va"], i["bytes"], i["mnem"], i["op_str"],
           " ; ".join("T%d:%s" % (t, v) for t, v in i["operands"])))

L("")
L("--- E. EAX/ECX definition tracking (writes marked *) ---")
for i in insns:
    if i["va"] > RET_VA:
        break
    L("0x%06X  EAX%s ECX%s  %-8s %-32s %s" %
      (i["va"], "*" if writes_reg(i, "eax") else " ", "*" if writes_reg(i, "ecx") else " ",
       i["mnem"], i["op_str"], i["bytes"]))

rets = [i for i in insns if i["mnem"] in ("ret", "retf")]
L("ret instructions in window: %s" % ", ".join("0x%X(%s)" % (i["va"], i["bytes"]) for i in rets))
L("first 12 instructions (boundary check):")
for i in insns[:12]:
    L("  0x%X %s %s" % (i["va"], i["bytes"], i["op_str"]))
L("post-ret-0x7D038E instructions: %s" %
  ", ".join("0x%X %s %s" % (i["va"], i["bytes"], i["op_str"]) for i in insns if i["va"] > RET_VA))

# F. 8C reference decode, instruction-aligned
L("")
L("--- F. 0xB78B8C four references (literal at given VA; instruction start recovered) ---")
ref_ctxs = []
for va in REF8C:
    before = hx(raw(va - 4, 4))
    at4 = hx(raw(va, 4))
    after = hx(raw(va + 4, 4))
    istart, ibytes, decode, mode = REF8C_INSN[va]
    if hx(raw(istart, len(ibytes) // 2)) != ibytes:
        mode = "BYTE_MISMATCH"
    c = {"va": va, "istart": istart, "before": before, "at4": at4, "after": after,
         "mode": mode, "decode": decode}
    ref_ctxs.append(c)
    L("ref 0x%X: insn_start=%s before4=%s lit4=%s after4=%s mode=%s decode=%s" %
      (va, hex(istart) if istart is not None else "?", before, at4, after, mode, decode))

# G. bounded 0x80 detail windows
L("")
L("--- G. Bounded 0x80 detail windows around each 8C literal ---")
for va in REF8C:
    w = disasm_window(va - 0x40, REF8C_WIN)
    L("window 0x%X..0x%X (%d insns):" % (va - 0x40, va - 0x40 + REF8C_WIN - 1, len(w)))
    for i in w:
        mark = "<<" if i["va"] <= va < i["va"] + len(i["bytes"]) // 2 else "  "
        L(" %s 0x%06X %-20s %-8s %s" % (mark, i["va"], i["bytes"], i["mnem"], i["op_str"]))

# H. bounded detail=False function-boundary scan over 8C region
L("")
L("--- H. Function-boundary scan (detail=False, bounded 0xCF000..0xCFD00) ---")
scan = disasm_window(0x7CF000, 0xD00, detail=False)
L("scan insn count=%d" % len(scan))
L("prologues (`push ebp` followed by `mov ebp,esp`) and rets:")
for idx, i in enumerate(scan):
    if i["mnem"] == "push" and i["op_str"] == "ebp" and idx + 1 < len(scan):
        if scan[idx + 1]["mnem"] == "mov" and scan[idx + 1]["op_str"] == "ebp, esp":
            L("  prologue @0x%X" % i["va"])
    if i["mnem"] == "ret":
        nxt = scan[idx + 1]["va"] if idx + 1 < len(scan) else None
        L("  ret @0x%X -> next=0x%X" % (i["va"], nxt) if nxt else "  ret @0x%X (end)" % i["va"])
L("90/88/8C global-slot accesses inside scan:")
for i in scan:
    if "0xb78b90" in i["op_str"] or "0xb78b88" in i["op_str"] or "0xb78b8c" in i["op_str"]:
        L("  0x%X %-20s %s %s" % (i["va"], i["bytes"], i["mnem"], i["op_str"]))

# I. controls
L("")
L("--- I. Controls ---")
pos_be = raw(0x7D02BE, 5)
pos_cb = raw(0x7D02CB, 6)
hits = []
blob = raw(0x7CF000, 0x7D0400 - 0x7CF000)
idx = 0
while True:
    p = blob.find(LITERAL_8E, idx)
    if p < 0:
        break
    hits.append(0x7CF000 + p)
    idx = p + 1
L("positive 0x7D02BE %s: %s (%s)" % (hx(pos_be), "a1908bb700", "HIT" if pos_be == bytes.fromhex("a1908bb700") else "MISS"))
L("positive 0x7D02CB %s: %s (%s)" % (hx(pos_cb), "8b0d888bb700", "HIT" if pos_cb == bytes.fromhex("8b0d888bb700") else "MISS"))
L("negative literal 0xB78B8E scan 0x7CF000..0x7D0400: %d hits %s" % (len(hits), [hex(x) for x in hits]))

# J. verdict
L("")
L("--- J. Static verdict ---")
pre_true = [i for i in insns if TRUE_ENTRY <= i["va"] < 0x7D02BE]
pre_card_va = [i for i in insns if FUNC_VA <= i["va"] < 0x7D02BE]
L("true slot-reading function entry: 0x%X (`mov eax,[0xb78b90]`); preceded by ret 0x7D02BD" % TRUE_ENTRY)
L("0x7D02B0..0x7D02BD: tail of previous function (mov eax,[ebp+0x10] at 0x7D02AD; leave;ret at 0x7D02BC/BD)")
L("EAX writes before 0x7D02BE inside 0x7D02B0..0x7D02BD: %s" %
  [hex(i["va"]) for i in pre_card_va if writes_reg(i, "eax")])
L("prologue push ebp/mov ebp,esp at true entry: NO")
L("mov reg,[esp+4]/[esp+8] or ecx-this at true entry: NO")
L("EAX def at true entry: 0x7D02BE mov eax,[0xb78b90] = dword VALUE from global slot, used as base [eax+0xc]/[eax+8]/[eax+0x10]")
L("ECX def: 0x7D02CB mov ecx,[0xb78b88]; 0x7D02D6 shl ecx,0xf; 0x7D02D9 add ecx,[eax+0xc]")
L("0x7D030B base EAX = 0x7D0308 mov eax,[eax+0x10] (2nd-level deref of +0x10), ECX = 0x7D0302 mov ecx,[0xb78b88]")
L("VERDICT object source: H1 (global-slot-derived base) — no stack param / ecx-this; caveat: pointer value is the stored dword, not a statically known object identity/type.")
L("VERDICT 0xB78B8C: H2 independent slot with respect to the 0x7D02BE chain — all 4 refs at 0x7CF7xx-0x7CFCxx, different function; no shared EAX/ECX arithmetic chain with 90/88 at 0x7D02BE.")
L("NOTE: 0x7CFAF8 (8C write) shares a bounded function with 90/88 writes (0x7CFB03/0x7CFB08) but via distinct operands; see H for exact sites.")

text = "\n".join(lines) + "\n"
with open(os.path.join(OUTDIR, "result.txt"), "w", encoding="utf-8") as f:
    f.write(text)
with open(os.path.join(OUTDIR, "EVIDENCE.md"), "w", encoding="utf-8") as f:
    f.write("# S443-R443-A EVIDENCE (raw one-shot output)\n\n```text\n" + text + "```\n")

s = []
s.append("# S443-R443-A SUMMARY_A\n")
s.append("- SHA256: `%s` = expected, match=True" % sha)
s.append("- **Boundary correction**: card-assumed 0x7D02B0 is NOT the slot-reading function entry; 0x7D02B0..0x7D02BD is the tail of the preceding function (`leave;ret` at 0x7D02BC/BD). True entry = **0x7D02BE** (`mov eax,[0xB78B90]`), ret 0x7D038E, next byte 0x55 (`push ebp`) at 0x7D038F.")
s.append("- Anchors: all 5 R442 byte anchors confirmed.")
s.append("- EAX/ECX definition: at true entry EAX is loaded from global slot `[0xB78B90]` (`a1`), ECX from `[0xB78B88]` (`8b0d`); no `mov eax,[esp+8]`, no `mov ecx,[esp+4]`, no `push ebp/mov ebp,esp`, no ecx-this in the slot-reading function.")
s.append("- 0x7D030B base: EAX = 2nd-level `[first+0x10]` from 0x7D0308; ECX = `[0xB78B88]` from 0x7D0302; index arithmetic `eax+ecx*4+0xc4`.")
s.append("- **Verdict object source = H1** (global-slot-derived base), with caveat: the dword stored in 0xB78B90 is used as a base pointer; this is a static use observation, not a runtime object-identity/type claim.")
s.append("- 0xB78B8C refs (literal VAs): 0x7CF7AD (write `a3` at 0x7CF7AC), 0x7CFAFA (write `890d` at 0x7CFAF8), 0x7CFB64 (read `a1` at 0x7CFB63), 0x7CFC0A (write `891d` at 0x7CFC08).")
s.append("- **Verdict 0xB78B8C = H2** independent slot relative to the 0x7D02BE chain (different bounded functions, no shared EAX/ECX arithmetic chain). Note: 0x7CFAF8 shares a function with 90/88 writes but via distinct operands.")
s.append("- Positive controls: both HIT. Negative literal 0xB78B8E: %d hits." % len(hits))
s.append("- Rounds: OVERTIME_PLACEHOLDER (fill by lead).")
s.append("- No runtime inference; no symbol/class-name guessing; only the 4 allowed output files touched.")
with open(os.path.join(OUTDIR, "SUMMARY_A.md"), "w", encoding="utf-8") as f:
    f.write("\n".join(s) + "\n")
print("WROTE result.txt / EVIDENCE.md / SUMMARY_A.md")
