#!/usr/bin/env python3
"""S425-R425-A single-pass forensic collector. Run ONCE."""
import os, sys, hashlib, struct, time
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

EXE    = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUTDIR = "/home/t628/projects/ra2-campaign-forge/_r425/S425-R425-A"
EXP_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
A9D0 = 0x47a9d0
AF10 = 0x47af10
WIN  = 0x60

os.makedirs(OUTDIR, exist_ok=True)
_L = []
def O(s=""):
    s = str(s); print(s); _L.append(s)

T0 = time.time()

# ===== [0] SHA256 =====
h = hashlib.sha256()
with open(EXE, "rb") as f:
    for c in iter(lambda: f.read(1<<20), b""):
        h.update(c)
SHA = h.hexdigest()
O("=== [0] SHA256 ===")
O("computed=" + SHA)
O("expected=" + EXP_SHA)
O("MATCH=" + str(SHA == EXP_SHA))

# ===== [1] PE SECTIONS =====
pe = pefile.PE(EXE, fast_load=True)
IB = int(pe.OPTIONAL_HEADER.ImageBase)
O("\n=== [1] PE SECTION TABLE ===")
O("ImageBase=0x%08x" % IB)
S = {}
for sec in pe.sections:
    nm = sec.Name.decode("utf-8", "replace").rstrip("\x00")
    va = IB + sec.VirtualAddress
    S[nm] = (va, sec.Misc_VirtualSize, sec.PointerToRawData, sec.SizeOfRawData)
    O("  %-8s VA=0x%08x VSZ=0x%x RAWPTR=0x%x RAWSZ=0x%x" %
      (nm, va, sec.Misc_VirtualSize, sec.PointerToRawData, sec.SizeOfRawData))

def va2off(va):
    return pe.get_offset_from_rva(va - IB)

def rd(va, n):
    with open(EXE, "rb") as f:
        f.seek(va2off(va))
        return f.read(n)

# ===== [2] E8 SCAN OVER FULL .text =====
tva, tvs, trp, trs = S[".text"]
with open(EXE, "rb") as f:
    f.seek(trp); td = f.read(trs)

sa = []; sf = []
for i in range(len(td) - 4):
    if td[i] != 0xE8:
        continue
    rel = struct.unpack_from("<i", td, i+1)[0]
    va = tva + i
    tgt = va + 5 + rel
    if tgt == A9D0:
        sa.append(va)
    elif tgt == AF10:
        sf.append(va)

O("\n=== [2] DIRECT E8 CALL SITES ===")
O("->0x47a9d0: N=%d" % len(sa))
for v in sa: O("  0x%08x" % v)
O("->0x47af10: N=%d" % len(sf))
for v in sf: O("  0x%08x" % v)

# ===== [3] CAPSTONE HELPERS =====
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True

def D(va, n):
    return list(md.disasm(rd(va, n), va))

def OS(ins):
    p = []
    for op in ins.operands:
        if op.type == X86_OP_REG:
            p.append(ins.reg_name(op.reg))
        elif op.type == X86_OP_IMM:
            p.append("0x%x" % op.imm)
        elif op.type == X86_OP_MEM:
            m = op.mem
            b = ins.reg_name(m.base) if m.base else ""
            x = "*" + ins.reg_name(m.index) if m.index else ""
            d = "%+d" % m.disp if m.disp else ""
            p.append("[%s%s%s]" % (b, x, d))
    return ", ".join(p)

def RN(ins, i):
    if i < len(ins.operands) and ins.operands[i].type == X86_OP_REG:
        return ins.reg_name(ins.operands[i].reg)
    return ""

def ED(ins):
    m = ins.mnemonic
    if m == "push": return -4
    if m == "pop":  return 4
    if m in ("sub", "add") and len(ins.operands) == 2 and RN(ins, 0) == "esp" and ins.operands[1].type == X86_OP_IMM:
        return -ins.operands[1].imm if m == "sub" else ins.operands[1].imm
    return 0

def mem_esp(ins, i):
    if i < len(ins.operands) and ins.operands[i].type == X86_OP_MEM:
        m = ins.operands[i].mem
        if m.base and ins.reg_name(m.base) == "esp" and not m.index:
            return m.disp
    return None

def call_imm(ins):
    if ins.mnemonic == "call" and len(ins.operands) == 1 and ins.operands[0].type == X86_OP_IMM:
        return ins.operands[0].imm
    return None

# ===== [4] FUNCTION BODY 0x47a9d0 =====
O("\n=== [4] 0x47a9d0 FUNCTION BODY ===")
body = D(A9D0, 0x30)
for ins in body:
    O("  0x%08x: %-8s %-40s | %s" % (ins.address, ins.mnemonic, OS(ins), ins.bytes.hex()))
feat = {
    "ecx_to_esi": any(ins.mnemonic=="mov" and RN(ins,0)=="esi" and len(ins.operands)>1
                      and ins.operands[1].type==X86_OP_REG and ins.reg_name(ins.operands[1].reg)=="ecx" for ins in body),
    "imm_7e1668_present": any(op.type==X86_OP_IMM and op.imm==0x7e1668 for ins in body for op in ins.operands),
    "call_431b20": any(call_imm(ins)==0x431b20 for ins in body),
    "call_47ae10": any(call_imm(ins)==0x47ae10 for ins in body),
    "eax_from_esi": any(ins.mnemonic=="mov" and RN(ins,0)=="eax" and len(ins.operands)>1
                        and ins.operands[1].type==X86_OP_REG and ins.reg_name(ins.operands[1].reg)=="esi" for ins in body),
    "ret_4": any(ins.mnemonic=="ret" and len(ins.operands)==1 and ins.operands[0].type==X86_OP_IMM and ins.operands[0].imm==4 for ins in body),
}
O("  FEATURES: %s" % feat)
memwr = [ins for ins in body if ins.mnemonic=="mov" and len(ins.operands)==2 and ins.operands[0].type==X86_OP_MEM]
O("  MEM-WRITE instructions in body: N=%d" % len(memwr))
for ins in memwr:
    O("    0x%08x: %s %s | %s" % (ins.address, ins.mnemonic, OS(ins), ins.bytes.hex()))
O("  NOTE: 0x47a9e3 c70668167e00 = mov dword [esi],0x7e1668 (stores VALUE 0x7e1668 into [esi]); verify if any stores this(ecx/esi) OUT to external slot.")
O("  this-as-call-param: inspect push/mov arg setup before call 0x431b20 / 0x47ae10 in listing above.")

# ===== [5] POST-CALL WINDOWS FOR 13 SITES =====
O("\n=== [5] POST-CALL WINDOWS (13 sites, 0x60 bytes each) ===")
h1_list = []
for cva in sa:
    O("\n--- call 0x%08x ---" % cva)
    insns = D(cva, WIN)
    delta = 0; events = []
    for ins in insns:
        pre = delta; delta += ED(ins)
        tg = []
        if RN(ins,0)=="eax" and ins.mnemonic in ("mov","lea","xor","pop","and","or","add","sub","inc","dec","neg","not","imul","shl","shr","sar"):
            tg.append("EAX-W")
        for i, op in enumerate(ins.operands):
            if op.type==X86_OP_REG and ins.reg_name(op.reg)=="eax":
                if i==0 and "EAX-W" in tg: continue
                tg.append("EAX-R")
        if ins.mnemonic=="mov" and len(ins.operands)==2:
            d = mem_esp(ins, 0)
            if d is not None:
                src = ""
                if ins.operands[1].type==X86_OP_REG: src = ins.reg_name(ins.operands[1].reg)
                elif ins.operands[1].type==X86_OP_IMM: src = "imm"
                tg.append("SPW:[esp%+d]@d%+d<-%s" % (d, pre, src))
                events.append(("SPW", pre+d, ins.address, src))
            if RN(ins,0)=="ecx" and ins.operands[1].type==X86_OP_REG and ins.reg_name(ins.operands[1].reg)=="eax":
                tg.append("MOVECXEAX"); events.append(("MCEAX", pre, ins.address, ""))
        if ins.mnemonic=="lea" and RN(ins,0)=="ecx":
            d = mem_esp(ins, 1)
            if d is not None:
                tg.append("LEAECX:[esp%+d]@d%+d" % (d, pre))
                events.append(("LEAECX", pre+d, ins.address, ""))
        ci = call_imm(ins)
        if ci is not None:
            tg.append("CALL->0x%x" % ci); events.append(("CALL", ci, ins.address, ""))
        O("  0x%08x: %-8s %-40s | %s%s" %
          (ins.address, ins.mnemonic, OS(ins), ins.bytes.hex(), (" ["+", ".join(tg)+"]") if tg else ""))
    O("  delta_end=%+d cross_stdcall_adjust=%s" % (delta, "YES" if delta!=0 else "no"))
    for i, e in enumerate(events):
        if e[0]=="MCEAX":
            for f in events[i+1:]:
                if f[0]=="CALL" and f[1]==AF10:
                    h1_list.append((cva, "mov ecx,eax then call AF10"))
        if e[0]=="SPW" and e[3]=="eax":
            for f in events[i+1:]:
                if f[0]=="LEAECX" and f[1]==e[1]:
                    for g in events:
                        if g[0]=="CALL" and g[1]==AF10 and g[2]>f[2]:
                            h1_list.append((cva, "abs slot %d store->lea->call AF10" % e[1]))

# ===== [6] AF10 21-ROW TABLE =====
O("\n=== [6] 0x47af10 21-ROW TABLE ===")
O("row | call_va | a9d0_in_prev60 | eax_dest_after_a9d0 | ecx_src | abs_slot(balance) | cross_stdcall")
for idx, cva in enumerate(sf, 1):
    insns = D(cva - WIN, WIN + 5)
    callidx = -1; a9idx = -1
    for i, ins in enumerate(insns):
        ci = call_imm(ins)
        if ci == AF10 and ins.address == cva: callidx = i
        if ci == A9D0: a9idx = i
    has_a9 = a9idx >= 0
    eax_dest = "none"; ecx_src = "unknown"; bal = "n/a"; cross = "no"
    if has_a9 and callidx > a9idx:
        delta = 0; store_abs = None
        for i in range(a9idx+1, callidx):
            ins = insns[i]; pre = delta; delta += ED(ins)
            if ins.mnemonic=="mov" and len(ins.operands)==2:
                d = mem_esp(ins, 0)
                if d is not None and ins.operands[1].type==X86_OP_REG and ins.reg_name(ins.operands[1].reg)=="eax":
                    store_abs = pre+d
                    eax_dest = "[esp%+d]@d%+d abs=%d" % (d, pre, store_abs)
                if RN(ins,0)=="ecx" and ins.operands[1].type==X86_OP_REG and ins.reg_name(ins.operands[1].reg)=="eax":
                    eax_dest = "ecx(eax)@0x%x" % ins.address
        lea_abs = None
        for i in range(callidx-1, a9idx, -1):
            ins = insns[i]
            if ins.mnemonic=="lea" and RN(ins,0)=="ecx":
                d = mem_esp(ins, 1)
                if d is not None:
                    dl = 0
                    for j in range(a9idx+1, i): dl += ED(insns[j])
                    lea_abs = dl+d
                    ecx_src = "lea ecx,[esp%+d] abs=%d" % (d, lea_abs)
                    break
        if store_abs is not None and lea_abs is not None:
            bal = "store=%d lea=%d %s" % (store_abs, lea_abs, "EQ" if store_abs==lea_abs else "NE")
        elif lea_abs is not None:
            bal = "lea=%d store=none" % lea_abs
        cross = "YES" if delta!=0 else "no"
    else:
        for i in range(callidx-1, max(-1, callidx-20), -1):
            ins = insns[i]
            if RN(ins,0)=="ecx":
                ecx_src = "0x%x:%s %s" % (ins.address, ins.mnemonic, OS(ins)); break
    O("%3d | 0x%08x | %-14s | %-32s | %-35s | %-20s | %s" %
      (idx, cva, str(has_a9), eax_dest, ecx_src, bal, cross))

# ===== [7] 0x7e1668+8 SLOT STATIC REFS =====
O("\n=== [7] 0x7e1668+8 = 0x7e1670 STATIC REFS ===")
for pat, nm in [(bytes([0x68,0x16,0x7e,0x00]),"0x7e1668"), (bytes([0x70,0x16,0x7e,0x00]),"0x7e1670")]:
    hits = []; pos = 0
    while len(hits) < 100:
        i = td.find(pat, pos)
        if i < 0: break
        hits.append(tva+i); pos = i+1
    O("pattern %s (%s): count=%d" % (nm, pat.hex(), len(hits)))
    O("  addrs: " + ", ".join("0x%08x" % v for v in hits[:25]))
O("detailed instruction classification for 0x7e1670 hits:")
pos = 0; shown = 0
while shown < 25:
    i = td.find(bytes([0x70,0x16,0x7e,0x00]), pos)
    if i < 0: break
    va = tva+i; st = tva+max(0,i-8); found = False
    for ins in D(st, 16):
        if ins.address <= va < ins.address+len(ins.bytes):
            O("  0x%08x: %s %s | %s" % (ins.address, ins.mnemonic, OS(ins), ins.bytes.hex()))
            found = True; shown += 1; break
    if not found:
        O("  0x%08x: (no aligned instruction decoded at byte offset)" % va); shown += 1
    pos = i+1
O("NOTE: [reg+8] with base from 0x7e1668 requires cross-function dataflow; report base source as UNKNOWN when not statically resolved.")

# ===== [8] CONTROLS =====
O("\n=== [8] POSITIVE/NEGATIVE CONTROLS ===")
b1 = rd(0x47a9f1,3); b2 = rd(0x47a9e3,6)
O("POS 0x47a9f1 = %s expect c20400 MATCH=%s" % (b1.hex(), b1.hex()=="c20400"))
O("POS 0x47a9e3 = %s expect c70668167e00 MATCH=%s" % (b2.hex(), b2.hex()=="c70668167e00"))
O("NEG wrong anchor 0x47a9d1 disasm (should not be valid function start):")
for ins in D(0x47a9d1, 10):
    O("  0x%08x: %s %s | %s" % (ins.address, ins.mnemonic, OS(ins), ins.bytes.hex()))
O("NEG correct anchor 0x47a9d0 first insn:")
ins0 = D(0x47a9d0, 4)[0]
O("  0x%08x: %s %s | %s" % (ins0.address, ins0.mnemonic, OS(ins0), ins0.bytes.hex()))
pat69 = bytes([0xc7,0x06,0x69,0x16,0x7e,0x00]); cnt = 0; pos = 0
while True:
    i = td.find(pat69, pos)
    if i < 0: break
    cnt += 1; pos = i+1
O("NEG 0x7e1669 c706-write pattern count=%d expect 0 MATCH=%s" % (cnt, cnt==0))

# ===== [9] CONCLUSIONS =====
O("\n=== [9] CONCLUSIONS ===")
O("H1 candidates (statically balanced return->AF10 this): %d" % len(h1_list))
for v, why in h1_list: O("  0x%08x: %s" % (v, why))
O("H1: supported if >=1 balanced candidate above; else unsupported.")
O("H2: supported if all 13 sites show eax local/dropped and all 21 AF10 sites have independent ecx.")
O("H3: retained if any cross_stdcall_adjust=YES or indirect dispatch unresolved.")
O("No forced closure.")

# ===== [10] WRITE EVIDENCE.md =====
elapsed = time.time() - T0
hdr = [
    "# S425-R425-A EVIDENCE",
    "",
    "## Placeholder fields (fill by lead)",
    "- Actual rounds: __FILL__",
    "- Elapsed (script) sec: %.1f" % elapsed,
    "- OVERTIME: __FILL__",
    "",
    "---",
    "",
]
with open(os.path.join(OUTDIR, "EVIDENCE.md"), "w", encoding="utf-8") as f:
    f.write("\n".join(hdr + _L) + "\n")
O("\nEVIDENCE.md written: %d lines, elapsed %.1fs" % (len(_L), elapsed))
