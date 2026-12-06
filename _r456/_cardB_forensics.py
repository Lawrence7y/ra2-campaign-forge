#!/usr/bin/env python3
import sys, io, hashlib
import pefile
from capstone import *
from capstone.x86 import *

EXE = 'ra2bench/gamemd.exe'
EV  = '_r456/cardB_evidence.txt'

buf = io.StringIO()
class Tee:
    def __init__(self, a, b): self.a = a; self.b = b
    def write(self, s): self.a.write(s); self.b.write(s)
    def flush(self): self.a.flush(); self.b.flush()
sys.stdout = Tee(sys.__stdout__, buf)
P = print

data = open(EXE, 'rb').read()
pe = pefile.PE(EXE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
sec = next(s for s in pe.sections if s.Name.rstrip(b'\x00') == b'.text')
tva = IB + sec.VirtualAddress
toff = sec.PointerToRawData
tsize = sec.SizeOfRawData
tb = data[toff:toff + tsize]

def va2off(va):
    return pe.get_offset_from_rva(va - IB)

P("=== PE / FILE INFO ===")
P("EXE=%s" % EXE)
P("FileSize=0x%X (%d bytes)" % (len(data), len(data)))
P("ImageBase=0x%X" % IB)
P(".text VA=0x%X off=0x%X size=0x%X (range 0x%X..0x%X)" % (tva, toff, tsize, tva, tva + tsize))
P("EXE_SHA256=%s" % hashlib.sha256(data).hexdigest())

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
def disas(lo, hi):
    off = va2off(lo)
    return list(md.disasm(data[off:off + (hi - lo)], lo))

ins = disas(0x7CF821, 0x7CF99C)


def op_writes_reg(insn, reg):
    for op in insn.operands:
        if op.type == X86_OP_REG and op.reg == reg and (op.access & CS_AC_WRITE):
            return True
    return False

def disp_is(op, val):
    return (op.mem.disp & 0xffffffff) == (val & 0xffffffff)

def tags(insn):
    t = []
    if op_writes_reg(insn, X86_REG_ECX): t.append('W:ecx')
    if op_writes_reg(insn, X86_REG_EDI): t.append('W:edi')
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_EBP:
            acc = op.access
            mode = 'W' if (acc & CS_AC_WRITE) else ('R' if (acc & CS_AC_READ) else '?')
            if disp_is(op, -0x10): t.append('%s:[ebp-0x10]' % mode)
            if disp_is(op, -0x4):  t.append('%s:[ebp-4]' % mode)
    return t

P("")
P("=== [1] LINEAR DISASM 0x7CF821..0x7CF99C (capstone detail=True, local window) ===")
P("fmt: VA | bytes | mnemonic operands | tags")
for i in ins:
    tg = tags(i)
    P("0x%06X  %-18s  %-42s  ; %s" % (i.address, i.bytes.hex(), (i.mnemonic + ' ' + i.op_str).strip(), (','.join(tg) if tg else '-')))
P("--- tally over window ---")
P("decoded_instructions=%d" % len(ins))
P("write_ecx=%d  write_edi=%d" % (sum(1 for i in ins if op_writes_reg(i, X86_REG_ECX)),
                                   sum(1 for i in ins if op_writes_reg(i, X86_REG_EDI))))
P("touch_[ebp-0x10]=%d  touch_[ebp-4]=%d" % (
    sum(1 for i in ins if any(t.endswith('[ebp-0x10]') for t in tags(i))),
    sum(1 for i in ins if any(t.endswith('[ebp-4]') for t in tags(i)))))
P("calls_in_window=%s" % (' '.join('0x%06X' % i.address for i in ins if i.mnemonic == 'call') or 'none'))

def img_count(pb):
    c = 0; p = 0
    while True:
        k = data.find(pb, p)
        if k < 0: break
        c += 1; p = k + 1
    return c

def text_count(pb):
    c = 0; p = 0
    while True:
        k = tb.find(pb, p)
        if k < 0: break
        c += 1; p = k + 1
    return c

ANCHORS = [
    (0x7CF821, '894df0'), (0x7CF97A, '8b4df0'), (0x7CF97D, '8d0cf9'),
    (0x7CF986, '8b4df0'), (0x7CF989, '8d0cf9'), (0x7CF8AE, '8bfb'),
    (0x7CF8B0, 'c1ff04'), (0x7CF8B3, '4f'), (0x7CF8B4, '83ff3f'), (0x7CF8B9, '6a3f'),
]
P("")
P("=== [2] BYTE ANCHOR VERIFICATION ===")
P("filewide = whole-file byte count; text = .text-only byte count")
P("@VA = bytes at expected VA equal anchor; @VA+1 = bytes at expected VA+1 equal anchor (off-by-one risk)")
P("shiftSuffix = count of anchor[1:] (pattern shifted by +1 byte) over whole file")
for va, hx in ANCHORS:
    pb = bytes.fromhex(hx)
    off = va2off(va)
    got = data[off:off + len(pb)].hex()
    got2 = data[off + 1:off + 1 + len(pb)].hex()
    P("0x%06X exp=%-8s got=%-8s @VA=%-5s @VA+1=%-5s filewide=%-4d text=%-4d shiftSuffix=%d" % (
        va, hx, got, got == hx, got2 == hx, img_count(pb), text_count(pb),
        img_count(pb[1:]) if len(pb) > 1 else 0))

P("")
P("=== [3] REGISTER DATAFLOW 0x7CF821..0x7CF97A : writes to ecx/edi with +-2 context ===")
lo, hi = 0x7CF821, 0x7CF97A
idx = [k for k, i in enumerate(ins) if lo <= i.address <= hi]
wf = 0
for k in idx:
    i = ins[k]
    wr = [r for r in (X86_REG_ECX, X86_REG_EDI) if op_writes_reg(i, r)]
    if not wr: continue
    wf += 1
    names = '/'.join('ecx' if r == X86_REG_ECX else 'edi' for r in wr)
    P("-- write %s @0x%06X (%s %s) --" % (names, i.address, i.mnemonic, i.op_str))
    for j in range(max(0, k - 2), min(len(ins), k + 3)):
        ii = ins[j]
        P("  %s 0x%06X  %-8s %s" % ('>>' if j == k else '  ', ii.address, ii.mnemonic, ii.op_str))
P("writes_to_ecx_or_edi_in_range=%d" % wf)
P("--- explicit predecessor check at 0x7CF97A ---")
for k, i in enumerate(ins):
    if i.address == 0x7CF97A:
        P("target 0x%06X: %s %s ; bytes=%s ; regs_write=%s" % (
            i.address, i.mnemonic, i.op_str, i.bytes.hex(),
            ('ecx' if op_writes_reg(i, X86_REG_ECX) else '') + ('/edi' if op_writes_reg(i, X86_REG_EDI) else '')))
        if k > 0:
            pr = ins[k - 1]
            P("prev    0x%06X: %s %s ; bytes=%s" % (pr.address, pr.mnemonic, pr.op_str, pr.bytes.hex()))
        else:
            P("prev: NONE (0x7CF97A is first decoded instruction)")

def search_all(pb):
    res = []; p = 0
    while True:
        k = tb.find(pb, p)
        if k < 0: break
        res.append(tva + k); p = k + 1
    return res

P("")
P("=== [4] FULL .text RAW-BYTE SEARCH ===")
for hx, label in [('8d0cf9', 'lea ecx,[ecx+edi*8]'), ('8b4df0', 'mov ecx,[ebp-0x10]')]:
    pb = bytes.fromhex(hx)
    addrs = search_all(pb)
    ina = [a for a in addrs if 0x7CF7E8 <= a < 0x7CF9C0]
    P("%s (%s): text_count=%d  filewide_count=%d" % (hx, label, len(addrs), img_count(pb)))
    P("  addrs_first30: %s" % (' '.join('0x%06X' % a for a in addrs[:30]) or 'none'))
    P("  in_window[0x7CF7E8,0x7CF9C0): %s" % (' '.join('0x%06X' % a for a in ina) or 'none'))

P("")
P("=== [5] ALL lea WITH edi*8 INSIDE 0x7CF7E8..0x7CFBE8 ===")
ins5 = disas(0x7CF7E8, 0x7CFBE8)
hits = []
for i in ins5:
    if i.mnemonic == 'lea':
        for op in i.operands:
            if op.type == X86_OP_MEM and op.mem.index == X86_REG_EDI and op.mem.scale == 8:
                hits.append(i); break
P("scan_window=0x7CF7E8..0x7CFBE8 decoded=%d  lea_edi_x8_count=%d" % (len(ins5), len(hits)))
for i in hits:
    P("0x%06X  %-10s  %s" % (i.address, i.bytes.hex(), i.mnemonic + ' ' + i.op_str))
P("note: scale==8 index==edi; both window hits should be 8d0cf9 if step-8 is confined")

P("")
P("=== [6] POSITIVE / NEGATIVE CONTROLS ===")
def at(va, hx):
    pb = bytes.fromhex(hx); off = va2off(va); return data[off:off + len(pb)] == pb
pos = 0
for va, hx in [(0x7CF821, '894df0'), (0x7CF97A, '8b4df0'), (0x7CF97D, '8d0cf9')]:
    ok = at(va, hx); pos += 1 if ok else 0
    P("POS 0x%06X %s -> %s" % (va, hx, ok))
P("POS total=%d/3  requirement(>=1)=%s" % (pos, pos >= 1))
n1 = img_count(bytes.fromhex('efbeadde'))
n2 = img_count(bytes.fromhex('8d0cfa'))
P("NEG random 0xDEADBEEF (LE ef be ad de) filewide=%d  (expect 0)" % n1)
P("NEG off-by-one 8d0cfa filewide=%d  (expect 0)" % n2)
P("NEG both_zero=%s" % (n1 == 0 and n2 == 0))

sys.stdout = sys.__stdout__
content = buf.getvalue()
with open(EV, 'w', encoding='utf-8') as f:
    f.write(content)
P("EVIDENCE_FILE=%s" % EV)
P("EVIDENCE_LINES=%d" % content.count('\n'))
P("EVIDENCE_SHA256=%s" % hashlib.sha256(content.encode('utf-8')).hexdigest())
P("EXE_SHA256=%s" % hashlib.sha256(data).hexdigest())
