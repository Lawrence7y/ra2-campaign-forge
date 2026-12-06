#!/usr/bin/env python3
# R224-AUDIT phase2 (read-only): exact instruction-boundary work for A/B/C.
import re, hashlib, json, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
import capstone.x86 as X

PATH = 'ra2bench/gamemd.exe'
EXPECT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
raw = open(PATH, 'rb').read()
h = hashlib.sha256(raw).hexdigest()
print('[hash]', h, 'MATCH' if h == EXPECT else 'MISMATCH')

pe = pefile.PE(PATH, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
secs = {}
for s in pe.sections:
    secs[s.Name.rstrip(b'\0').decode()] = (IB + s.VirtualAddress, s.PointerToRawData,
                                           s.SizeOfRawData, s.Misc_VirtualSize)
TEXT = secs['.text']; RDATA = secs['.rdata']; DATA = secs['.data']
TVA, TOFF, TSZ, TVSZ = TEXT
W0, W1 = 0x7c2000, 0x7c8500

def va2off(va):
    for n, (v, o, rs, vs) in secs.items():
        if v <= va < v + rs:
            return o + (va - v)
    return None

def rd32(va):
    o = va2off(va)
    return None if o is None else int.from_bytes(raw[o:o + 4], 'little')

md = Cs(CS_ARCH_X86, CS_MODE_32)
mdd = Cs(CS_ARCH_X86, CS_MODE_32); mdd.detail = True
MDD_AVAIL = hasattr(mdd, 'detail')

def dec1(va):
    o = va2off(va)
    if o is None: return None
    for a, sz, mn, op in md.disasm_lite(raw[o:o + 16], va):
        return (sz, mn.lower(), op)
    return None

def dec1d(va):
    o = va2off(va)
    if o is None: return None
    for i in mdd.disasm(raw[o:o + 16], va):
        return i
    return None

HEXRE = re.compile(r'([+\-]?)\s*0x([0-9a-fA-F]+)')
def disp_of(op):
    m = re.search(r'\[\s*([^\]]+)\]', op)
    if not m: return None
    last = None
    for mm in HEXRE.finditer(m.group(1)):
        v = int(mm.group(2), 16)
        last = -v if mm.group(1) == '-' else v
    return last

# ------------------------------------------------ A. slot 0x784/0x788 census
def slot_census(slot):
    disp = slot.to_bytes(4, 'little')
    hits = []
    start = 0
    while True:
        i = raw.find(disp, TOFF, TOFF + TSZ)
        if i < 0: break
        TOFF_ = None
        raw.find  # noop
        va_disp = TVA + (i - TOFF)
        for k in (1, 2, 3, 4, 5, 6):
            cand = va_disp - k
            ins = dec1d(cand)
            if ins is None: continue
            if ins.address != cand: continue
            if not (ins.address <= va_disp - 4 and ins.address + ins.size >= va_disp):
                continue
            ok = False
            for opnd in getattr(ins, 'operands', []):
                if opnd.type == X.X86_OP_MEM and opnd.mem.disp == slot and opnd.mem.index == 0:
                    ok = True
            if not ok: continue
            hits.append((cand, ins.size, ins.mnemonic, ins.op_str))
            break
        # advance past this occurrence
        start = i + 1
        # find next occurrence after i
        nxt = raw.find(disp, i + 1, TOFF + TSZ)
        if nxt < 0: break
        i = nxt - 1  # loop re-finds
        if True:
            # manual loop: replace raw.find inside loop by using pointer
            pass
        # simpler: continue outer while with recomputed position
        break
    return hits

def slot_census2(slot):
    disp = slot.to_bytes(4, 'little')
    hits = []
    pos = TOFF
    while True:
        i = raw.find(disp, pos, TOFF + TSZ)
        if i < 0: break
        pos = i + 1
        va_disp = TVA + (i - TOFF)
        for k in (1, 2, 3, 4, 5, 6):
            cand = va_disp - k
            ins = dec1d(cand)
            if ins is None or ins.address != cand: continue
            if not (ins.address <= va_disp and va_disp + 4 <= ins.address + ins.size): continue
            if not any(o.type == X.X86_OP_MEM and o.mem.disp == slot and o.mem.index == 0
                       for o in getattr(ins, 'operands', [])):
                continue
            hits.append((cand, ins.size, ins.mnemonic, ins.op_str))
            break
    return sorted(set(hits))

print('\n=== A. census of [reg+0x784] / [reg+0x788] memory references in .text ===')
census = {}
for slot in (0x784, 0x788):
    hs = slot_census2(slot)
    census[slot] = hs
    print('\n[A slot 0x%03x] total mem-ref sites = %d' % (slot, len(hs)))
    for a, sz, mn, op in hs:
        kind = 'other'
        if mn in ('call', 'jmp'):
            kind = 'INDIRECT_' + mn.upper()
        elif mn == 'mov':
            dst, src = (op.split(',')[0].strip(), op.split(',', 1)[1].strip())
            if '[' in dst and '0x%x]' % slot in dst.replace(' ', ''):
                kind = 'WRITE_IMM' if re.fullmatch(r'0x[0-9a-f]+', src) else 'WRITE_REG'
            else:
                kind = 'READ'
        elif mn == 'cmp':
            kind = 'CMP'
        print('  0x%06x  %-22s %-6s %-34s %s' % (a, raw[va2off(a):va2off(a) + sz].hex(), mn, op, kind))

for slot in (0x784, 0x788):
    wi = [(a, mn, op) for a, sz, mn, op in census[slot] if mn == 'mov' and 'WRITE' in '' or False]
    writes_imm = []
    for a, sz, mn, op in census[slot]:
        if mn != 'mov': continue
        dst, src = op.split(',', 1)
        if '[' in dst and '[' not in src and re.fullmatch(r'\s*0x[0-9a-f]+\s*', src):
            writes_imm.append((a, src.strip()))
    ind = [(a, mn, op) for a, sz, mn, op in census[slot] if mn in ('call', 'jmp')]
    other_w = [(a, mn, op) for a, sz, mn, op in census[slot]
               if mn in ('mov', 'movl') and '[' in op.split(',', 1)[0] and not
               (('[' not in op.split(',', 1)[1]) and re.fullmatch(r'\s*0x[0-9a-f]+\s*', op.split(',', 1)[1]))]
    print('\n[A slot 0x%03x SUMMARY] indirect call/jmp=%d %s' % (slot, len(ind), [(hex(a), m, o) for a, m, o in ind]))
    print('[A slot 0x%03x SUMMARY] imm32 write sites=%d' % (slot, len(writes_imm)))
    for a, v in writes_imm:
        print('    0x%06x -> %s' % (a, v))
    print('[A slot 0x%03x SUMMARY] non-imm write sites=%d %s' % (slot, len(other_w), [(hex(a), m, o) for a, m, o in other_w]))
    setimm = {int(v, 16) for a, v in writes_imm}
    print('[A slot 0x%03x] imm target set = %s' % (slot, [hex(x) for x in sorted(setimm)]))

s784 = {int(v, 16) for a, sz, mn, op in census[0x784] if mn == 'mov'
        for v in [op.split(',', 1)[1].strip()] if re.fullmatch(r'0x[0-9a-f]+', op.split(',', 1)[1].strip())}
s788 = {int(v, 16) for a, sz, mn, op in census[0x788] if mn == 'mov'
        for v in [op.split(',', 1)[1].strip()] if re.fullmatch(r'0x[0-9a-f]+', op.split(',', 1)[1].strip())}
print('\n[A4] 0x784 imm set=%s\n[A4] 0x788 imm set=%s\n[A4] intersection=%s' %
      ([hex(x) for x in sorted(s784)], [hex(x) for x in sorted(s788)], [hex(x) for x in sorted(s784 & s788)]))
TARGETS = sorted({0x7bf220, 0x7c39c0, 0x7c3d60, 0x7c3eb0, 0x7c4260, 0x7c43a0, 0x7c4730,
                  0x7c4b80, 0x7c4f90, 0x7c53a0, 0x7c57d0, 0x7c6d40, 0x7c6dd6, 0x7c6e94, 0x7c6fc8})
print('[A4] 15-target fixed points absent from both imm sets: %s' %
      [hex(t) for t in TARGETS if t not in s784 and t not in s788])
