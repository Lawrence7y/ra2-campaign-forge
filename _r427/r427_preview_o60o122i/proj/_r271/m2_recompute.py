#!/usr/bin/env python3
# R271 main-session independent recompute (rule D baseline for card A).
# FIX1: unit runs must step by 13 (13 distinct signatures => windows never overlap).
# FIX2: disasm_lite exposes no operands; use chunked (<=64KB) resumable detail scan.
import struct, hashlib, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM

BASE = '/home/t628/projects/ra2-campaign-forge'
SAMPLE = BASE + '/ra2bench/gamemd.exe'
IB, TABLE_VA, TABLE_END = 0x400000, 0x812000, 0x815da0
TEXT_VA = 0x401000
DATA_LO, DATA_HI = 0x7e1000, 0xc00000

h = hashlib.sha256()
with open(SAMPLE, 'rb') as f:
    for b in iter(lambda: f.read(1 << 20), b''):
        h.update(b)
print('SHA256', h.hexdigest())

pe = pefile.PE(SAMPLE, fast_load=True)
secs = {s.Name.decode('latin1').rstrip('\x00'): s for s in pe.sections}
ts, ds = secs['.text'], secs['.data']
with open(SAMPLE, 'rb') as f:
    f.seek(ts.PointerToRawData); TEXT = f.read(ts.SizeOfRawData)
    f.seek(ds.PointerToRawData); DATA = f.read(ds.SizeOfRawData)
print('TEXT', hex(ts.VirtualAddress + IB), hex(len(TEXT)))

def va2text(va):
    o = va - IB - ts.VirtualAddress
    return TEXT[o:] if 0 <= o < len(TEXT) else b''

n = (TABLE_END - TABLE_VA) // 4 + 1
TAB = list(struct.unpack_from('<%dI' % n, DATA, TABLE_VA - IB - ds.VirtualAddress))
assert TAB[0] == 0 and len(TAB) == 3945
ENTRIES = TAB[1:]
assert all(ENTRIES[i] < ENTRIES[i+1] for i in range(len(ENTRIES)-1))
print('ENTRIES', len(ENTRIES), hex(ENTRIES[0]), hex(ENTRIES[-1]))

mdd = Cs(CS_ARCH_X86, CS_MODE_32); mdd.detail = True

def func_insns(entry, maxb=0x4000):
    out = []
    for i in mdd.disasm(va2text(entry)[:maxb], entry):
        out.append(i)
        if i.mnemonic.startswith('ret'):
            break
    return out

def norm(ins):
    ops = []
    for o in ins.operands:
        if o.type == 1:
            ops.append(ins.reg_name(o.reg))
        elif o.type == 2:
            v = o.imm & 0xffffffff
            ops.append('D' if DATA_LO <= v < DATA_HI else hex(v))
        elif o.type == 3:
            m = o.mem
            if m.base == 0 and m.index == 0:
                d = m.disp & 0xffffffff
                ops.append('D' if DATA_LO <= d < DATA_HI else 'M' + hex(d))
            else:
                ops.append('M[%s+%s*%d+%s]' % (ins.reg_name(m.base) if m.base else '-',
                                               ins.reg_name(m.index) if m.index else '-',
                                               m.scale, hex(m.disp)))
        else:
            ops.append('?')
    return ins.mnemonic + ' ' + '|'.join(ops)

per = [tuple(norm(i) for i in func_insns(e)) for e in ENTRIES]
cand = collections.Counter(tuple(per[i+k] for k in range(13)) for i in range(len(per)-12))
tmpl, tcnt = cand.most_common(1)[0]
print('TEMPLATE_COUNT', tcnt)

units, i = [], 0
while i <= len(per) - 13:
    if tuple(per[i+k] for k in range(13)) == tmpl:
        units.append(i + 1); i += 13
    else:
        i += 1
print('UNITS', len(units), 'COVER', len(units)*13, 'LEFT', len(ENTRIES)-len(units)*13)
print('UNIT_FIRST_IDX', units[:12], '...', units[-3:])
print('UNIT_FIRST_ADDR', [hex(ENTRIES[u-1]) for u in units[:6]])

def writes(ins):
    out = []
    x87st = ins.mnemonic.split()[0] in ('fst','fstp','fist','fistp','fbstp','fisttp')
    for k, o in enumerate(ins.operands):
        if o.type == 3 and o.mem.base == 0 and o.mem.index == 0:
            d = o.mem.disp & 0xffffffff
            if DATA_LO <= d < DATA_HI and (x87st and k == 0 or (k == 0 and (o.access & 2))):
                out.append(d)
    return out

unitslots = []
for u in units:
    sl = []
    for idx in range(u, u+13):
        for ins in func_insns(ENTRIES[idx-1]):
            sl += writes(ins)
    unitslots.append((u, sl))
print('SLOTCOUNT_HIST', dict(collections.Counter(len(s) for _, s in unitslots)))
print('DISTINCT_UNIT_SLOTS', len({x for _, s in unitslots for x in s}))
alls = {x for _, s in unitslots for x in s}
print('SLOT_MIN', hex(min(alls)), 'SLOT_MAX', hex(max(alls)))
print('SAMPLE_UNIT1_SLOTS', [hex(x) for x in unitslots[0][1]])

# --- chunked resumable detail scan of .text ---
def scan(targets, chunk=0x10000):
    hits = []
    start = TEXT_VA
    end = TEXT_VA + len(TEXT)
    while start < end:
        off = start - IB - ts.VirtualAddress
        blob = TEXT[off: off + chunk]
        if not blob:
            break
        last = None
        for ins in mdd.disasm(blob, start):
            last = ins
            a = ins.address
            for o in ins.operands:
                if o.type == X86_OP_IMM:
                    v = o.imm & 0xffffffff
                    if v in targets:
                        hits.append((a, 'lea' if ins.mnemonic == 'lea' else 'imm32', v, ins.mnemonic, ins.op_str))
                elif o.type == X86_OP_MEM and o.mem.base == 0 and o.mem.index == 0:
                    d = o.mem.disp & 0xffffffff
                    if d in targets:
                        hits.append((a, 'mem', d, ins.mnemonic, ins.op_str))
        nxt = (last.address + last.size) if last else start + chunk
        if nxt <= start:
            nxt = start + 1
        start = nxt
    return hits

hits = scan(alls)
ded = {(a, k): (v, mn, o) for a, k, v, mn, o in hits}
print('HITS_RAW', len(hits), 'DEDUP', len(ded))
print('SITE_KIND', dict(collections.Counter(k for _, k in ded)))
touched = {v for v, _, _ in ded.values()}
print('SLOTS_TOUCHED', len(touched), 'of', len(alls))
for (a, k), (v, mn, o) in sorted(ded.items())[:20]:
    print('  SITE', hex(a), k, hex(v), mn, o)
with open(BASE + '/_r271/m2_hits.tsv', 'w') as f:
    for (a, k), (v, mn, o) in sorted(ded.items()):
        f.write('%x\t%s\t%x\t%s\t%s\n' % (a, k, v, mn, o))
with open(BASE + '/_r271/m2_units.tsv', 'w') as f:
    for u, sl in unitslots:
        f.write('%d\t%x\t%d\t%s\n' % (u, ENTRIES[u-1], len(sl), ','.join(hex(x) for x in sl)))
print('WROTE m2_hits.tsv', len(ded), 'm2_units.tsv', len(unitslots))
