#!/usr/bin/env python3
# R271 main-session independent recompute (rule D baseline for card A).
# 1) rebuild 252 units + their 18 slots; 2) resumable disasm_lite .text scan for
# imm32/lea references to those slots; 3) controls.
import struct, hashlib, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_INVALID

BASE = '/home/t628/projects/ra2-campaign-forge'
SAMPLE = BASE + '/ra2bench/gamemd.exe'
IB, TABLE_VA, TABLE_END = 0x400000, 0x812000, 0x815da0
TEXT_VA, TEXT_END = 0x401000, 0x7e1000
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

def va2text(va):
    o = va - IB - ts.VirtualAddress
    return TEXT[o:] if 0 <= o < len(TEXT) else b''

n = (TABLE_END - TABLE_VA) // 4 + 1
TAB = list(struct.unpack_from('<%dI' % n, DATA, TABLE_VA - IB - ds.VirtualAddress))
assert TAB[0] == 0 and len(TAB) == 3945, TAB[0]
ENTRIES = TAB[1:]
assert all(ENTRIES[i] < ENTRIES[i+1] for i in range(len(ENTRIES)-1))
print('ENTRIES', len(ENTRIES), hex(ENTRIES[0]), hex(ENTRIES[-1]))

mdl = Cs(CS_ARCH_X86, CS_MODE_32)      # lite: no detail
mdd = Cs(CS_ARCH_X86, CS_MODE_32); mdd.detail = True

def func_insns(entry, maxb=0x4000):
    code = va2text(entry)[:maxb]
    out = []
    for i in mdd.disasm(code, entry):
        out.append(i)
        if i.mnemonic == 'ret' or i.mnemonic.startswith('ret'):
            break
        if len(out) > 900:
            break
    return out

def norm(ins):
    ops = []
    for o in ins.operands:
        if o.type == 1:  # REG
            ops.append(ins.reg_name(o.reg))
        elif o.type == 2:  # IMM
            v = o.imm & 0xffffffff
            ops.append('D' if DATA_LO <= v < DATA_HI else hex(v))
        elif o.type == 3:  # MEM
            m = o.mem
            if m.base == 0 and m.index == 0:
                d = m.disp & 0xffffffff
                ops.append('D' if DATA_LO <= d < DATA_HI else 'M%s' % hex(d))
            else:
                ops.append('M[%s+%s*%d+%s]' % (ins.reg_name(m.base) if m.base else '-',
                                               ins.reg_name(m.index) if m.index else '-',
                                               m.scale, hex(m.disp)))
        else:
            ops.append('?')
    return ins.mnemonic + ' ' + '|'.join(ops)

sigs = [norm(i) for e in ENTRIES for i in func_insns(e)]  # not used directly
# per-entry signature tuple
per = []
for e in ENTRIES:
    per.append(tuple(norm(i) for i in func_insns(e)))
print('PER_LEN_SAMPLE', [len(p) for p in per[:15]])

# template = most common 13-length window; find all maximal runs of length>=13 whose
# 13-window patterns match a single shared template.
from collections import Counter
cand = Counter()
for i in range(len(per) - 12):
    w = tuple(per[i + k] for k in range(13))
    cand[w] += 1
tmpl, tcnt = cand.most_common(1)[0]
print('TEMPLATE_COUNT', tcnt, 'len', len(tmpl))
# greedy maximal runs
units, i = [], 0
while i <= len(per) - 13:
    if tuple(per[i+k] for k in range(13)) == tmpl:
        j = i
        while j + 13 <= len(per) and tuple(per[j+k] for k in range(13)) == tmpl:
            j += 1
        units.append((i + 1, j - 1 + 1))  # 1-based idx first..last (inclusive), len j-i
        i = j
    else:
        i += 1
print('UNITS', len(units), 'COVER', sum(b - a + 1 for a, b in units))
print('LEFT', len(ENTRIES) - sum(b - a + 1 for a, b in units))

def writes(ins):
    out = []
    mn = ins.mnemonic
    x87st = mn.split()[0] in ('fst', 'fstp', 'fist', 'fistp', 'fbstp', 'fisttp')
    for k, o in enumerate(ins.operands):
        if o.type == 3 and o.mem.base == 0 and o.mem.index == 0:
            d = o.mem.disp & 0xffffffff
            if DATA_LO <= d < DATA_HI:
                if x87st and k == 0:
                    out.append((d, o.size))
                elif k == 0 and (o.access & 2):
                    out.append((d, o.size))
    return out

unitslots = []
for (a, b) in units:
    sl = []
    for idx in range(a, b + 1):
        for ins in func_insns(ENTRIES[idx - 1]):
            for d, sz in writes(ins):
                sl.append(d)
    unitslots.append((a, b, sl))
sizes = Counter(len(s) for _, _, s in unitslots)
print('SLOTCOUNT_HIST', dict(sizes))
alls = set()
for _, _, sl in unitslots:
    alls |= set(sl)
print('DISTINCT_UNIT_SLOTS', len(alls), 'MIN', hex(min(alls)), 'MAX', hex(max(alls)))

# --- resumable full .text disasm_lite scan ---
def scan(targets, chunk=0x10000):
    hits = []
    tset = targets
    va = TEXT_VA
    end = TEXT_VA + len(TEXT)
    while va < end:
        blob = TEXT[va - IB - ts.VirtualAddress: va - IB - ts.VirtualAddress + chunk]
        addr = va
        for ins in mdl.disasm(blob, addr):
            a = ins.address
            for o in ins.operands:
                if o.type == X86_OP_IMM:
                    v = o.imm & 0xffffffff
                    if v in tset:
                        kind = 'lea' if ins.mnemonic == 'lea' else 'imm32'
                        hits.append((a, kind, v, ins.mnemonic, ins.op_str))
                elif o.type == X86_OP_MEM and o.mem.base == 0 and o.mem.index == 0:
                    d = o.mem.disp & 0xffffffff
                    if d in tset:
                        hits.append((a, 'mem', d, ins.mnemonic, ins.op_str))
        va += chunk
    return hits

hits = scan(alls)
uniq = {}
for a, k, v, mn, os_ in hits:
    uniq[(a, k)] = (v, mn, os_)
print('HITS_RAW', len(hits), 'HITS_DEDUP', len(uniq))
touched = set(h[1] for h in uniq.values())
print('SLOTS_TOUCHED', len(touched), 'of', len(alls))
import collections
print('SITE_KIND', dict(collections.Counter(h[1] for h in uniq.values())))
sample = sorted(uniq.items(), key=lambda kv: kv[0][0])[:15]
for (a, k), (v, mn, os_) in sample:
    print('  SITE', hex(a), k, hex(v), mn, os_)
with open(BASE + '/_r271/m1_hits.txt', 'w') as f:
    for (a, k), (v, mn, os_) in sorted(uniq.items()):
        f.write('%x\t%s\t%x\t%s\t%s\n' % (a, k, v, mn, os_))
print('WROTE _r271/m1_hits.txt', len(uniq))
