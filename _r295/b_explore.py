"""R295-B exploration: all-in-one reconnaissance for pointer 0xa8b230."""
import sys, os, re, collections, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib295 import Corpus, hx
from str295 import Va

C = Corpus()
V = Va()
PTR = 0xa8b230
PTR2 = 0xa8b238
rx230 = re.compile(r'0xa8b230\b', re.I)
rx238 = re.compile(r'0xa8b238\b', re.I)

print('== corpus size ==', C.N)

# ---- all references to a8b230 ----
refs230 = [(a, bs, mn, op) for (a, bs, mn, op) in C.ins if rx230.search(op)]
refa230 = set(r[0] for r in refs230)
print('\n== a8b230 refs total ==', len(refs230), 'unique addrs', len(refa230))
mnc = collections.Counter(r[2] for r in refs230)
print('mnemonic histogram:', mnc.most_common())
# writes: destination operand contains [0xa8b230]
writes = [r for r in refs230 if re.search(r'\[0xa8b230\]', r[3], re.I) and
          (r[2].startswith('mov') and r[3].lower().split(',')[0].strip() == 'dword ptr [0xa8b230]')]
print('writes (mov to [0xa8b230]):', len(writes))
for r in writes:
    print('  %x\t%s\t%s\t%s' % r)

# push-immediate form: address as value (push 0xa8b230)
pushimm = [r for r in refs230 if r[2] == 'push' and rx230.search(r[3])]
print('push-immediate refs:', len(pushimm), pushimm[:10])

# all operand-shape histogram for reads
reads = [r for r in refs230 if r not in writes]
shapes = collections.Counter()
for a, bs, mn, op in reads:
    # normalize: replace the address token with PTR
    s = re.sub(r'0xa8b230', 'PTR', op, flags=re.I)
    shapes[(mn, s)] += 1
print('\n== read operand shapes top 30 ==')
for (mn, s), n in shapes.most_common(30):
    print('  %5d  %-8s %s' % (n, mn, s))

# ---- a8b238 refs and intersection ----
refs238 = [(a, bs, mn, op) for (a, bs, mn, op) in C.ins if rx238.search(op)]
refa238 = set(r[0] for r in refs238)
print('\n== a8b238 refs total ==', len(refs238), 'unique', len(refa238))
print('intersection of addr sets:', sorted(refa230 & refa238))

# ---- function boundaries around write hosts ----
for target in (0x52ba94, 0x52bab6, 0x6beb7d):
    s = C.fstart(target)
    e = C.fend(s) if s else None
    print('\n== host of %x: start=%s end=%s' % (target, hx(s) if s else None, hx(e) if e else None))
    if s:
        body = C.body(s, e)
        print('   insn count=%d' % len(body))
        for a, bs, mn, op in body[:12]:
            print('   %x\t%s\t%s\t%s' % (a, bs, mn, op))
        print('   ...')
        for a, bs, mn, op in body[-6:]:
            print('   %x\t%s\t%s\t%s' % (a, bs, mn, op))

# ---- 0x6832c0 body ----
s = 0x6832c0
e = C.fend(s)
body = C.body(s, e)
print('\n== 0x6832c0 body: start=%x end=%x insns=%d' % (s, e, len(body)))
for a, bs, mn, op in body[:20]:
    print('  %x\t%s\t%s\t%s' % (a, bs, mn, op))
print('  ... tail:')
for a, bs, mn, op in body[-10:]:
    print('  %x\t%s\t%s\t%s' % (a, bs, mn, op))
callers = C.callers(0x6832c0)
print('  direct callers count=%d' % len(callers), 'sample=', [hx(x) for x in callers[:10]])

# ---- vtable at 0x7e4df8 ----
print('\n== vtable bytes at 0x7e4df8 ==')
b = V.read(0x7e4df8, 20 * 4)
if b:
    slots = struct.unpack('<20I', b)
    for i, v in enumerate(slots):
        at = C.at(v)
        mark = ('INSN:' + at[2] + ' ' + at[3]) if at else 'NO-INSN'
        print('  slot[%2d] +0x%03x = 0x%08x  %s' % (i, i * 4, v, mark))
    col = slots[-1] if len(slots) > 19 else None
    print('  COL candidate (slot[19]) =', hx(col) if col else None)
else:
    print('  READ FAILED')

# RTTI chain: -1 slot is at 0x7e4df4
b2 = V.read(0x7e4df4, 4)
if b2:
    col = struct.unpack('<I', b2)[0]
    print('  COL from -1 slot 0x7e4df4 = 0x%x' % col)
    cb = V.read(col, 16)
    if cb:
        cslots = struct.unpack('<4I', cb)
        for i, v in enumerate(cslots):
            print('    COL[%d] = 0x%x' % (i, v))
        td = cslots[3]
        tdb = V.read(td, 32)
        if tdb:
            print('    TD raw bytes:', tdb.hex())
            vals = struct.unpack('<8I', tdb)
            for i, v in enumerate(vals):
                print('      TD[%d] = 0x%x' % (i, v))
            for i, v in enumerate(vals):
                s = V.cstr(v) if 0x400000 < v < 0xb80000 else None
                if s and len(s) > 2:
                    print('      TD[%d] -> cstr %r' % (i, s[:80]))

# ---- sample read follow-up patterns ----
print('\n== read follow-up sample (first 40 reads) ==')
for a, bs, mn, op in reads[:40]:
    i = C.idx(a)
    dst = None
    m = re.match(r'^\s*(\w+)\s*,\s*dword ptr \[0xa8b230\]', op, re.I)
    if m:
        dst = m.group(1)
    seq = []
    for j in range(i + 1, min(i + 6, C.N)):
        aa, bbs, mmn, oop = C.ins[j]
        seq.append('%x:%s %s' % (aa, mmn, oop))
        if mmn in ('ret',) or mmn.startswith('ret'):
            break
    print('  %x [%s] dst=%s :: %s' % (a, mn, dst, ' | '.join(seq[:4])))
