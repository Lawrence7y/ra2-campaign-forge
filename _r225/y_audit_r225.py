#!/usr/bin/env python3
# R225-AUDIT v2 read-only recheck: obj+0x77c/0x780 slot pair + 0x108/0xea bitfields
# Streaming resync linear sweep over .text in 64KB chunks; no detail=True anywhere.
import hashlib, re, struct, sys
from collections import deque
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

PATH = 'ra2bench/gamemd.exe'
EXP  = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
raw  = open(PATH, 'rb').read()
sha  = hashlib.sha256(raw).hexdigest()
OUT  = []
def P(s=''): OUT.append(s)

P('=== 0. self-check ===')
P('sha256=%s  (%s)' % (sha, 'MATCH' if sha == EXP else 'MISMATCH'))
if sha != EXP:
    print('\n'.join(OUT)); sys.exit(1)

pe = pefile.PE(PATH, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
SEC = []
for s in pe.sections:
    nm = s.Name.rstrip(b'\0').decode(errors='replace')
    SEC.append((nm, IB + s.VirtualAddress, s.PointerToRawData, s.SizeOfRawData))
P('ImageBase=0x%08x' % IB)
P('sections (name, VA, fileoff, rawsize):')
for t in SEC: P('  %-8s VA=0x%08x off=0x%06x raw=0x%06x' % t)

TXT_VA, TXT_OFF, TXT_SZ = 0x401000, 0x1000, 0x3e0000
tx = raw[TXT_OFF:TXT_OFF+TXT_SZ]
P('.text slice = %d bytes (expect %d)' % (len(tx), TXT_SZ))

md = Cs(CS_ARCH_X86, CS_MODE_32)
def sp(s): return s.replace(' ', '')

R77C = re.compile(r'\+0x77c(?![\da-f])')
R780 = re.compile(r'\+0x780(?![\da-f])')
R108 = re.compile(r'\+0x108(?![\da-f])')
REA  = re.compile(r'\+0xea(?![\da-f])')

WATCH = [(0x7be600, 0x7be900), (0x7c2ee0, 0x7c2f40),
         (0x7c2ff0, 0x7c3040), (0x7c37a0, 0x7c37f0)]
def watched(a): return any(lo <= a < hi for lo, hi in WATCH)

w77c, w780, cind = [], [], []
ref108, refea = [], []
watch = {}
ninstr = nresync = 0
CH = 0x10000
coverage = []
for base in range(0, len(tx), CH):
    chunk = tx[base:base+CH]
    cbase = TXT_VA + base
    end = cbase + len(chunk)
    buf = deque(maxlen=24)
    cap = None; caprem = 0
    a = cbase
    while a < end:
        rel = a - cbase
        got = False
        for (addr, size, mnem, ops) in md.disasm_lite(chunk[rel:], a):
            got = True
            ninstr += 1
            o = sp(ops); e = (addr, size, mnem, o)
            if watched(addr): watch[addr] = e
            hit = False
            if R77C.search(o) or R780.search(o):
                tag = '77c' if R77C.search(o) else '780'
                rec = {'at': addr, 'sz': size, 'mn': mnem, 'op': o,
                       'prev': list(buf)[-5:], 'tag': tag,
                       'write': '[' in o.split(',')[0],
                       'val': o.split(',', 1)[1] if ',' in o else ''}
                if mnem in ('call', 'jmp'):
                    cind.append(rec); hit = True
                elif rec['write']:
                    (w77c if tag == '77c' else w780).append(rec); hit = True
            if R108.search(o) or REA.search(o):
                cap = {'at': addr, 'sz': size, 'mn': mnem, 'op': o,
                       'prev': list(buf)[-8:], 'after': []}
                (ref108 if R108.search(o) else refea).append(cap)
                caprem = 9; hit = True
            if not hit and cap is not None:
                cap['after'].append(e); caprem -= 1
                if caprem <= 0: cap = None
            buf.append(e)
            a = addr + size
        if not got or a < end:
            if a < end:
                nresync += 1
                a += 1
    errs = chunk.count(0xCC)
    coverage.append((cbase, end, errs))

P('')
P('=== 1. streaming census (resync sweep) ===')
P('instructions decoded in .text = %d ; 64KB chunks = %d ; resync skips = %d'
  % (ninstr, len(coverage), nresync))

def fmt(rec): return '  0x%08x %-6s %s' % (rec['at'], rec['mn'], rec['op'])

P('')
P('=== A1/A2: writes into obj+0x77c and obj+0x780 ===')
P('--- +0x77c write sites: %d ---' % len(w77c))
for r in sorted(w77c, key=lambda x: x['at']):
    P(fmt(r) + '   src=%s' % r['val'])
P('--- +0x780 write sites: %d ---' % len(w780))
for r in sorted(w780, key=lambda x: x['at']):
    P(fmt(r) + '   src=%s' % r['val'])

P('')
P('=== A3: indirect call/jmp through the slots: %d ===' % len(cind))
for r in sorted(cind, key=lambda x: x['at']):
    P(fmt(r))
    for q in r['prev']: P('        prev 0x%08x %-6s %s' % (q[0], q[2], q[3]))

P('')
P('=== 2. selector function 0x7be600-0x7be900, full linear dump ===')
prev_end = None
for a in sorted(watch):
    if not (0x7be600 <= a < 0x7be900): continue
    sz, mn, o = watch[a][0], watch[a][2], watch[a][3]
    gap = '' if prev_end is None or a == prev_end else '   <gap %d B>' % (a - prev_end)
    P('  0x%08x %-7s %s%s' % (a, mn, o, gap))
    prev_end = a + sz

P('')
P('=== 3. indirect-call sites context ===')
for lo, hi in [(0x7c2ee0, 0x7c2f40), (0x7c2ff0, 0x7c3040), (0x7c37a0, 0x7c37f0)]:
    P(' -- window 0x%08x-0x%08x' % (lo, hi))
    prev_end = None
    for a in sorted(watch):
        if not (lo <= a < hi): continue
        sz, mn, o = watch[a][0], watch[a][2], watch[a][3]
        gap = '' if prev_end is None or a == prev_end else '   <gap %d B>' % (a - prev_end)
        P('  0x%08x %-7s %s%s' % (a, mn, o, gap))
        prev_end = a + sz

P('')
P('=== 4. C1: pure-byte rel32 scan of whole .text (e8 / e9 / 0f8x) ===')
TARGETS = [0x7bea40, 0x7bf140, 0x7bf0b0, 0x7bf190, 0x7bf230]
hits = {t: [] for t in TARGETS}
ne8 = ne9 = n0f8 = 0
n = len(tx)
for i in range(n):
    b = tx[i]
    if b == 0xe8 or b == 0xe9:
        if i + 5 > n: continue
        rel = struct.unpack_from('<i', tx, i+4)[0]
        src = TXT_VA + i
        dst = src + 5 + rel
        if b == 0xe8: ne8 += 1
        else: ne9 += 1
        if dst in hits: hits[dst].append((src, 'e8' if b == 0xe8 else 'e9'))
    elif b == 0x0f and i + 6 <= n and 0x80 <= tx[i+1] <= 0x8f:
        rel = struct.unpack_from('<i', tx, i+2)[0]
        src = TXT_VA + i
        dst = src + 6 + rel
        n0f8 += 1
        if dst in hits: hits[dst].append((src, '0f%02x' % tx[i+1]))
P('branch bytes scanned: e8=%d e9=%d 0f8x=%d (total rel32 sites=%d)' % (ne8, ne9, n0f8, ne8+ne9+n0f8))
for t in TARGETS:
    P('  0x%08x -> rel32 hits = %d  %s' % (t, len(hits[t]), hits[t] if hits[t] else ''))
# also: any rel32 branch landing ANYWHERE in 0x7be6d0..0x7be720 (sanity that region isn't entered)
wide = [(src, k) for t in TARGETS for (src, k) in hits[t]]
P('  all-target hit sources: %s' % (wide if wide else 'NONE'))

P('')
P('=== 5. C2: 4-byte LE dword occurrences in every section ===')
for t in TARGETS:
    pat = struct.pack('<I', t); tot = 0
    for (nm, va, off, sz) in SEC:
        blob = raw[off:off+sz]; p = 0
        while True:
            j = blob.find(pat, p)
            if j < 0: break
            tot += 1
            P('  0x%08x len4 @ %-7s fileoff=0x%06x VA=0x%08x' % (t, nm, off+j, va+j))
            p = j + 1
    P('  0x%08x TOTAL occurrences across 5 sections = %d' % (t, tot))

P('')
P('=== 6. D1/D3: body shape, first ret ===')
def dump(va, maxb=200):
    res = []; cur = va
    while cur - va < maxb:
        off = TXT_OFF + (cur - TXT_VA)
        ins = list(md.disasm(raw[off:off+16], cur, count=1))
        if not ins:
            res.append((cur, 'DB', 1, '%02x' % raw[off])); cur += 1; continue
        i0 = ins[0]
        res.append((cur, i0.mnemonic, i0.size, sp(i0.op_str)))
        cur += i0.size
        if i0.mnemonic.startswith('ret'): break
    return res, cur - va
for va in TARGETS:
    res, length = dump(va)
    rets = [r for r in res if r[1].startswith('ret')]
    P(' -- 0x%08x insns=%d first_ret=0x%08x len_to_ret_end=%d'
      % (va, len(res), rets[0][0] if rets else -1, (rets[0][0] + rets[0][2] - va) if rets else -1))
    for r in res[:10]: P('      0x%08x %-7s %s' % (r[0], r[1], str(r[3])))
    if len(res) > 10: P('      ... (+%d more)' % (len(res) - 10))

P('')
P('=== 7. D2: bytewise diff 0x7bf0b0 vs 0x7bf190 ===')
a_off = TXT_OFF + (0x7bf0b0 - TXT_VA); b_off = TXT_OFF + (0x7bf190 - TXT_VA)
first = next((k for k in range(200) if raw[a_off+k] != raw[b_off+k]), None)
P('  first differing offset = 0x%x (%d)' % (first if first is not None else -1, first if first is not None else -1))
if first is not None:
    P('  0x7bf0b0+0x%x=0x%02x   0x7bf190+0x%x=0x%02x'
      % (first, raw[a_off+first], first, raw[b_off+first]))
    P('  A 0x7bf0b0 bytes: %s' % raw[a_off:a_off+32].hex(' '))
    P('  B 0x7bf190 bytes: %s' % raw[b_off:b_off+32].hex(' '))
    P('  A tail from diff:')
    for r in dump(0x7bf0b0)[0]:
        if r[0] >= 0x7bf0b0 + first - 10: P('      0x%08x %-7s %s' % (r[0], r[1], str(r[3])))
    P('  B tail from diff:')
    for r in dump(0x7bf190)[0]:
        if r[0] >= 0x7bf190 + first - 10: P('      0x%08x %-7s %s' % (r[0], r[1], str(r[3])))

P('')
P('=== 8. E1: [+0x108] references, count=%d ===' % len(ref108))
for r in sorted(ref108, key=lambda x: x['at']):
    P('  *0x%08x %-6s %s  %s' % (r['at'], r['mn'], r['op'],
      '' if 0x7bd000 <= r['at'] < 0x7c4000 else '<<OUTSIDE 0x7bd000-0x7c4000'))
    for q in r['after']: P('        next 0x%08x %-6s %s' % (q[0], q[2], q[3]))

P('')
P('=== 9. E2: [+0xea] references, count=%d ===' % len(refea))
for r in sorted(refea, key=lambda x: x['at']):
    bits = [(hex(q[0]), q[2], q[3]) for q in r['after'] if q[2] in ('test', 'and', 'cmp')]
    P('  *0x%08x %-6s %s   bitop-after=%s' % (r['at'], r['mn'], r['op'], bits))
    for q in r['after']: P('        next 0x%08x %-6s %s' % (q[0], q[2], q[3]))

print('\n'.join(OUT))
