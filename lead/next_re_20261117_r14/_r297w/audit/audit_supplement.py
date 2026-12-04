#!/usr/bin/env python3
# R297W audit supplement: structural probes used for C4/C7/C8/C9/C10/C12 + integrity.
# Read-only. Manual PE section mapping, streaming TSV.
import hashlib, json, struct

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = ROOT + '/_r281_lead/insn.tsv'
PE = ROOT + '/ra2bench/gamemd.exe'
SYM = ROOT + '/out/reverse/symbols.json'
R297 = ROOT + '/lead/next_re_20261117_r14/_r297w'

blob = open(PE, 'rb').read()
e = struct.unpack_from('<I', blob, 0x3C)[0]
nfh = e + 4
nsec = struct.unpack_from('<H', blob, nfh + 2)[0]
soh = struct.unpack_from('<H', blob, nfh + 16)[0]
opt = nfh + 20
IB = struct.unpack_from('<I', blob, opt + 28)[0]
sh = opt + soh
secs = []
for i in range(nsec):
    b = sh + 40 * i
    nm = blob[b:b + 8].rstrip(b'\0').decode('ascii', 'replace')
    vs, va, rs, rp = struct.unpack_from('<IIII', blob, b + 8)
    secs.append((nm, va, vs, rs, rp))

def off(va):
    rva = va - IB
    for nm, va0, vs, rs, rp in secs:
        if va0 <= rva < va0 + max(vs, rs):
            return rp + rva - va0
    return None

def dump(va, n):
    o = off(va)
    return blob[o:o + n] if o is not None else b''

def dw(va):
    o = off(va)
    return struct.unpack_from('<I', blob, o)[0] if o is not None else None

print('== S1. known-set bodies (vptr immed at C706 +2) ==')
for a in (0x49EE10, 0x49EFA0, 0x49EFF0, 0x49F040):
    print('0x%08x bytes=%s' % (a, dump(a, 20).hex()))

print()
print('== S2. COL extent, PAD 0x7FF628 (canonical 20-byte layout) ==')
b = dump(0x7FF628, 20)
sig, ofs, cd, ptd, pchd = struct.unpack('<5I', b)
print('bytes=%s' % b.hex())
print('signature=%d offset=%d cdOffset=%d pTypeDescriptor=0x%08x pClassHierarchy=0x%08x' % (sig, ofs, cd, ptd, pchd))
print('COL ends at 0x%08x ; cardB scanned offsets +4..+28 ending at 0x%08x' % (0x7FF628 + 20, 0x7FF628 + 28))
print('raw 0x7FF628..0x7FF660 = %s' % dump(0x7FF628, 0x38).hex())
print('dword@0x7FF640 (cardB "td +24") = 0x%08x  <- outside COL' % dw(0x7FF640))
print('dword@0x7FF63C = 0x%08x' % dw(0x7FF63C))
print()
b = dump(0x7FF5F8, 20)
sig, ofs, cd, ptd, pchd = struct.unpack('<5I', b)
print('COL 0x7FF5F8 bytes=%s pTD=0x%08x pCHD=0x%08x ends=0x%08x' % (b.hex(), ptd, pchd, 0x7FF5F8 + 20))

print()
print('== S3. ClassHierarchy / base class arrays ==')
for name, chd in (('PAD(0x7FF628)', 0x7FF618), ('PADptr(0x7FF5F8)', 0x7FF5E8)):
    d = struct.unpack('<4I', dump(chd, 16))
    print('%s CHD 0x%08x sig=%d attr=0x%x nBase=%d pBaseArray=0x%08x' % (name, chd, d[0], d[1], d[2], d[3]))
    if d[3]:
        n = d[2] or 1
        arr = struct.unpack('<%dI' % n, dump(d[3], 4 * n))
        for ent in arr:
            print('   entry 0x%08x bytes=%s' % (ent, dump(ent, 16).hex()))

print()
print('== S4. vtable extents (PE) ==')
for vt in (0x7E5C24, 0x7E5C04):
    d = struct.unpack('<9I', dump(vt - 4, 36))
    print('0x%08x [-1..7+1]=%s' % (vt, ['0x%08x' % x for x in d]))
print('0x7E5C08 lies at 0x7E5C04+4 = slot1 of vtable 0x7E5C04 = 0x%08x' % dw(0x7E5C08))

print()
print('== S5. symbols.json exact records ==')
sym = json.load(open(SYM, encoding='utf-8'))
cls = sym['classes']
print('classes=%d diagnostics.type_info_vftable_va=%s' % (len(cls), sym['diagnostics'].get('type_info_vftable_va')))
for n in ('?$VectorClass@PAD', '?$VectorClass@PAV?$DynamicVectorClass@PAD@@', '?$VectorClass@H'):
    print('%s -> %s' % (n, json.dumps(cls.get(n), ensure_ascii=False)[:420]))
for k in ('vtable_va', 'col_va', 'type_descriptor_va'):
    m = {}
    for n, r in cls.items():
        v = r.get(k)
        if v:
            m.setdefault(str(v).upper(), []).append(n)
    print('%s: 7E5C24->%s 7E5C04->%s 7FF628->%s 7FF5F8->%s 7FF000->%s'
          % (k, m.get('007E5C24'), m.get('007E5C04'), m.get('007FF628'), m.get('007FF5F8'), m.get('007FF000')))

print()
print('== S6. TSV frame structure / cleanup window sensitivity ==')
frame = []
with open(TSV, encoding='utf-8', errors='replace') as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        if a > 0x49E500:
            break
        if 0x49DB00 <= a <= 0x49E3A9:
            frame.append((a, p[2], p[3]))
fa = [r[0] for r in frame]
fd = {r[0]: r for r in frame}
kinds = {0x431b80: 'c3', 0x43ae50: 'c3', 0x4739f0: 'c2', 0x4741f0: 'c2', 0x49ecd0: 'c2', 0x49f090: 'c2',
         0x526960: 'c2', 0x526cc0: 'c2', 0x5276d0: 'c2', 0x528a10: 'c2', 0x734e60: 'c2', 0x7b4620: 'c3',
         0x7b48d0: 'c2', 0x7c8e17: 'c3', 0x7c8ef4: 'c3', 0x7c9cc2: 'c3', 0x7ca489: 'c3'}
ncalls = len([r for r in frame if r[1] == 'call'])
print('frame_rows=%d call_rows=%d direct=%d indirect=%d'
      % (len(frame), ncalls,
         len([r for r in frame if r[1] == 'call' and r[2].startswith('0x')]),
         len([r for r in frame if r[1] == 'call' and not r[2].startswith('0x')])))
print('frame first=%s' % (frame[0],))
print('frame last=%s' % (frame[-1],))
print('rows after frame end (next function prologue): %s' % [(hex(r[0]), r[1], r[2]) for r in frame if r[0] > 0x49E3A9][:6])
for win in (3, 8, 16):
    tot = 0
    byk = {'c2': 0, 'c3': 0}
    for r in frame:
        if r[1] != 'call' or not r[2].startswith('0x'):
            continue
        i = fa.index(r[0])
        for x in fa[i + 1:i + 1 + win]:
            m, o = fd[x][1], fd[x][2]
            s = o.strip().lower()
            if m in ('add', 'lea') and s.startswith('esp'):
                tot += 1
                byk[kinds[int(r[2], 16)]] += 1
                break
    print('cleanup window=%2d sites=%2d by_kind=%s' % (win, tot, byk))

print()
print('== S7. integrity of card-declared hashes ==')
for rel in ('cardA/evidence.py', 'cardA/result.txt', 'cardA/SUMMARY_A.md',
            'cardB/evidence.py', 'cardB/result.txt', 'cardB/SUMMARY_B.md'):
    p = R297 + '/' + rel
    d = open(p, 'rb').read()
    print('%-22s %s' % (rel, hashlib.sha256(d).hexdigest()))
r = open(R297 + '/cardB/result.txt', 'rb').read()
lines = r.split(b'\n')
print('cardB declared body sha256=%s' % lines[-3].decode().split('=')[1].strip())
print('cardB recomputed body sha256=%s' % hashlib.sha256(b'\n'.join(lines[:-3]) + b'\n').hexdigest())
sa = open(R297 + '/cardA/SUMMARY_A.md', encoding='utf-8').read()
for k in ('4d98a771c91f59eb76cb2c69303144638c037b7edc60e2eaaeb131e56bee9cb9',
          '130e8be15e230f4afe4ffddc2ff1907cd172ffe4b54640b5effc6e0c41cdbf82',
          '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
          '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'):
    print('SUMMARY_A contains %s... = %s' % (k[:16], k in sa))
