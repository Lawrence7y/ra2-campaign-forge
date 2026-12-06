"""R294-A step1..4: one-pass static evidence gatherer (read-only)."""
import sys, re, struct, os
sys.path.insert(0, '_r293')
import lib293 as L

c = L.Corpus()
S = L.Strings()
OUT = '_r294/'
os.makedirs(OUT, exist_ok=True)

def w(name, lines):
    with open(OUT + name, 'w') as f:
        for ln in lines:
            f.write(str(ln) + '\n')
    print('WROTE %s  lines=%d' % (name, len(lines)))

def lit_of(op):
    m = re.match(r'^0x([0-9a-f]+)$', op)
    if not m: return None
    va = int(m.group(1), 16)
    t = S.cstr(va)
    return (va, t) if t else None

def lits_of(entry):
    b = L.fbody_tbl(c, entry, S)
    out = []
    for a, bs, mn, op in b:
        if mn == 'push':
            r = lit_of(op)
            if r: out.append((a, r[0], r[1]))
    return b, out

def off2va(o):
    for s in S.secs:
        if s['raw'] <= o < s['raw'] + s['rs']:
            return s['va'] + (o - s['raw']), s['name']
    return None, None

# ================= Step 1: slot0 + host bodies =================
body0 = L.fbody_tbl(c, 0x55A0D0, S)
bodyh = L.fbody_tbl(c, 0x55DACB, S)
s1 = []
s1.append('=== SLOT0 0x55A0D0 fbody_tbl n=%d ===' % len(body0))
for a, bs, mn, op in body0: s1.append('%08x\t%s\t%s' % (a, mn, op))
s1.append('')
s1.append('=== HOST 0x55DACB fbody_tbl n=%d first=%x last=%x callers=%s ==='
          % (len(bodyh), bodyh[0][0], bodyh[-1][0], c.callers(0x55DACB)))
for a, bs, mn, op in bodyh: s1.append('%08x\t%s\t%s' % (a, mn, op))

def analyse(body, label):
    r = []
    reads = [(a, mn, op) for a, bs, mn, op in body if '0xa8b238' in op]
    cmps = [(a, op) for a, bs, mn, op in body if mn.startswith('cmp') and '0xa8b238' in op]
    jccs = [(a, mn, op) for a, bs, mn, op in body if mn.startswith('j')]
    pushes = []
    for a, bs, mn, op in body:
        if mn == 'push':
            z = lit_of(op)
            if z: pushes.append((a, z[0], z[1]))
    r.append('--- %s: a8b238 refs=%d cmps=%d jcc=%d push_literals=%d ---'
             % (label, len(reads), len(cmps), len(jccs), len(pushes)))
    for a, mn, op in reads: r.append('  READ %08x %s %s' % (a, mn, op))
    for a, op in cmps: r.append('  CMP  %08x %s' % (a, op))
    for a, mn, op in jccs: r.append('  JCC  %08x %s %s' % (a, mn, op))
    for a, va, t in pushes: r.append('  LIT  %08x %08x %r' % (a, va, t))
    return r

s1 += ['', '=== STEP1 ANALYSIS ===']
s1 += analyse(body0, 'SLOT0')
s1 += ['']
s1 += analyse(bodyh, 'HOST55DACB')
w('A_body.txt', s1)

# ================= Step 2: eight slots =================
slots = [0x55A0D0, 0x559D60, 0x559E40, 0x559EB0,
         0x559ED0, 0x55A050, 0x55A070, 0x55A090]
s2 = []
for i, e in enumerate(slots):
    b, ls = lits_of(e)
    s2.append('=== SLOT +0x%02x entry=%08x n=%d callers=%s ==='
              % (i * 4, e, len(b), c.callers(e)))
    for a, va, t in ls: s2.append('  LIT %08x -> %08x %r' % (a, va, t))
    nref = sum(1 for a, bs, mn, op in b if '0xa8b238' in op)
    s2.append('  a8b238_refs=%d' % nref)
    s2.append('')
w('a_slots.txt', s2)

# ================= Step 3: full-corpus cmp site scan =================
gA = {}   # imm -> [addr]
gB = {}   # imm -> [addr]
seq = c.ins
for i, (a, bs, mn, op) in enumerate(seq):
    if mn == 'cmp' and op.startswith('dword ptr [0xa8b238],'):
        rhs = op.split(',', 1)[1].strip()
        try: imm = int(rhs, 0)
        except ValueError: continue
        gA.setdefault(imm, []).append(a)
    if mn == 'mov' and '0xa8b238' in op and op.startswith('eax,'):
        if i + 1 < c.N:
            a2, bs2, mn2, op2 = seq[i + 1]
            if mn2 == 'cmp' and op2.startswith('eax,'):
                rhs = op2.split(',', 1)[1].strip()
                try: imm = int(rhs, 0)
                except ValueError: continue
                gB.setdefault(imm, []).append(a2)

s3 = []
s3.append('PATTERN A: cmp dword ptr [0xa8b238], IMM')
for imm in sorted(gA, key=lambda x: x):
    s3.append('  IMM=%s count=%d' % (imm, len(gA[imm])))
s3.append('PATTERN B: mov eax,[0xa8b238]; cmp eax,IMM')
for imm in sorted(gB, key=lambda x: x):
    s3.append('  IMM=%s count=%d' % (imm, len(gB[imm])))
s3.append('TOTAL A=%d B=%d' % (sum(len(v) for v in gA.values()),
                               sum(len(v) for v in gB.values())))
s3.append('')
for src, g in (('A', gA), ('B', gB)):
    for imm in sorted(g, key=lambda x: x):
        s3.append('=== GROUP %s IMM=%s sites=%d ===' % (src, imm, len(g[imm])))
        for a in g[imm][:3]:
            s = c.fstart(a)
            b, ls = lits_of(s)
            uniq = []
            seen = set()
            for a2, va, t in ls:
                if t not in seen:
                    seen.add(t); uniq.append((a2, va, t))
            s3.append('  SITE %08x host=%08x..%08x insns=%d'
                      % (a, s, b[-1][0] if b else s, len(b)))
            for a2, va, t in uniq[:12]:
                s3.append('     LIT %08x %08x %r' % (a2, va, t))
        s3.append('')
w('a_cmp_sites.txt', s3)

# ================= Step 4: pointer table search =================
s4 = []
s4.append('=== vtable 0x7ED2E4 first 12 dwords ===')
o, sec = off2va(0x7ED2E4)
s4.append('  vtable fileoff=%s section=%s' % (o, sec))
if o is not None:
    for k in range(12):
        v = struct.unpack_from('<I', S.data, o + 4 * k)[0]
        s4.append('  +0x%02x -> %08x' % (k * 4, v))
s4.append('')
for val in (0x55DACB, 0x7ED2E4):
    pat = struct.pack('<I', val)
    pos = 0
    hits = []
    while True:
        i = S.data.find(pat, pos)
        if i < 0: break
        va, sn = off2va(i)
        adj = []
        for k in (-2, -1, 1, 2):
            j = i + 4 * k
            if 0 <= j <= len(S.data) - 4:
                av, asn = off2va(j)
                adj.append((k, av, '%08x' % struct.unpack_from('<I', S.data, j)[0]))
        hits.append((i, va, sn, adj))
        pos = i + 1
    s4.append('CONST %08x hits=%d' % (val, len(hits)))
    for i, va, sn, adj in hits[:40]:
        s4.append('  fileoff=%x va=%s sec=%s' % (i, va, sn))
        for k, av, vv in adj:
            s4.append('     [%+d] va=%s val=%s' % (k, av, vv))
    s4.append('')
w('a_ptr_tables.txt', s4)

# ================= quick console summary =================
print('SLOT0 n=%d HOST n=%d callers=%s' % (len(body0), len(bodyh), c.callers(0x55DACB)))
print('GROUP A counts:', {k: len(v) for k, v in gA.items()})
print('GROUP B counts:', {k: len(v) for k, v in gB.items()})
for i, e in enumerate(slots):
    b, ls = lits_of(e)
    print('SLOT+%02x %08x n=%d lits=%s' % (i*4, e, len(b), [t for _,_,t in ls][:6]))
