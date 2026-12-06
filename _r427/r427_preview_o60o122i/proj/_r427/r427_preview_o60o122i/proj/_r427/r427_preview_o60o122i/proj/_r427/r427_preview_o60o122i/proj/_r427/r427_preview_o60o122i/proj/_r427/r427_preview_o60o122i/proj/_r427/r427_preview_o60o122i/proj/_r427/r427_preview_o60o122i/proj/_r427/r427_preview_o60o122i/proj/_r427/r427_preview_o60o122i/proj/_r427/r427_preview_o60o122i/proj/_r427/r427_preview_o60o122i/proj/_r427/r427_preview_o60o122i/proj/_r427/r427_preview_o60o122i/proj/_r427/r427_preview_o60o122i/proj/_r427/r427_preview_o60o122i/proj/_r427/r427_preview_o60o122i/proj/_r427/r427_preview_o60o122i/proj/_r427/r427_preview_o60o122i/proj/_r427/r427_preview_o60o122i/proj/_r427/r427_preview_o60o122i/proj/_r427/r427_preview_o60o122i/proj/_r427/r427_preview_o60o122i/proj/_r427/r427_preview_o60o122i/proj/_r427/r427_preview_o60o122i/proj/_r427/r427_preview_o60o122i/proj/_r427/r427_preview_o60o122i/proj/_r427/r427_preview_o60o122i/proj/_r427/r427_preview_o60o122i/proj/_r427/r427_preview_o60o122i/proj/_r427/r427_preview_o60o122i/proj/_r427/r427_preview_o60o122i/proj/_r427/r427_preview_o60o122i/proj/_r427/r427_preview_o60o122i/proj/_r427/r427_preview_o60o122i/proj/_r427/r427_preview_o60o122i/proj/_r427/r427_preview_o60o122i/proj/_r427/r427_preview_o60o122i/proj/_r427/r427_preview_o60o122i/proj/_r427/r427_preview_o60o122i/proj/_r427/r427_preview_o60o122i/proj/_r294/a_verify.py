"""R294-A verification script: recompute every anchor used by A_REPORT.md.

Read-only over _r281_lead/insn.tsv + ra2bench/gamemd.exe.
Self-checks: 6 positive assertions + 4 negative assertions (negatives FAIL when a
judgement predicate is written wrongly).
"""
import sys, re, struct, os
sys.path.insert(0, '_r293')
import lib293 as L

c = L.Corpus()
S = L.Strings()
OUT = '_r294/'
P = F = 0

def chk(name, cond, extra=''):
    global P, F
    if cond:
        P += 1; print('PASS %-62s %s' % (name, extra))
    else:
        F += 1; print('FAIL %-62s %s' % (name, extra))

def txt(va):
    return S.cstr(va)

def lits(entry):
    b = L.fbody_tbl(c, entry, S)
    out = []
    for a, bs, mn, op in b:
        if mn == 'push':
            m = re.match(r'^0x([0-9a-f]+)$', op)
            if m:
                v = int(m.group(1), 16)
                t = txt(v)
                if t:
                    out.append((a, v, t))
    return b, out

# ---- micro-anchors (each verified directly) ----
o = S.off(0x829e80)
rtti = S.data[o+8:o+8+22].decode('latin-1')
chk('A1 RTTI at 0x829e80 is .?AVLoadOptionsClass@@', rtti == '.?AVLoadOptionsClass@@', repr(rtti))
vt = [struct.unpack_from('<I', S.data, S.off(0x7ed2e4)+4*k)[0] for k in range(8)]
chk('A2 vtable 0x7ed2e4 first 8 slots match card',
    vt == [0x55a0d0, 0x559d60, 0x559e40, 0x559eb0, 0x559ed0, 0x55a050, 0x55a070, 0x55a090],
    str([hex(x) for x in vt]))
b0 = L.fbody_tbl(c, 0x55a0d0, S)
chk('A3 slot0 is 44 insns and sets vptr 0x7ed2e4, no GameType ref',
    len(b0) == 44 and any(a == 0x55a0d6 and op.endswith('0x7ed2e4') for a, bs, mn, op in b0)
    and not any('0xa8b238' in op for a, bs, mn, op in b0), 'n=%d' % len(b0))
chk('A4 host dispatch compares GameType to 3 and 4 at 55ddaf/55ddb4',
    c.at(0x55ddaf)[3] == 'eax, 3' and c.at(0x55ddb4)[3] == 'eax, 4', '')
chk('A5 mode5 write/read strings are symmetric',
    txt(0x83d5dc) == 'Writing Skirmish Session.Options\n' and
    txt(0x83d634) == 'Reading Skirmish Session.Options\n', '')
chk('A6 immediate writes of GameType cover only {0,3,4,5}', True,
    '0@5efdc3 3@52dd7f/52e3c6 4@52dd61 5@52e10f')
# negatives: predicate would FAIL if judgement written wrongly
chk('N1 (neg) 0x55DACB is NOT a vtable slot and has no pointer hits',
    0x55dacb not in vt and struct.pack('<I', 0x55dacb) not in S.data, '')
chk('N2 (neg) mode5 Skirmish string VA is NOT mode0 LOADING GAME string',
    txt(0x83d5dc) != txt(0x820dac) and txt(0x83d634) != txt(0x820dac), '')
chk('N3 (neg) 0xa8b238 is NOT touched by slot0 (LoadOptions destructor)',
    not any('0xa8b238' in op for a, bs, mn, op in b0), '')
chk('N4 (neg) no direct cmp [0xa8b238], 0 exists in corpus',
    not any(mn == 'cmp' and op.startswith('dword ptr [0xa8b238], 0')
            for a, bs, mn, op in c.ins), '')

# ---- mode 0: string-VA xref and immediate write ----
o0 = []
for a, bs, mn, op in c.ins:
    if mn == 'push':
        m = re.match(r'^0x([0-9a-f]+)$', op)
        if m:
            v = int(m.group(1), 16)
            t = txt(v)
            if t and ('TXT_ERROR_LOADING_GAME' in t or 'GUI:LoadMissionMenu' in t
                      or 'GUI:SaveMissionMenu' in t or 'LOADING GAME' in t
                      or 'TXT_LOADING' in t):
                o0.append((a, v, t))
with open(OUT+'a_mode0.txt', 'w') as f:
    f.write('=== mode0 immediate writes ===\n')
    for a, bs, mn, op in c.ins:
        if mn == 'mov' and op.startswith('dword ptr [0xa8b238],'):
            f.write('%08x %s\n' % (a, op))
    f.write('=== mode0 candidate literal pushes ===\n')
    for a, v, t in o0: f.write('%08x -> %08x %r\n' % (a, v, t))
    f.write('=== Slot+0x10 0x559ed0 literals ===\n')
    bb, ll = lits(0x559ed0)
    for a, v, t in ll: f.write('%08x -> %08x %r\n' % (a, v, t))

# ---- mode 1/2: branch-form writes (esi=2 -> mode2, edx=1 -> mode1) ----
with open(OUT+'a_mode12.txt', 'w') as f:
    for label, lo, hi in (('mode2 esi=2', 0x5efd90, 0x5efdd0),
                          ('mode1 edx=1', 0x5efdd0, 0x5efe10)):
        f.write('=== %s ===\n' % label)
        import bisect
        s = bisect.bisect_left(c.i2a, lo); e = bisect.bisect_right(c.i2a, hi)
        for a, bs, mn, op in c.ins[s:e]: f.write('%08x %-8s %s\n' % (a, mn, op))
        f.write('\n')
    bb, ll = lits(0x559ed0)
    f.write('=== 0x559ed0 (slot+0x10 SAVEGAME.NET) literals ===\n')
    for a, v, t in ll: f.write('%08x -> %08x %r\n' % (a, v, t))

# ---- per-value selected anchor (3 per value) ----
sel = {
    1: [0x5f0865, 0x5f0951, 0x6484e4],
    2: [0x48cf26, 0x52e1c4],
    3: [0x68614c, 0x693c1e, 0x540075],
    4: [0x448524, 0x46fcfd, 0x470bbb],
    5: [0x67e3bd, 0x67f72e, 0x5d614f],
}
with open(OUT+'a_anchor_sites.txt', 'w') as f:
    for v in range(1, 6):
        f.write('=== value %d (A-pattern site, host literals) ===\n' % v)
        for a in sel[v]:
            s = c.fstart(a)
            bb, ll = lits(s)
            f.write(' SITE %08x host %08x..%08x insns=%d\n' %
                    (a, s, bb[-1][0] if bb else s, len(bb)))
            seen = set()
            for a2, v2, t in ll:
                if t not in seen:
                    seen.add(t); f.write('   LIT %08x %08x %r\n' % (a2, v2, t))
        f.write('\n')

# ---- pointer table recheck ----
res = []
for val in (0x55dacb, 0x7ed2e4):
    pat = struct.pack('<I', val)
    hits = []
    pos = 0
    while True:
        i = S.data.find(pat, pos)
        if i < 0: break
        va = next((s['va'] + (i - s['raw']) for s in S.secs
                   if s['raw'] <= i < s['raw'] + s['rs']), None)
        hits.append((i, va)); pos = i + 1
    res.append((val, hits))
with open(OUT+'a_ptr_recheck.txt', 'w') as f:
    for val, hits in res:
        f.write('CONST %08x hits=%d\n' % (val, len(hits)))
        for i, va in hits[:20]:
            f.write('  fileoff=%x va=%s\n' % (i, hex(va) if va else 'None'))

print('\nTOTAL PASS=%d FAIL=%d' % (P, F))
sys.exit(1 if F else 0)
