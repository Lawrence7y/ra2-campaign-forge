# -*- coding: utf-8 -*-
"""R211S2 audit verifier: one-shot recompute of C1..C10 (read-only).
usage: python3 _r211/audit_s2/verify.py
"""
import sys, struct, hashlib
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r185')
from pe185 import RAW, r2o, sec_of, B, SECS
import capstone
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = False

def aw(va):
    o = r2o(va); return 0 if o is None else struct.unpack_from('<I', RAW, o)[0]
def dis(lo, hi):
    o = r2o(lo); return [] if o is None else [(a, sz, m, op) for a, sz, m, op in md.disasm_lite(RAW[o:o+(hi-lo)], lo)]
def body(ent, ln):
    ins = dis(ent, ent+ln)
    return len(ins), sum(1 for x in ins if x[2].startswith('ret')), (ins[-1][0] if ins else 0), sum(x[1] for x in ins)

print('IMG sha256=%s size=%d' % (hashlib.sha256(RAW).hexdigest(), len(RAW)))
pe = struct.unpack_from('<I', RAW, 0x3c)[0]; IB = struct.unpack_from('<I', RAW, pe+24+28)[0]

# C1
rva, sz = struct.unpack_from('<II', RAW, pe+24+96+8)
o = r2o(IB+rva); descs = []; i = 0
while True:
    oft, tds, fwd, nm, ft = struct.unpack_from('<IIIII', RAW, o+20*i)
    if oft == 0 and nm == 0 and ft == 0: break
    descs.append((oft, nm, ft)); i += 1
tot = ordn = 0; per = []
for oft, nm, ft in descs:
    dll = RAW[r2o(IB+nm):RAW.find(b'\0', r2o(IB+nm))].decode('latin1')
    lut = oft or ft; n = k = 0
    while True:
        th = aw(IB+lut+4*n)
        if th == 0: break
        k += 1 if th & 0x80000000 else 0; n += 1
    per.append((dll, n, k)); tot += n; ordn += k
print('C1 rva=%08x size=%d ndesc=%d slots=%d ordinals=%d' % (rva, sz, len(per), tot, ordn))
print('   ' + ' '.join('%s=%d' % (d.replace('.dll', ''), n) for d, n, k in per))

# C2
for va, exp in [(0x7e1144,'SetUnhandledExceptionFilter'),(0x7e11c8,'InterlockedIncrement'),
                (0x7e11cc,'InterlockedDecrement'),(0x7e15d8,'CoRegisterClassObject'),
                (0x7e15d0,'OleUninitialize'),(0x7e15dc,'CoDisconnectObject'),
                (0x7e11e0,'CloseHandle'),(0x7e11dc,'WaitForSingleObject'),
                (0x7e11f0,'Sleep'),(0x7e1224,'FreeLibrary'),
                (0x7e1214,'ExitProcess'),(0x7e1240,'GetModuleHandleA')]:
    v = aw(va)
    nmz = RAW[r2o(IB+(v & 0x7fffffff))+2:RAW.find(b'\0', r2o(IB+(v & 0x7fffffff))+2)].decode('latin1')
    print('C2 %08x %-30s %s' % (va, nmz, 'OK' if nmz == exp else 'MISMATCH exp=' + exp))

# C3
print('C3 tbl=' + ' '.join('%08x' % aw(a) for a in range(0x815da8, 0x815dbc, 4)) +
      ' consumer_ins=' + ' | '.join('%08x %s %s' % (a, m, op) for a, s, m, op in dis(0x7cbdba, 0x7cbdd8)))
print('   ranges: n1=%d n2=%d' % ((0x815dbc-0x815da8)//4, (0x815da4-0x812000)//4))

# C4
for ent, ln in ((0x7c979c, 47), (0x7cb33d, 168), (0x7d386a, 28), (0x7d9fac, 17)):
    n, nr, last, cov = body(ent, ln)
    print('C4 %08x bytes=%d insns=%d rets=%d last=%08x cov=%d' % (ent, ln, n, nr, last, cov))

# C5
print('C5 7d9fac=' + ' | '.join('%s %s' % (m, op) for a, s, m, op in dis(0x7d9fac, 0x7d9fbd)))
print('   7d9fbd=' + ' | '.join('%s %s' % (m, op) for a, s, m, op in dis(0x7d9fbd, 0x7d9fca)))
fl = dis(0x7d9f66, 0x7d9fac)
print('   filter n=%d bytes=%d rets=%d' % (len(fl), sum(x[1] for x in fl), sum(1 for x in fl if x[2].startswith('ret'))))
print('   filter cmps=' + str([(m, op) for a, s, m, op in fl if m in ('cmp', 'jmp')]))

# C6
n, nr, last, cov = body(0x7b86b0, 116)
gl = sorted({int(op.split('0x')[1].split(']')[0], 16) for a, s, m, op in dis(0x7b86b0, 0x7b8724) if op.startswith('dword ptr [0xb7')})
print('C6 %08x bytes=116 insns=%d rets=%d last=%08x globals=%s' % (0x7b86b0, n, nr, last, [hex(g) for g in gl]))
print('   iat calls=' + str([(hex(a), op) for a, s, m, op in dis(0x7b86b0, 0x7b8724) if '0x7e11' in op]))

# C7
n, nr, last, cov = body(0x6be1c0, 2697)
print('C7 bytes=2697 insns=%d rets=%d last=%08x cov=%d/%d' % (n, nr, last, cov, 2697))

# C8
nd = struct.pack('<I', 0x89a29c); p = 0; hits = []
while True:
    q = RAW.find(nd, p)
    if q < 0: break
    va = None
    for s in SECS:
        if s['rawptr'] <= q < s['rawptr']+s['rawsize']: va = s['va']+(q-s['rawptr'])
    hits.append((va, sec_of(va))); p = q+1
print('C8 n=%d ' % len(hits) + ' '.join('%08x/%s' % (v, s) for v, s in hits))

# C9
for a, b in ((0x6be144, 0x6be176), (0x6becaa, 0x6becd8)):
    print('C9 [%08x..%08x) ' % (a, b) + ' | '.join('%08x %s %s' % (x, m, op) for x, s, m, op in dis(a, b)))

# C10
c10 = dis(0x7cb33d, 0x7cb3e5)
print('C10 n=%d calls=%s' % (len(c10), [(hex(a), op) for a, s, m, op in c10 if m == 'call']))
print('    iters=%d last=%08x bound=%08x' % ((0x87c1d0-0x87bf50)//0x20,
      0x87bf50+0x20*(((0x87c1d0-0x87bf50)//0x20)-1), 0x87c1d0))

# rel32 / pointer scans
print('SCAN all sections:')
for tgt in (0x7b86b0, 0x6be1c0):
    for opc in (0xe8, 0xe9):
        out = []
        for s in SECS:
            buf = RAW[s['rawptr']:s['rawptr']+s['rawsize']]; base = s['va']
            for i in range(len(buf)-4):
                if buf[i] == opc and base+i+5+struct.unpack_from('<i', buf, i+1)[0] == tgt:
                    out.append(hex(base+i))
        print('   %s -> %08x : %s' % ('E8' if opc == 0xe8 else 'E9', tgt, out if out else 'none'))
    pat = struct.pack('<I', tgt); p = 0; ptr = []
    while True:
        q = RAW.find(pat, p)
        if q < 0: break
        va = None
        for s in SECS:
            if s['rawptr'] <= q < s['rawptr']+s['rawsize']: va = s['va']+(q-s['rawptr'])
        ptr.append(hex(va) if va else 'off%x' % q); p = q+1
    print('   ptr32 dword refs to %08x : %s' % (tgt, ptr))
