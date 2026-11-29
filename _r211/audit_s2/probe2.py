# -*- coding: utf-8 -*-
import sys, struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
from pe185 import RAW, r2o, sec_of, B, SECS
import capstone

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = False
def aw(va):  # virtual-aware dword, zero-fill for unbacked virtual tail
    o = r2o(va)
    return 0 if o is None else struct.unpack_from('<I', RAW, o)[0]
def dis(lo, hi):
    o = r2o(lo)
    if o is None: return []
    data = RAW[o:o+(hi-lo)]
    return [(a,sz,m,op) for a,sz,m,op in md.disasm_lite(data, lo)]
def until_ret(lo, limit=4096):
    o = r2o(lo); out = []
    for a, sz, m, op in md.disasm_lite(RAW[o:o+limit], lo):
        out.append((a,sz,m,op))
        if m.startswith('ret'): break
    return out
def dump(lo, hi, tag):
    ins = dis(lo, hi)
    print('-- %s [%08x..%08x) n=%d' % (tag, lo, hi, len(ins)))
    for a,sz,m,op in ins: print('   %08x  %-8s %s' % (a,m,op))
    return ins

print('== C6 0x7b86b0 ==')
c6 = until_ret(0x7b86b0)
print('bytes=%d insns=%d rets=%d last=%08x' % (c6[-1][0]+c6[-1][1]-0x7b86b0, len(c6),
      sum(1 for x in c6 if x[2].startswith('ret')), c6[-1][0]))
dump(0x7b86b0, 0x7b8724, 'body')
for g in (0xb7816c,0xb78140,0xb78154,0xb78168,0xb78138):
    print('   global %08x sec=%-10s file_init=%08x' % (g, str(sec_of(g)), aw(g)))

print('\n== C7 0x6be1c0..0x6bec49 ==')
c7 = dis(0x6be1c0, 0x6bec49)
print('bytes=%d insns=%d rets_in_range=%d' % (0x6bec49-0x6be1c0, len(c7),
      sum(1 for x in c7 if x[2].startswith('ret'))))
print('   first %08x %s %s' % (c7[0][0], c7[0][2], c7[0][3]))
print('   last  %08x %s %s' % (c7[-1][0], c7[-1][2], c7[-1][3]))
print('   coverage_end=%08x (target %08x) %s' % (c7[-1][0]+c7[-1][1], 0x6bec49,
      'EXACT' if c7[-1][0]+c7[-1][1]==0x6bec49 else 'GAP/OVERRUN'))
print('   body tail 0x6bec30..0x6bec49:')
for a,sz,m,op in dis(0x6bec30, 0x6bec49): print('     %08x  %-8s %s' % (a,m,op))

print('\n== C8 dword 0x89a29c full-image LE search ==')
needle = struct.pack('<I', 0x89a29c)
hits = []
for s in SECS:
    buf = RAW[s['rawptr']:s['rawptr']+s['rawsize']]
    p = 0
    while True:
        q = buf.find(needle, p)
        if q < 0: break
        hits.append((s['name'], s['va']+q, (s['va']+q) % 4))
        p = q+1
print('hits=%d' % len(hits))
for nm, va, al in hits: print('   %08x  %-8s mod4=%d' % (va, nm, al))

print('\n== C9 CoDisconnectObject(0x89a29c,0) sites ==')
print('   [0x7e15dc] slot name check done in probe1; OLEAUT32 ordinals:')
for a,sz,m,op in dis(0x6be130, 0x6be180): print('     %08x  %-8s %s' % (a,m,op))
print('   ---')
for a,sz,m,op in dis(0x6bec9c, 0x6becd8): print('     %08x  %-8s %s' % (a,m,op))

print('\n== C10 0x7cb33d ==')
dump(0x7cb33d, 0x7cb3e5, 'body')
print('   globals: b79be0=%08x b78bc4=%08x b78bc8=%08x' % (aw(0xb79be0), aw(0xb78bc4), aw(0xb78bc8)))
print('   table: [0x87bf50]=%08x  [0x87bf50+0x20*19]=%08x  [0x87c1b0]=%08x  [0x87c1d0]=%08x' %
      (aw(0x87bf50), aw(0x87bf50+0x20*19), aw(0x87c1b0), aw(0x87c1d0)))

print('\n== REL32 SCANS over .text ==')
t = B['.text']
buf = RAW[t['rawptr']:t['rawptr']+t['rawsize']]
base = t['va']; n = len(buf)
tgtA = 0x7b86b0; lo7, hi7 = 0x6be1c0, 0x6bec49
resA = {'E8':[], 'E9':[]}; res7 = {'E8':[], 'E9':[]}
for i in range(n-4):
    b = buf[i]
    if b == 0xe8 or b == 0xe9:
        tg = base+i+5+struct.unpack_from('<i', buf, i+1)[0]
        k = 'E8' if b == 0xe8 else 'E9'
        if tg == tgtA: resA[k].append(base+i)
        if lo7 <= tg < hi7: res7[k].append((base+i, tg))
print('scan %08x..%08x (%d bytes)' % (base, base+n, n))
print('rel32 ->0x7b86b0  E8(call)=%s  E9(jmp)=%s' % ([hex(x) for x in resA['E8']], [hex(x) for x in resA['E9']]))
print('rel32 ->[0x6be1c0,0x6bec49)  E8=%s  E9=%s' %
      ([(hex(a),hex(t)) for a,t in res7['E8']], [(hex(a),hex(t)) for a,t in res7['E9']]))
print('   (all E8 to that range, incl. interior entry points)')
