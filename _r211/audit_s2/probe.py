# -*- coding: utf-8 -*-
import sys, struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
from pe185 import RAW, r2o, dw, sec_of, B, SECS, cstr
import capstone

pe = struct.unpack_from('<I', RAW, 0x3c)[0]
IB = struct.unpack_from('<I', RAW, pe+24+28)[0]
print('== SECTIONS (IB=%08x, filesz=%d) ==' % (IB, len(RAW)))
for s in SECS:
    print('  %-9s va=%08x vsize=%08x rawptr=%06x rawsize=%08x hi_file=%08x' %
          (s['name'], s['va'], s['vsize'], s['rawptr'], s['rawsize'], s['hi_file']))

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = False
def dis(lo, hi, maxn=200000):
    o = r2o(lo)
    if o is None: return []
    data = RAW[o:o+(hi-lo)]
    out = []
    for a, sz, m, op in md.disasm_lite(data, lo):
        out.append((a, sz, m, op))
        if len(out) >= maxn: break
    return out
def until_ret(lo, limit=4096):
    o = r2o(lo); data = RAW[o:o+limit]
    out = []
    for a, sz, m, op in md.disasm_lite(data, lo):
        out.append((a, sz, m, op))
        if m.startswith('ret'): break
    return out
def dump(lo, hi, tag=''):
    ins = dis(lo, hi)
    print('-- %s [%08x..%08x) n=%d' % (tag, lo, hi, len(ins)))
    for a, sz, m, op in ins:
        print('   %08x  %-7s %s' % (a, m, op))
    return ins

# ---------------- C1 : import directory ----------------
print('\n== C1 IMPORT DIR ==')
dd = pe+24+96
imp_rva, imp_sz = struct.unpack_from('<II', RAW, dd+8)
print('IMPORT_DIR rva=%08x size=%d(0x%x) va=%08x sec=%s' % (imp_rva, imp_sz, imp_sz, IB+imp_rva, sec_of(IB+imp_rva)))
o = r2o(IB+imp_rva)
descs = []
i = 0
while True:
    oft, tds, fwd, nm, ft = struct.unpack_from('<IIIII', RAW, o+20*i)
    if oft == 0 and nm == 0 and ft == 0: break
    descs.append((oft, nm, ft))
    i += 1
    if i > 200: break
print('ndesc=%d  (null terminator record at idx %d, dir bytes used=%d)' % (len(descs), i, 20*(i+1)))

slotmap = {}   # iat va -> (dll, name)
perdll = []
ordcount = 0
for (oft, nm, ft) in descs:
    dll = cstr(IB+nm).decode('latin1')
    lut = oft if oft else ft
    n = 0; nord = 0
    while True:
        th = dw(IB+lut+4*n)
        if th == 0: break
        if th & 0x80000000:
            nmz = '#%d' % (th & 0xffff); nord += 1
        else:
            nmz = cstr(IB+(th & 0x7fffffff)+2).decode('latin1')
        slotmap[IB+ft+4*n] = (dll, nmz)
        n += 1
        if n > 2000: break
    perdll.append((dll, n, nord))
    ordcount += nord
print('total_slots=%d  total_ordinal=%d' % (len(slotmap), ordcount))
claim = {'KERNEL32':162,'USER32':96,'GDI32':22,'ADVAPI32':9,'ole32':15,'OLEAUT32':11,
         'WINMM':5,'WSOCK32':19,'VERSION':3,'COMCTL32':7,'IMM32':6,'binkw32':13,
         'SHELL32':1,'xyr.dll':1,'DDRAW':1,'DSOUND':1}
print('per-dll (actual vs claim):')
for dll, n, nord in perdll:
    print('  %-12s %4d  (claim %s)  ord=%d' % (dll, n, claim.get(dll, 'ABSENT'), nord))
missing = [k for k in claim if k not in [d for d, _, _ in perdll]]
print('claim dlls not found in file:', missing)
if slotmap:
    ks = sorted(slotmap)
    print('iat va range: %08x .. %08x count=%d' % (ks[0], ks[-1], len(ks)))

# ---------------- C2 : named slots ----------------
print('\n== C2 SLOT NAMES ==')
c2 = [(0x7e1144,'KERNEL32.SetUnhandledExceptionFilter'),(0x7e11c8,'KERNEL32.InterlockedIncrement'),
      (0x7e11cc,'KERNEL32.InterlockedDecrement'),(0x7e15d8,'ole32.CoRegisterClassObject'),
      (0x7e15d0,'ole32.OleUninitialize'),(0x7e15dc,'ole32.CoDisconnectObject'),
      (0x7e11e0,'KERNEL32.CloseHandle'),(0x7e11dc,'KERNEL32.WaitForSingleObject'),
      (0x7e11f0,'KERNEL32.Sleep'),(0x7e1224,'KERNEL32.FreeLibrary'),
      (0x7e1214,'KERNEL32.ExitProcess'),(0x7e1240,'KERNEL32.GetModuleHandleA')]
for va, exp in c2:
    got = slotmap.get(va)
    s = '%s.%s' % got if got else 'NOT-IN-IAT'
    print('  %08x -> %-40s exp=%-40s %s' % (va, s, exp, 'OK' if s == exp else 'MISMATCH'))
print('raw bytes at those slots (fallback check):')
for va, exp in c2:
    v = dw(va)
    print('   [%08x]=%s sec=%s' % (va, ('%08x' % v) if v is not None else 'None', sec_of(va)))

# ---------------- C3 : table two ----------------
print('\n== C3 TABLE 0x815da8 ==')
for a in range(0x815da8, 0x815dd0, 4):
    v = dw(a)
    print('  [%08x]=%s' % (a, ('%08x' % v) if v is not None else 'None'))
dump(0x7cbdaf, 0x7cbe40, 'consumer 0x7cbdaf')
dump(0x7cbed3, 0x7cbf30, 'callee 0x7cbed3')

# ---------------- C4/C5 : the four function bodies ----------------
print('\n== C4 BODIES ==')
for ent in (0x7c979c, 0x7cb33d, 0x7d386a, 0x7d9fac, 0x7d9fbd, 0x7b86b0):
    ins = until_ret(ent)
    nret = sum(1 for a,s,m,op in ins if m.startswith('ret'))
    if ins:
        a, sz, m, op = ins[-1]
        print('  ent=%08x bytes=%d insns=%d rets_in_body=%d last=%08x %s %s' %
              (ent, a+sz-ent, len(ins), nret, a, m, op))
    else:
        print('  ent=%08x FAIL' % ent)

print('\n== C5 0x7d9fac / 0x7d9fbd / filter 0x7d9f66 ==')
dump(0x7d9fac, 0x7d9fbd, 'unhandled-filter install 0x7d9fac')
dump(0x7d9fbd, 0x7d9fd0, '0x7d9fbd')
dump(0x7d9f66, 0x7d9fac, 'filter 0x7d9f66')
print('global [0xb7856c]=%08x' % dw(0xb7856c))

# ---------------- C6 : 0x7b86b0 ----------------
print('\n== C6 0x7b86b0 ==')
c6 = until_ret(0x7b86b0)
print('bytes=%d insns=%d rets=%d' % (c6[-1][0]+c6[-1][1]-0x7b86b0, len(c6),
      sum(1 for x in c6 if x[2].startswith('ret'))))
for a, sz, m, op in c6:
    print('   %08x  %-7s %s' % (a, m, op))
print('globals before: b7816c=%s b78140=%s b78154=%s b78168=%s b78138=%s' %
      tuple(('%08x' % dw(x)) if dw(x) is not None else 'None' for x in (0xb7816c,0xb78140,0xb78154,0xb78168,0xb78138)))

# ---------------- C7 : 0x6be1c0..0x6bec49 ----------------
print('\n== C7 0x6be1c0..0x6bec49 ==')
c7 = dis(0x6be1c0, 0x6bec49)
nret7 = [a for a,s,m,op in c7 if m.startswith('ret')]
print('bytes=%d insns=%d rets=%d' % (0x6bec49-0x6be1c0, len(c7), len(nret7)))
print('last insn: %08x %s %s' % (c7[-1][0], c7[-1][2], c7[-1][3]))
print('first insn: %08x %s %s' % (c7[0][0], c7[0][2], c7[0][3]))

# ---------------- C8 : dword 0x89a29c occurrences ----------------
print('\n== C8 dword 0x89a29c ==')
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
for nm, va, al in hits:
    print('   %08x in %-8s (mod4=%d)' % (va, nm, al))

# ---------------- C9 : CoDisconnectObject sites ----------------
print('\n== C9 0x6be14e / 0x6becba ==')
print('OLEAUT32 imports:')
for va in sorted(slotmap):
    dll, nmz = slotmap[va]
    if dll.upper().startswith('OLEAUT'):
        print('   %08x %s' % (va, nmz))
print('code @0x6be130..0x6be175:')
for a, sz, m, op in dis(0x6be130, 0x6be178):
    print('   %08x  %-7s %s' % (a, m, op))
print('code @0x6bec9c..0x6becd8:')
for a, sz, m, op in dis(0x6bec9c, 0x6becd8):
    print('   %08x  %-7s %s' % (a, m, op))

# ---------------- C10 : 0x7cb33d semantics ----------------
print('\n== C10 0x7cb33d ==')
for a, sz, m, op in dis(0x7cb33d, 0x7cb3e4):
    print('   %08x  %-7s %s' % (a, m, op))
print('globals: b79be0=%08x b78bc4=%08x' % (dw(0xb79be0), dw(0xb78bc4)))
print('0x87bf50=%08x  0x87bf50+0x20*19=%08x  0x87c1b0=%08x  0x87c1d0=%08x' %
      (dw(0x87bf50), dw(0x87bf50+0x20*19), dw(0x87c1b0), dw(0x87c1d0)))

# ---------------- rel32 scans over .text ----------------
print('\n== REL32 SCANS (.text) ==')
t = B['.text']
buf = RAW[t['rawptr']:t['rawptr']+t['rawsize']]
base = t['va']
e8_hits = []   # (site, target)
e9_hits = []
target_a = 0x7b86b0
rng = (0x6be1c0, 0x6bec49)
i = 0
n = len(buf)
while i < n-4:
    b = buf[i]
    if b == 0xe8 or b == 0xe9:
        tgt = base+i+5+struct.unpack_from('<i', buf, i+1)[0]
        if b == 0xe8:
            if tgt == target_a or rng[0] <= tgt < rng[1]:
                e8_hits.append((base+i, tgt))
        else:
            if tgt == target_a or rng[0] <= tgt < rng[1]:
                e9_hits.append((base+i, tgt))
    i += 1
print('E8 -> 0x7b86b0 :', [(hex(a)) for a, tg in e8_hits if tg == target_a])
print('E9 -> 0x7b86b0 :', [(hex(a), hex(tg)) for a, tg in e9_hits if tg == target_a])
print('E8 -> [0x6be1c0,0x6bec49) :', [(hex(a), hex(tg)) for a, tg in e8_hits if rng[0] <= tg < rng[1]])
print('E9 -> [0x6be1c0,0x6bec49) :', [(hex(a), hex(tg)) for a, tg in e9_hits if rng[0] <= tg < rng[1]])
print('text scan range %08x..%08x (%d bytes)' % (base, base+n, n))
