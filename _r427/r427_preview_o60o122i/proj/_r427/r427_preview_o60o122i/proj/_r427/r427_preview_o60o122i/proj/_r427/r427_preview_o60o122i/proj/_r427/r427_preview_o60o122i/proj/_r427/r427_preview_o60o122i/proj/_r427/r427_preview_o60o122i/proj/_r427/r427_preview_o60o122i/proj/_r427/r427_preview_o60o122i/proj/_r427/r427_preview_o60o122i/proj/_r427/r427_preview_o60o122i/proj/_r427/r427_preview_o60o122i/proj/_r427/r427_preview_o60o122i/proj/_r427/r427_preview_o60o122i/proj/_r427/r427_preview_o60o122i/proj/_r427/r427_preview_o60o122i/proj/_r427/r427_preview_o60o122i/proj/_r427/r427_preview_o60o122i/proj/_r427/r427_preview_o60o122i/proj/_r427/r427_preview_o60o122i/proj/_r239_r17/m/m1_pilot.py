"""R239 m1 pilot: how does a ctor obtain the object size? Sample 40 TDs.
Backward linear scan over authoritative instruction starts from each validated
mov [reg+0], primary-vtable site; collect push imm / mov reg,imm / call targets.
"""
import sys, collections, bisect
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib, capstone
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g = {'__name__': 'x'}; exec(src, g)
COLS = g['COLS']; CL = g['CL']; rd32 = g['rd32']
names = {c['td']: c['name'] for c in COLS.values()}
md1 = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md1.detail = True
EM = lib.EM_STARTS
print('EM starts', len(EM))
# literal -> va helper
segr = [(raw, raw+rs, base-raw) for n,sva,vs,raw,rs,base in lib.SECS if rs]
segr.sort(); _s=[x[0] for x in segr]
def off2va(off):
    i = bisect.bisect_right(_s, off)-1
    if i < 0: return None
    a,b,d = segr[i]
    return off+d if a <= off < b else None
def ctor_sites(vt):
    pat = vt.to_bytes(4,'little'); out=[]; i=0
    while True:
        i = lib.DATA.find(pat, i)
        if i < 0: return out
        va = off2va(i); i += 1
        if va is None or lib.sec_of(va) != '.text': continue
        for back in range(1,9):
            try: ins = next(md1.disasm(lib.bytes_at(va-back,16), va-back, 1))
            except StopIteration: continue
            if ins.size != back+4 or not ins.mnemonic.startswith('mov') or len(ins.operands)<2: continue
            o0,o1 = ins.operands[0], ins.operands[1]
            if o0.type != capstone.x86.X86_OP_MEM or o1.type != capstone.x86.X86_OP_IMM: continue
            if (o1.imm & 0xffffffff) != vt: continue
            out.append((ins.address, o0.mem.disp if o0.mem.base else None)); break
    return out
def back_events(site, span=0x300, maxn=140):
    lo = bisect.bisect_left(EM, site-span)
    hi = bisect.bisect_left(EM, site)
    st = EM[lo:hi][-maxn:]
    ev=[]
    for a in st:
        i = lib.insn_at(a)
        if i is None: continue
        ev.append(i)
    return ev
md1d = md1
def detail_at(a):
    b = lib.bytes_at(a,16)
    for ins in md1d.disasm(b,a,1): return ins
    return None
prim = {}
for td,L in CL.items():
    p = [x for x in L if x[0]==0]
    if p: prim[td]=p[0][3]
print('TDS with primary vt', len(prim))
sample = sorted(prim)[:40]
for td in sample[:12]:
    vt = prim[td]
    ss = ctor_sites(vt)
    print('%-40s vt=%08x sites=%d' % (names[td][:40], vt, len(ss)))
    if not ss: continue
    site = ss[0][0]
    ev = back_events(site)
    seq=[]
    for i in ev[-26:]:
        seq.append('%08x %s %s' % (i[0], i[2], i[3]))
    for s in seq: print('    ', s)
