import re,subprocess,struct,pefile
P='ra2bench/gamemd.exe'; L=open('_r265/work_A/full_text.asm').readlines()
def d(lo,hi,t):
    print('\n===== %s %08x..%08x ====='%(t,lo,hi))
    for ln in L:
        m=re.match(r'^\s*([0-9a-fA-F]+):',ln)
        if m and lo<=int(m.group(1),16)<hi: print(ln.rstrip())
d(0x403ec0,0x403ed5,'boundary before 403ed0')
d(0x404560,0x4045a0,'baseload 0x87e1b8 @404580')
d(0x4052a0,0x4052d0,'baseload 0x87e180 @4052a3')
pe=pefile.PE(P)
print('\n===== IMPORT LOOKUP for key callees =====')
for a in [0x4093b0,0x7c8e17,0x408e00,0x7c8b3d,0x409180,0x4019e0,0x4068e0]:
    n=None
    for ent in pe.DIRECTORY_ENTRY_IMPORT:
        for imp in ent.imports:
            if imp.address==a: n=ent.dll.decode()+'!'+imp.name.decode() if imp.name else ent.dll.decode()+'!ord'+str(imp.ordinal)
    print('%08x -> %s'%(a,n))
d(0x4093b0,0x4093d0,'callee 0x4093b0')
d(0x4068e0,0x406920,'callee 0x4068e0')
d(0x4019e0,0x401a40,'callee 0x4019e0')
d(0x406330,0x406430,'0x87e250 small funcs')
d(0x4063a5,0x406420,'0x4063a5..')
d(0x406630,0x4066c0,'0x87e250 @406666')
d(0x406750,0x4067a0,'0x406756 scalars')
d(0x404140,0x404200,'0x404140 called on list nodes')
d(0x407450,0x407470,'0x407450 unlink')
d(0x4074d0,0x407510,'0x4074d0 array alloc')
