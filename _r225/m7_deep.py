import capstone, re, collections, struct
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF=0x401000,0x1000
def f2o(a): return TOFF+(a-TVA)
def o2v(o): return TVA+(o-TOFF)
TEXT_LO,TEXT_HI=0x401000,0x7e1000
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True

FIELDS=[0x108,0xea,0x77c,0x780,0x784,0x788,0xf2,0xf3,0x80]
# ---- any-register census: read/write classification ----
cls=collections.defaultdict(lambda: {'read':[], 'write':[], 'other':[]})
n=0; addr=TEXT_LO; CH=0x10000
pat={k:re.compile(r'\[[a-z][a-z0-9]*\+0x%x\]'%k) for k in FIELDS}
while addr<TEXT_HI:
    end=min(addr+CH,TEXT_HI)
    for i in md.disasm_lite(data[f2o(addr):f2o(end)],addr):
        n+=1; a=i[0]; mn=i[2]; ops=i[3] or ''
        z=ops.replace(' ','')
        for k,rx in pat.items():
            m=rx.search(z)
            if not m: continue
            mem=m.group(0)
            rec=(a,i[1],mn+' '+ops)
            if mn=='mov' and z.startswith(mem+','):
                cls[k]['write'].append(rec)
            elif mn in ('call','jmp') and z.endswith(mem):
                cls[k]['other'].append(rec)
            elif mn in ('test','cmp','or','and','add','sub','inc','dec','setne','sete','fstp','fmul','fadd','push','not','xor') and z.startswith(mem):
                cls[k]['other'].append(rec)
            else:
                cls[k]['read'].append(rec)
    addr=end
print("TOTAL lite instrs",n)
for k in FIELDS:
    c=cls[k]
    print("field +0x%-4x  write=%-3d read=%-3d other=%-3d" % (k,len(c['write']),len(c['read']),len(c['other'])))
print()
for k in (0x108,0xea,0xf2,0xf3,0x77c,0x780):
    print("### field +0x%x ###"%k)
    for tag in ('write','other','read'):
        for a,by,s in cls[k][tag]:
            print("   [%s] %08x %-18s %s"%(tag,a,by,s))
    print()
