import capstone,re,collections
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF=0x401000,0x1000
def f2o(a): return TOFF+(a-TVA)
TEXT_LO,TEXT_HI=0x401000,0x7e1000
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
FIELDS=[0x108,0xea,0x77c,0x780]
pat={k:re.compile(r'\[([a-z][a-z0-9]*)\+0x%x\]'%k) for k in FIELDS}
W=collections.defaultdict(list); R=collections.defaultdict(list)
n=0; addr=TEXT_LO; CH=0x10000
while addr<TEXT_HI:
    end=min(addr+CH,TEXT_HI)
    for i in md.disasm_lite(data[f2o(addr):f2o(end)],addr):
        n+=1; a=i[0]; mn=i[2]; ops=i[3] or ''
        z=ops.replace(' ','')
        if ',' not in z: continue
        dst=z.split(',')[0]
        for k,rx in pat.items():
            m=rx.search(z)
            if not m: continue
            mem=m.group(0); reg=m.group(1)
            rec=(a,i[1],reg,mn+' '+ops)
            (W if mem in dst else R)[k].append(rec)
    addr=end
print("TOTAL",n)
for k in FIELDS:
    print("\n=== +0x%x  writes=%d reads=%d ==="%(k,len(W[k]),len(R[k])))
    # group by base register
    for tag,bag in (('W',W[k]),('R',R[k])):
        c=collections.Counter(x[2] for x in bag)
        print("   %s by base: %s"%(tag,dict(c)))
    for a,by,reg,s in W[k]:
        print("   [W:%s] %08x %-18s %s"%(reg,a,by,s))
print()
# byte-size readers of +0x108 / +0xea with esi base
for k in (0x108,0xea):
    print("=== byte-size refs to +0x%x (all bases) ==="%k)
    for tag,bag in (('W',W[k]),('R',R[k])):
        for a,by,reg,s in bag:
            if 'byte ptr ['+reg in by: pass
            if 'byte ptr' in s.split(',')[0] or (s.startswith('mov ') and ('byte ptr' in s)):
                print("   [%s] %08x %s"%(tag,a,s))
    print()
