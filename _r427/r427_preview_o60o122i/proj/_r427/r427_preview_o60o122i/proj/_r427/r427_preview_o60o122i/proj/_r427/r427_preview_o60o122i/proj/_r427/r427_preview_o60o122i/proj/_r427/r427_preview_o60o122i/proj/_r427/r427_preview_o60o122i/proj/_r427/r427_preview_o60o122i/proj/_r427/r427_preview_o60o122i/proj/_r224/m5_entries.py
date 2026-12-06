import capstone,struct
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF,TRSZ=0x401000,0x1000,0x3e0000
buf=data[TOFF:TOFF+TRSZ]
def f2o(a): return TOFF+(a-TVA)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
lite=list(md.disasm_lite(buf,TVA))
starts=set(a for (a,s,m,o) in lite)
# global targets of e8/e9 rel32 anywhere in .text
tg={}
i=0;n=len(buf)
while i<n-5:
    if buf[i] in (0xE8,0xE9):
        src=TVA+i; t=(src+5+struct.unpack('<i',buf[i+1:i+5])[0])&0xffffffff
        tg.setdefault(t,[]).append(src); i+=5; continue
    i+=1
# indirect table entries in audio cluster
tabs={0x7c6b58:4,0x7c6b38:8,0x7c7778:4,0x7c7758:8,0x7c7b3c:4,0x7c7b1c:8,0x7c7f10:4,0x7c7ef0:8}
ind=set()
for t,k in tabs.items():
    for j in range(k):
        ind.add(struct.unpack('<I',data[f2o(t)+4*j:f2o(t)+4*j+4])[0])
LO,HI=0x7c5000,0x7c8500
ent=sorted(a for a in starts if LO<=a<HI and (a-1>=TVA and data[f2o(a)-1] in (0xC3,0xC2,0xCC,0x90,0x5D,0x8B) ))
# proper: entry = instruction start preceded by ret/int3/nop-pad
def is_entry(a):
    p=data[f2o(a)-1]
    return p in (0xC3,0xCC) or (p==0xC2) 
ents=sorted(a for a in starts if LO<=a<HI and is_entry(a))
print("audio cluster function entries (prev byte ret/int3):",len(ents))
for a in ents:
    calls=[c for c in tg.get(a,[]) ]
    print("  %08x  callers=%-3d %s%s"%(a,len(calls),[hex(x) for x in calls[:4]],"  TABLE" if a in ind else ""))
print()
print("indirect-table targets in cluster:",len([x for x in ind if LO<=x<HI]))
print("  not an instruction start:",[hex(x) for x in ind if x not in starts])
print("  not preceded by ret/int3:",[hex(x) for x in ind if LO<=x<HI and not is_entry(x)])
print()
# unreached instruction ranges: instruction starts in cluster that are not within any entry's reach -> approximate via entries list
print("all call targets landing in cluster but not labeled entry:")
for t in sorted(tg):
    if LO<=t<HI and not is_entry(t):
        print("   %08x <- %s"%(t,[hex(x) for x in tg[t]]))
