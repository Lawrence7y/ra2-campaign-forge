import capstone,hashlib
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
LO,HI=0x758000,0x75a200
ins=list(md.disasm(data[f2o(LO):f2o(HI)],LO))
print("insns in window",len(ins))
starts=[]
for k,i in enumerate(ins):
    if i.mnemonic.startswith('ret'):
        j=k+1; n=0
        while j<len(ins) and ins[j].mnemonic=='nop': n+=1; j+=1
        if n>=1 and j<len(ins): starts.append((ins[j].address,i.address,n))
sites=[0x759ac8,0x759b47,0x759d2a,0x759dde,0x759e34]
print("entries in window:",len(starts))
for s in sites:
    prev=[x for x in starts if x[0]<=s]
    ent=prev[-1] if prev else None
    print("  site %08x -> enclosing entry %s (prev ret %s)"%(s,'%08x'%ent[0] if ent else 'NONE','%08x'%ent[1] if ent else '-'))
# dedupe
ents={}
for s in sites:
    prev=[x for x in starts if x[0]<=s]
    if prev: ents.setdefault(prev[-1][0],[]).append(s)
print("distinct enclosing functions:",len(ents))
for e,v in ents.items():
    print("   %08x  %d sites: %s"%(e,len(v),['%08x'%x for x in v]))
