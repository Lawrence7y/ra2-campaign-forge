# R224: vftable-style pointer registrations into audio window, from .rdata and .data
import struct,hashlib
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF,TRSZ=0x401000,0x1000,0x3e0000
RVA_RD,OFF_RD,RSZ_RD=0x7e1000,0x3e1000,0x31000
RVA_DT,OFF_DT,RSZ_DT=0x812000,0x412000,0x6c000
LO,HI=0x7c2000,0x7c8500
TABS={0x7c6b58:4,0x7c6b38:8,0x7c7778:4,0x7c7758:8,0x7c7b3c:4,0x7c7b1c:8,0x7c7f10:4,0x7c7ef0:8}
DR=[(t,t+4*k) for t,k in TABS.items()]
def isdata(a): return any(s<=a<e for s,e in DR)
fails=[]
def chk(n,c,d=''):
    print(('PASS' if c else 'FAIL'),n,d)
    if not c: fails.append(n)
chk('S0 sha256', hashlib.sha256(data).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
def scan(rva,off,rsz,name):
    hits=[]
    for i in range(0,rsz-3):
        v=struct.unpack('<I',data[off+i:off+i+4])[0]
        if LO<=v<HI and not isdata(v):
            hits.append((rva+i,v))
    print("%s: %d dword slots point into audio window"%(name,len(hits)))
    # group into runs of consecutive slots
    runs=[]
    for a,v in hits:
        if runs and runs[-1][1]+4==a: runs[-1][1]=a; runs[-1][2].append((a,v))
        else: runs.append([a,a,[(a,v)]])
    print("   contiguous table runs: %d"%len(runs))
    for s,e,items in runs:
        print("     table %08x..%08x (%2d slots) -> %s"%(s,e+4,len(items),[hex(v) for _,v in items]))
    return hits
print("=== .rdata ===")
rd=scan(RVA_RD,OFF_RD,RSZ_RD,'.rdata')
print()
print("=== .data ===")
dt=scan(RVA_DT,OFF_DT,RSZ_DT,'.data')
print()
CAND=[0x7c5e7e,0x7c6072,0x7c6c79,0x7c6e94,0x7c70c4,0x7c726a,0x7c7f22,0x7c80f2,
      0x7c6f2e,0x7c3820,0x7c2003,0x7c5d92,0x7c7f5d]
print("=== residual candidates in rdata/data tables? ===")
allh={}
for a,v in rd+dt: allh.setdefault(v,[]).append(a)
for c in CAND:
    print("   0x%08x  %s"%(c,[hex(x) for x in allh.get(c,[])]) )
print()
# how many distinct audio-window targets appear in rdata/data tables at all (evidence of vtables)
tg=set(v for _,v in rd+dt)
print("distinct window targets in .rdata/.data: %d"%len(tg))
# cross-check: are these targets instruction starts? need lite set
import capstone
mdl=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); mdl.detail=False; mdl.skipdata=True
starts=set(a for (a,s,m,o) in mdl.disasm_lite(data[TOFF:TOFF+TRSZ],TVA))
notins=[v for v in tg if v not in starts]
print("of which NOT instruction starts: %d %s"%(len(notins),[hex(x) for x in notins][:10]))
chk('S1 every rdata/data target is an instruction start', len(notins)==0, str(len(notins)))
print()
print("FAIL count:",len(fails),fails)
