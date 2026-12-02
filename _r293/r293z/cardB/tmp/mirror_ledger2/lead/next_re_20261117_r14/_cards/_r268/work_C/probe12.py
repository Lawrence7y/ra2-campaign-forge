import re,struct,pefile
DIS='/tmp/r268_text.dis'; EXE='/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
b=open(EXE,'rb').read(); pe=pefile.PE(EXE,fast_load=True); D=0x400000
TH=0x401000+0x3df38d
def intxt(v): return 0x401000<=v<TH
def rva2off(va):
    r=va-D
    for s in pe.sections:
        if s.VirtualAddress<=r<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData):
            return s.PointerToRawData+r-s.VirtualAddress
def occ(v):
    p=struct.pack('<I',v); out=[];i=0
    while True:
        j=b.find(p,i)
        if j<0: break
        out.append(j); i=j+1
    return out
pat=re.compile(r'^\s*([0-9a-f]+):\t(\S+)\s*(.*)$')
L=[]
for line in open(DIS,'r',errors='replace'):
    m=pat.match(line)
    if m: L.append((int(m.group(1),16),m.group(2),m.group(3)))
print("### dword occurrences of neighbouring vtbl/dtors")
for v in (0x5b3f50,0x5b45c0,0x6c9890,0x438210,0x5b4610,0x7edf40,0x7edf50):
    print("   0x%08x file_occ=%d at %s"%(v,len(occ(v)),[hex(0x400000+x) for x in occ(v)][:4]))
print("\n### vtable slot scan from 0x7edf40 (stop at first non-.text dword)")
base=0x7edf40; k=0
while True:
    o=rva2off(base+4*k); v=struct.unpack_from('<I',b,o)[0]
    print("   0x%x = 0x%08x intxt=%s"%(base+4*k,v,intxt(v)))
    if not intxt(v): break
    k+=1
print("\n### slot scan from 0x7edf50")
base=0x7edf50; k=0
while True:
    o=rva2off(base+4*k); v=struct.unpack_from('<I',b,o)[0]
    print("   0x%x = 0x%08x intxt=%s"%(base+4*k,v,intxt(v)))
    if not intxt(v): break
    k+=1
print("\n### entrypoint function 0x7cd80f head")
for a,m,o in L:
    if 0x7cd80f<=a<0x7cd850: print("   %x:\t%s\t%s"%(a,m,o))
print("\n### any reference (call/jmp/push/dword) to 0x5b3f50 / 0x5b45c0 in dis")
for t in ('0x5b3f50','0x5b45c0'):
    hits=[(hex(a),m,o) for a,m,o in L if t in o]
    print("   %s refs=%d %s"%(t,len(hits),hits[:3]))
print("\n### does any disasm instruction reference 0x406de0 in ANY mnemonic?")
print("   ",[(hex(a),m,o) for a,m,o in L if '0x406de0' in o])
print("\n### .text instruction-boundary containment for pseudo tables (function-start plausibility)")
start=set(a for a,_,_ in L)
PB={0x90,0xc3,0xc2,0xcc,0x00}
for base2 in (0x812000,0x81a000,0x81c000):
    o=rva2off(base2); P=[struct.unpack_from('<I',b,o+4*i)[0] for i in range(3945)]
    t=[v for v in P[1:]]
    ok=sum(1 for v in t if intxt(v)); bnd=sum(1 for v in t if v in start)
    pb=sum(1 for v in t if rva2off(v) and b[rva2off(v)-1] in PB)
    print("   base 0x%x: intxt=%d/3944 boundary=%d/3944 prevbyte_ok=%d/3944"%(base2,ok,bnd,pb))
