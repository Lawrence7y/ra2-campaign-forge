import re,struct,pefile
DIS='/tmp/r268_text.dis'; EXE='/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
b=open(EXE,'rb').read(); pe=pefile.PE(EXE,fast_load=True); D=0x400000
def rva2off(va):
    r=va-D
    for s in pe.sections:
        if s.VirtualAddress<=r<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData):
            return s.PointerToRawData+r-s.VirtualAddress
pat=re.compile(r'^\s*([0-9a-f]+):\t(\S+)\s*(.*)$')
L=[]
for line in open(DIS,'r',errors='replace'):
    m=pat.match(line)
    if m: L.append((int(m.group(1),16),m.group(2),m.group(3)))
A=lambda lo,hi:[(a,m,o) for a,m,o in L if lo<=a<hi]
print("### T1 slots at 0x40a166: which object gets slot 0xc ?")
for a,m,o in A(0x40a160,0x40a1a0): print("  %x:\t%s\t%s"%(a,m,o))
print("\n### T2 duplicate dtor 0x5b3f50 vs 0x5b4630 (normalized, target-addressed)")
def body(lo,hi):
    out=[]
    for a,m,o in A(lo,hi):
        o=re.sub(r'0x[0-9a-f]+','IMM',o); out.append(m+'\t'+o)
    return out
x=body(0x5b3f50,0x5b3fb0); y=body(0x5b4630,0x5b4690)
print("  n=%d vs %d ; identical_upto_min=%s"%(len(x),len(y),x[:min(len(x),len(y))]==y[:min(len(x),len(y))]))
for i in range(max(len(x),len(y))):
    a=x[i] if i<len(x) else '-'; c=y[i] if i<len(y) else '-'
    if a!=c: print("    diff %d: %s || %s"%(i,a,c))
print("\n### T3 ebx usage inside live block 0x406b10..0x406cf8")
eb=[(hex(a),m,o) for a,m,o in A(0x406b10,0x406cf8) if '%ebx' in m+' '+o]
print("  ebx mentions:",len(eb), eb[:6])
print("  entry pushes:",[o for a,m,o in A(0x406b10,0x406b18) if m=='push'])
print("\n### T4 aligned dead vs live body (dead esp offsets +8)")
def toks(lo,hi,sh):
    out=[]
    for a,m,o in A(lo,hi):
        o=re.sub(r'(-?0x[0-9a-f]+)\(%esp\)',lambda mm:'%d(%%esp)'%(int(mm.group(1),16)+sh),o)
        o=re.sub(r'0x[0-9a-f]+','IMM',o)
        out.append(m+'\t'+o)
    return out
dl=toks(0x406de3,0x406e5a,8)   # skip 'sub $0x20,%esp'
lv=toks(0x406bce,0x406cf8,0)
print("  dead_body=%d live_tail=%d"%(len(dl),len(lv)))
i=j=hit=0; mism=[]
while i<len(dl) and j<len(lv):
    if dl[i]==lv[j]: hit+=1; i+=1; j+=1
    else:
        mism.append((dl[i],lv[j])); j+=1
print("  matched_in_order=%d/%d  mismatches=%d"%(hit,len(dl),len(mism)))
for a,c in mism[:6]: print("    dead: %-40s live: %s"%(a,c))
print("\n### T5 0x87beb8 initial dword and its target")
o=rva2off(0x87beb8); v=struct.unpack_from('<I',b,o)[0]
print("  0x87beb8 fileoff=0x%x init=0x%08x"%(o,v))
for a,m,o2 in A(v-6,v+14): print("   %x:\t%s\t%s"%(a,m,o2))
print("\n### T6 .detour section scan for the 5 claim addresses")
o2=0x497000; dat=b[o2:o2+0x3000]
for v2 in (0x406de0,0x4069f0,0x406a30,0x406a60,0x406a90,0x401000+0x3df38d):
    print("   0x%x in .detour bytes: %s"%(v2,dat.count(struct.pack('<I',v2))))
print("   .detour first 32 bytes:",dat[:32].hex())
print("   entrypoint RVA 0x%x -> VA 0x%x"%(pe.OPTIONAL_HEADER.AddressOfEntryPoint,D+pe.OPTIONAL_HEADER.AddressOfEntryPoint))
