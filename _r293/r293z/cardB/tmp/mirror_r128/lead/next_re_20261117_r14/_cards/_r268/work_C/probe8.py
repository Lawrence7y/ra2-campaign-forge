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
pat=re.compile(r'^\s*([0-9a-f]+):\t(\S+)\s*(.*)$')
L=[]
for line in open(DIS,'r',errors='replace'):
    m=pat.match(line)
    if m: L.append((int(m.group(1),16),m.group(2),m.group(3)))
A=lambda lo,hi: [(a,m,o) for a,m,o in L if lo<=a<hi]
print("### (a) full window 0x40a120..0x40a1e0")
for a,m,o in A(0x40a120,0x40a1e0): print("  %x:\t%s\t%s"%(a,m,o))
print("\n### (a2) 0x40a7a0..0x40a7c0")
for a,m,o in A(0x40a790,0x40a7c8): print("  %x:\t%s\t%s"%(a,m,o))
print("\n### (b) 0x5b3f50..0x5b3fb0 vs 0x5b4630..")
for a,m,o in A(0x5b3f50,0x5b3fb8): print("  %x:\t%s\t%s"%(a,m,o))
print("\n### (b2) 0x5b45c0 head")
for a,m,o in A(0x5b45c0,0x5b4630): print("  %x:\t%s\t%s"%(a,m,o))
print("\n### (c) byte-substring counts")
for name,pat2 in (("0x406de0",b'\xe0\x6d\x40\x00'),("0x4069f0",b'\xf0\x69\x40\x00'),("0x7cbdaf",b'\xaf\xbd\x7c\x00')):
    print("  %s raw byte occurrences=%d"%(name,b.count(pat2)))
print("\n### (d) nop-run before C2 targets")
for t in (0x4069f0,0x406a30,0x406a60,0x406a90):
    o=rva2off(t); k=0
    while b[o-1-k]==0x90: k+=1
    prev=[(a,m,o2) for a,m,o2 in L if a<t][-1]
    print("  0x%x prev_nop_run=%d nop_bytes=0x90 prev_insn=0x%x %s %s prior_byte=0x%02x"%(t,k,prev[0],prev[1],prev[2],b[o-1]))
print("\n### (e) shifted-window monotonicity")
o=rva2off(0x812000); W=[struct.unpack_from('<I',b,o+4*i)[0] for i in range(3945)]
for sh in (0,-4,4):
    o2=rva2off(0x812000+sh); P=[struct.unpack_from('<I',b,o2+4*i)[0] for i in range(3945)]
    inc=sum(1 for i in range(3944) if P[i]<P[i+1])
    print("  shift %+d: txt=%d zero=%d incr_pairs=%d/3944 first=0x%x last=0x%x"%(sh,sum(1 for v in P if intxt(v)),sum(1 for v in P if v==0),inc,P[0],P[-1]))
print("\n### (f) live/dead shifted alignment diff")
def toks(lo,hi,shift):
    out=[]
    for a,m,o in L:
        if lo<=a<hi:
            o=re.sub(r'(-?0x[0-9a-f]+)\(%esp\)',lambda mm:'%d(%%esp)'%(int(mm.group(1),16)+shift),o)
            out.append(m+'\t'+o)
    return out
live=toks(0x406bc9,0x406cf8,0); dead=toks(0x406de0,0x406e5a,8)
print("  live_insns=%d dead_insns=%d"%(len(live),len(dead)))
i=j=0; same=0; sub=[]
while i<len(dead) and j<len(live):
    if dead[i]==live[j]: same+=1; i+=1; j+=1
    else: sub.append((hex(0x406de0+i*1),dead[i],live[j])); break
print("  first_divergence:",sub[:1])
print("  dead sequence vs live subsequence match check (greedy):")
i=j=0; hits=0; miss=0
while i<len(dead) and j<len(live):
    if dead[i]==live[j]: hits+=1; i+=1; j+=1
    else: miss+=1; j+=1
print("    matched=%d/%d  skipped_in_live=%d  dead_unmatched=%d"%(hits,len(dead),miss,len(dead)-hits))
print("  live prologue 0x406b10..0x406b20:",toks(0x406b10,0x406b20,0))
print("  registers pushed at entry:",[o for a,m,o in A(0x406b10,0x406b22) if m=='push'])
print("  all calls to 0x7cbdaf (drv):",[(hex(a)) for a,m,o in L if '0x7cbdaf' in o and m=='call'])
print("  table base 0x812000 referenced at:",[(hex(a),m,o) for a,m,o in L if '0x812000' in o])
print("\n### 0x7cd8b4 enclosing function search backwards for prologue")
k=[i for i,(a,_,_) in enumerate(L) if a==0x7cd8b4][0]
for j in range(k-14,k+4):
    a,m,o=L[j]; print("   %x:\t%s\t%s"%(a,m,o))
