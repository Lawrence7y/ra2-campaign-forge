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
def occ(v):
    pat2=struct.pack('<I',v); out=[]; i=0
    while True:
        j=b.find(pat2,i)
        if j<0: break
        out.append(j); i=j+1
    return out
print("### vtable 0x7edf50 data-ref sites (VA=0x400000+off for .text)")
for o in occ(0x7edf50): print("   fileoff 0x%x -> VA 0x%x"%(o,D+o))
print("### 0x5b4630 occurrences (file-wide unaligned):",[hex(o) for o in occ(0x5b4630)])
print("\n### context of the other 0x7edf50 immediate sites")
for va in (0x5b3c54,0x5b3f5b,0x5b463b):
    print("  -- 0x%x"%va)
    for a,mn,ops in L:
        if va-0x20<=a<va+0x18: print("     %x:\t%s\t%s"%(a,mn,ops))
print("\n### dead block boundary 0x406e50..0x406f20")
for a,mn,ops in L:
    if 0x406e50<=a<0x406f20: print("   %x:\t%s\t%s"%(a,mn,ops))
print("\n### normalized body diff: live 0x406bc9.. vs dead 0x406de0..")
def norm(lo,hi):
    out=[]
    for a,mn,ops in L:
        if lo<=a<hi:
            o=re.sub(r'0x[0-9a-f]+\(' ,'ESP(',ops)
            o=re.sub(r'\(%esp\)','(ESP)',o)
            o=re.sub(r'-?0x[0-9a-f]+\(%esp\)','OFF(%esp)',o)
            out.append(mn+" "+o)
    return out
A=norm(0x406bc9,0x406cf0); B=norm(0x406de0,0x406e5a)
print("  live_insns=%d dead_insns=%d"%(len(A),len(B)))
k=0
while k<min(len(A),len(B)) and A[k]==B[k]: k+=1
print("  identical_prefix_normalized=%d"%k)
for i in range(min(k+4,max(len(A),len(B)))):
    x=A[i] if i<len(A) else '-'; y=B[i] if i<len(B) else '-'
    print("    %2d | %-46s | %s"%(i,x,y))
print("\n### 0x7cd8b4 caller of 0x7cbdaf: enclosing function head")
k=[i for i,(a,_,_) in enumerate(L) if a==0x7cd8b4][0]
for j in range(max(0,k-22),k+8):
    a,mn,ops=L[j]; print("   %x:\t%s\t%s"%(a,mn,ops))
print("\n### search any 'mov $0x406de0' / indirect table containing 0x406de0 (all byte alignments)")
v=occ(0x406de0); print("   dword occurrences:",len(v))
print("   byte-substring occurrences of b'e0 6d 40 00':",b.count(b'\xe0\x6d\x40\x00'))
print("\n### 0x7cbdaf / 0x7cbed3 also referenced as data?")
for g in (0x7cbdaf,0x7cbed3,0x4069f0,0x406de0):
    print("   0x%x dword_occ=%d"%(g,len(occ(g))))
