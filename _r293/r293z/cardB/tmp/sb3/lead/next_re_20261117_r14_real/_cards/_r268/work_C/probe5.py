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
print("TOTAL_INSN",len(L))
def dump(lo,hi,label,maxn=80):
    sel=[(a,m,o) for a,m,o in L if lo<=a<hi]
    print("\n=== %s 0x%x..0x%x (%d) ==="%(label,lo,hi,len(sel)))
    tail=sel if len(sel)<=maxn else sel[:maxn//2]+[('..','..','')]+sel[-maxn//2:]
    for a,m,o in tail: print("  %x:\t%s\t%s"%(a,m,o) if a!='..' else "   ...")
dump(0x7cbeca,0x7cbf40,"iterator 0x7cbed3")
print("\n=== instruction just before the 4 nops preceding C2 targets ===")
for tgt in (0x4069f0,0x406a30,0x406a60,0x406a90):
    k=[i for i,(a,_,_) in enumerate(L) if a==tgt][0]
    ctx=[L[j] for j in range(k-6,k+1)]
    print(" target 0x%x:"%tgt)
    for a,m,o in ctx: print("    %x:\t%s\t%s"%(a,m,o))
print("\n=== 0x7edf50 neighbourhood (dword grid 0x7edf40..0x7edfc0) ===")
o=rva2off(0x7edf40); V=[struct.unpack_from('<I',b,o+4*i)[0] for i in range(32)]
for i,v in enumerate(V): print("  0x%x = 0x%08x intxt=%s"%(0x7edf40+4*i,v,intxt(v)))
print("\n=== tight vslot attribution ===")
def slots(glob):
    g='0x%x'%glob; res={}
    for i,(a,m,o) in enumerate(L):
        if g not in o: continue
        if re.search(r'0x%x[0-9a-f]'%glob,o): continue
        # look ahead up to 8 insns for call *0xNN(%reg)
        for j in range(i,min(i+9,len(L))):
            mm=L[j][2]
            r=re.search(r'call\s+\*(0x[0-9a-f]+)\(%',mm)
            if r:
                res.setdefault(r.group(1),[]).append(hex(a)); break
            if L[j][1]=='ret' or mm.startswith('call   0x'): break
    return res
for g in (0x87e89c,0x87e8a0):
    print("  global 0x%x slots:"%g)
    for k,v in sorted(slots(g).items(),key=lambda x:int(x[0],16)): print("     slot %s used at %s"%(k,v))
print("\n=== dead/live framing ===")
print(" last instrs before 0x406bc9 up to 24 back:")
k=[i for i,(a,_,_) in enumerate(L) if a==0x406bc9][0]
for j in range(k-24,k+2):
    a,m,o=L[j]; print("   %x:\t%s\t%s"%(a,m,o))
print("\n first instrs of block containing 0x406b60..:")
for a,m,o in L:
    if 0x406b20<=a<0x406b90: print("   %x:\t%s\t%s"%(a,m,o))
print("\n=== 0x87beb8 / 0x87e000.. file-backed check ===")
print("  .data raw end VA = 0x%x"%(0x400000+0x412000+0x402000+0x0))
dataraw=0x412000; print("  .data file-backed VA range 0x%x..0x%x"%(D+dataraw,D+dataraw+0x6c000))
for va in (0x87beb8,0x87e89c,0x87e880,0x87e8a0):
    print("   0x%x file_backed=%s"%(va,va<D+dataraw+0x6c000))
