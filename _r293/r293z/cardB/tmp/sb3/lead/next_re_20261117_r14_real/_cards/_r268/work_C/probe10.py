import re,struct,random,pefile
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
start=set()
for line in open(DIS,'r',errors='replace'):
    m=pat.match(line)
    if m: start.add(int(m.group(1),16))
print("### table targets that are disassembly instruction boundaries")
o=rva2off(0x812000); T=[struct.unpack_from('<I',b,o+4*i)[0] for i in range(3945)]
tt=[v for v in T[1:]]
print("  targets=%d boundary_hits=%d boundary_miss=%d"%(len(tt),sum(1 for v in tt if v in start),sum(1 for v in tt if v not in start)))
print("  miss_list:",[hex(v) for v in tt if v not in start][:10])
PB={0x90,0xc3,0xc2,0xcc,0x00}
cnt=0; bad=[]
for v in tt:
    oo=rva2off(v); pb=b[oo-1]
    if pb in PB: cnt+=1
    else: bad.append((hex(v),hex(pb)))
print("  preceding_byte_in_(c3,c2,90,cc,00)=%d/%d  others=%s"%(cnt,len(tt),bad[:6]))
print("\n### extra seeds for control 3 (random .data dwords)")
for sd in (20261117,42,7):
    random.seed(sd); sel=[random.randrange(0,0x6c000//4) for _ in range(500)]
    o2=rva2off(0x812000); v=[struct.unpack_from('<I',b,o2+4*i)[0] for i in sel]
    print("  seed=%d in_text=%d/500 (%.1f%%)"%(sd,sum(1 for x in v if intxt(x)),100*sum(1 for x in v if intxt(x))/500))
print("\n### 0x7edf54..0x7edff0 in-.text-range dwords (C5 clause check)")
o3=rva2off(0x7edf54); W=[struct.unpack_from('<I',b,o3+4*i)[0] for i in range(40)]
hit=[(hex(0x7edf54+4*i),hex(v)) for i,v in enumerate(W) if intxt(v)]
print("  total=%d in_text_range=%d sites=%s"%(len(W),len(hit),hit))
print("  slot1 value=0x%08x"%W[0])
print("\n### 0x87e8a0 slot 0x08 site check")
for line in open(DIS,'r',errors='replace'):
    if line.startswith('  40a23') or line.startswith('  40a24') or line.startswith('  40a25'): print("  "+line.rstrip())
