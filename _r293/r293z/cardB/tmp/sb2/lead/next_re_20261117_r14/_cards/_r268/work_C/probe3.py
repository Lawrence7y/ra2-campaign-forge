import re,pefile,struct
DIS='/tmp/r268_text.dis'; EXE='/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
b=open(EXE,'rb').read(); pe=pefile.PE(EXE,fast_load=True); D=0x400000
pat=re.compile(r'^\s*([0-9a-f]+):\t')
ranges=[(0x7cbd90,0x7cbec0),(0x5b4630,0x5b4720),(0x406bc9,0x406de0),(0x406de0,0x407000),(0x409460,0x4094c0),(0x7c89d0,0x7c89f0),(0x7c8b30,0x7c8b50)]
buf={r:[] for r in ranges}
for line in open(DIS,'r',errors='replace'):
    m=pat.match(line)
    if not m: continue
    a=int(m.group(1),16)
    for lo,hi in ranges:
        if lo<=a<hi: buf[(lo,hi)].append(line.rstrip())
for lo,hi in ranges:
    print("\n=== 0x%x .. 0x%x (%d lines) ==="%(lo,hi,len(buf[(lo,hi)])))
    L=buf[(lo,hi)]
    if len(L)>60: print("\n".join(L[:30])); print("   ... [%d lines omitted] ..."%(len(L)-60)); print("\n".join(L[-30:]))
    else: print("\n".join(L))
print("\n=== data 0x815da4..0x815dd0 ===")
def rva2off(va):
    r=va-D
    for s in pe.sections:
        if s.VirtualAddress<=r<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData):
            return s.PointerToRawData+r-s.VirtualAddress
o=rva2off(0x815da4)
print("off",hex(o),[(hex(0x815da4+4*i),hex(struct.unpack_from('<I',b,o+4*i)[0])) for i in range(11)])
print("0x87beb8 init:",hex(struct.unpack_from('<I',b,rva2off(0x87beb8))[0]),"0x87be00:",hex(struct.unpack_from('<I',b,rva2off(0x87be00))[0]))
print("\n=== IMPORT table (IAT RVA -> name), focus 0x7e1050 ===")
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
tgt=0x7e1050
for e in pe.DIRECTORY_ENTRY_IMPORT:
    dll=e.dll.decode(); base=0
    names=[]
    for imp in e.imports:
        names.append((imp.address, imp.name.decode() if imp.name else 'ord%d'%imp.ordinal))
    print("DLL",dll,"thunk_range 0x%x..0x%x n=%d"%(names[0][0],names[-1][0],len(names)))
    for a,n in names:
        if a==tgt: print("  MATCH 0x%x -> %s!%s"%(a,dll,n))
