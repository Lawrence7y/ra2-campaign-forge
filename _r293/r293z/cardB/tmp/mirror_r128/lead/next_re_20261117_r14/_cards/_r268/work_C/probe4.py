import re,struct,pefile
DIS='/tmp/r268_text.dis'; EXE='/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
b=open(EXE,'rb').read(); pe=pefile.PE(EXE,fast_load=True); D=0x400000
TEXT_HI=0x401000+0x3df38d
def intxt(v): return 0x401000<=v<TEXT_HI
def rva2off(va):
    r=va-D
    for s in pe.sections:
        if s.VirtualAddress<=r<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData):
            return s.PointerToRawData+r-s.VirtualAddress
print("### import thunk resolution")
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
for e in pe.DIRECTORY_ENTRY_IMPORT:
    for imp in e.imports:
        if imp.address in (0x7e11f4,0x7e11c4,0x7e1214,0x7e1048,0x7e1050,0x7e11f4):
            print("  IAT 0x%x -> %s!%s"%(imp.address,e.dll.decode(),imp.name.decode() if imp.name else 'ord%d'%imp.ordinal))
print("\n### table entries 0x406800..0x407200 (index: value)")
o=rva2off(0x812000); T=[struct.unpack_from('<I',b,o+4*i)[0] for i in range(3945)]
for i,v in enumerate(T):
    if 0x406800<=v<0x407200: print("  [%d] 0x%x"%(i,v))
print("  table_contains_0x406de0:",sum(1 for v in T if v==0x406de0)," table_contains_0x406bc9:",sum(1 for v in T if v==0x406bc9))
print("  tableaddr_of_dup:", [ (i,hex(v)) for i,v in enumerate(T) if v in (0x406b90,0x406b80,0x406ba0,0x406bc0,0x406bd0)])
print("\n### pseudo-table monotonic check")
for base in (0x81a000,0x81c000,0x812000):
    o2=rva2off(base); P=[struct.unpack_from('<I',b,o2+4*i)[0] for i in range(3945)]
    txt=sum(1 for v in P if intxt(v)); inc=sum(1 for i in range(len(P)-1) if P[i]<P[i+1])
    print("  base 0x%x txt=%d incr_pairs=%d/3944 zero=%d"%(base,txt,inc,sum(1 for v in P if v==0)))
print("\n### data-dword occurrences of globals")
for v in (0x87e89c,0x87e8a0,0x87e880,0x7edf50,0x7e1b0c):
    pat=struct.pack('<I',v); offs=[]; i=0
    while True:
        j=b.find(pat,i)
        if j<0: break
        offs.append(j); i=j+1
    print("  0x%08x file_occ=%d first=%s"%(v,len(offs),[hex(x) for x in offs[:5]]))
print("\n### 0x7e1b0c first 8 dwords (base-class vtable?)")
o3=rva2off(0x7e1b0c); v=[struct.unpack_from('<I',b,o3+4*i)[0] for i in range(8)]
print("  ",[hex(x) for x in v],"in_text:",[intxt(x) for x in v])
print("\n### refs to 0x87e89c / 0x87e8a0 in .text with following call-vslot context")
pat=re.compile(r'^\s*([0-9a-f]+):\t(\S+)\s*(.*)$')
lines=[]
for line in open(DIS,'r',errors='replace'):
    m=pat.match(line)
    if m: lines.append((int(m.group(1),16),m.group(2),m.group(3)))
idx={a:i for i,(a,_,_) in enumerate(lines)}
for g in (0x87e89c,0x87e8a0):
    s='0x%x'%g; hits=[i for i,(a,mn,ops) in enumerate(lines) if s in ops and not re.search(r'0x%x[0-9a-f]'%g,ops)]
    print("  global 0x%x: %d instructions reference it"%(g,len(hits)))
    for i in hits:
        a,mn,ops=lines[i]; ctx=[]
        for j in range(i,min(i+10,len(lines))):
            a2,mn2,ops2=lines[j]
            if mn2=='call' and re.search(r'\*0x[0-9a-f]+\(%',ops2): ctx.append(ops2)
            if mn2=='ret': break
        print("    0x%x %s %s   -> vslot calls ahead: %s"%(a,mn,ops,ctx))
print("\n### 0x5b467c..0x5b46e0 (destructor tail)")
for a,mn,ops in lines:
    if 0x5b467c<=a<0x5b46e0: print("  %x:\t%s\t%s"%(a,mn,ops))
print("\n### dead-function sibling search: 0x5622 store forms")
for i,(a,mn,ops) in enumerate(lines):
    if '0x5622,' in ops and 'movl' in mn: print("  0x%x %s %s  (esp_off=%s)"%(a,mn,ops,re.search(r',(0x[0-9a-f]+)\(%esp\)',ops).group(1) if re.search(r',(0x[0-9a-f]+)\(%esp\)',ops) else '?'))
print("\n### live 0x406b80..0x406bd0 prologue")
for a,mn,ops in lines:
    if 0x406b80<=a<0x406bd0: print("  %x:\t%s\t%s"%(a,mn,ops))
print("\n### instruction counts")
def cnt(lo,hi): return sum(1 for a,_,_ in lines if lo<=a<hi)
print("  live 0x406bc9..0x406dd1:",cnt(0x406bc9,0x406dd1)," dead 0x406de0..0x406e5a:",cnt(0x406de0,0x406e5a))
