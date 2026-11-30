import pickle,pefile,struct,re,json,bisect
from collections import Counter
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
p=pefile.PE('ra2bench/gamemd.exe'); base=p.OPTIONAL_HEADER.ImageBase
vas=[v for v,b,t in ins]
def dump(va,n,label=''):
    k=bisect.bisect_left(vas,va); print("--- %s %08x ---"%(label,vas[k]))
    for j in range(n): print("%08x %s"%(ins[k+j][0],ins[k+j][2]))
print("=== callers of 0x7c5ef0 (writer of ctrl cache) ===")
c=[('%08x'%v) for i,(v,b,t) in enumerate(ins) if t.strip()=='call   0x7c5ef0']
print("  count=%d %s"%(len(c),c[:10]))
print("=== any code setting RC=chop: search imm 0x0e7f / 0x0c7f / 0x0a7f / 0x03xx patterns in cw context ===")
hexes=Counter()
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    if ts.startswith('fldcw') or 'fstcw' in ts or 'fnstcw' in ts or 'fstsw' in ts:
        hexes[ts.split(None,1)[0]]+=1
print("  cw op hist:",dict(hexes))
print("=== raw imm32 0x00000e7f / 0x00000c7f / 0x0000037f occurrences in .text ===")
tb=p.get_data(0x1000,p.sections[0].SizeOfRawData)
for val in (0x0e7f,0x0c7f,0x0a7f,0x027f,0x037f,0x0e7e):
    pat=struct.pack('<I',val); occ=[];i=tb.find(pat)
    while i!=-1: occ.append(0x401000+i); i=tb.find(pat,i+1)
    print("  0x%04x -> %d %s"%(val,len(occ),['%08x'%x for x in occ[:6]]))
print("=== 0x7cf390 / 0x7cf3a5 / 0x7cf3d5 helpers (CRT fpu control) ===")
dump(0x7cf390,18,'7cf390')
dump(0x7cf3a5,16,'7cf3a5')
print("=== does startup table contain 0x7c5ef0 / a cw-init func? (call target reachability) ===")
data=p.get_data(p.sections[2].VirtualAddress,min(p.sections[2].SizeOfRawData,0x6c000))
words={struct.unpack('<I',data[o:o+4])[0] for o in range(0,len(data)-3,4)}
for t in (0x7c5ef0,0x7c5f00,0x4cad50,0x4cade0,0x4cac40,0x7c8fb0):
    print("  %08x in .data dword pool: %s"%(t,t in words))
