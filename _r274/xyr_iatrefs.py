import pefile,struct,collections
d=open('ra2bench/XYR.dll','rb').read()
pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
# build IAT slot -> name map
slot={}
for m in pe.DIRECTORY_ENTRY_IMPORT:
    for i in m.imports:
        slot[i.address]=(m.dll.decode(), i.name.decode() if i.name else 'ord%d'%i.ordinal)
text=pe.sections[0]
tb=d[text.PointerToRawData:text.PointerToRawData+text.SizeOfRawData]
tbase=ib+text.VirtualAddress
# exact instruction-form scan: ff 15 <abs32> (call [mem]) and ff 25 <abs32> (jmp [mem])
refs=collections.defaultdict(list)
n=len(tb)
i=0
while i<n-6:
    if tb[i]==0xff and tb[i+1] in (0x15,0x25):
        v=struct.unpack_from('<I',tb,i+2)[0]
        if v in slot: refs[v].append((tbase+i, 'call' if tb[i+1]==0x15 else 'jmp'))
    i+=1
print('=== exact ff15/ff25 IAT refs (%d slots referenced of %d) ==='%(len(refs),len(slot)))
for v in sorted(slot):
    tag=slot[v]
    r=refs.get(v,[])
    print('%-10s %-28s %#010x n=%d %s'%(tag[0][:10],tag[1],v,len(r),[hex(a) for a,_ in r[:6]]))
print()
print('=== unreferenced slots ===')
for v in sorted(slot):
    if v not in refs: print('  ',hex(v),slot[v])
