import capstone,struct
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF=0x401000,0x1000
def f2o(a): return TOFF+(a-TVA)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True; md.skipdata=True
# four decode bodies: (name, entry, jmp-table)
BODIES=[('B1a',0x7c67c3,0x7c6b58),('B1b',0x7c6990,0x7c6b38),
        ('B2a',0x7c73c3,0x7c7778),('B2b',0x7c7788,0x7c7b3c)]
# actually B1a/B1b entries are the table entries; get from tables
tabs={0x7c6b58:4,0x7c6b38:8,0x7c7778:4,0x7c7758:8,0x7c7b3c:4,0x7c7b1c:8,0x7c7f10:4,0x7c7ef0:8}
for t,k in sorted(tabs.items()):
    print("table 0x%x:"%t,[hex(struct.unpack('<I',data[f2o(t)+4*j:f2o(t)+4*j+4])[0]) for j in range(k)])
print()
def summary(lo,hi,label):
    print("=== %s [0x%x,0x%x) ==="%(label,lo,hi))
    writes=[]; steps=[]; dec=[]; jmps=[]
    for i in md.disasm(data[f2o(lo):f2o(hi)],lo):
        o=i.op_str
        if i.mnemonic=='add' and (o.startswith('esi,') or o.startswith('edi,')): steps.append((i.address,o))
        if i.mnemonic=='dec' or (i.mnemonic=='sub' and o.startswith('ebp,')): dec.append((i.address,i.mnemonic,o))
        if i.mnemonic=='jmp' and 'dword ptr' in o and '*4' in o: jmps.append((i.address,o))
        if i.mnemonic in ('mov','or','add') and ('word ptr [edi' in o or 'byte ptr [edi' in o): writes.append((i.address,o))
    print("  loop steps:",[(hex(a),s) for a,s in steps])
    print("  counter ops:",[(hex(a),m,s) for a,m,s in dec])
    print("  indirect jmps:",[(hex(a),s) for a,s in jmps])
    print("  edi stores:",len(writes),[(hex(a),s) for a,s in writes][:3],"...",[(hex(a),s) for a,s in writes][-2:] if writes else "")
    print()
summary(0x7c67d0,0x7c699a,'B1 dispatcher-1 (cx=8?)')
summary(0x7c699a,0x7c6b00,'B1 dispatcher-2')
summary(0x7c73c3,0x7c75d4,'B2a entry 0x7c73c3')
summary(0x7c7788,0x7c7960,'B2b entry 0x7c7788')
