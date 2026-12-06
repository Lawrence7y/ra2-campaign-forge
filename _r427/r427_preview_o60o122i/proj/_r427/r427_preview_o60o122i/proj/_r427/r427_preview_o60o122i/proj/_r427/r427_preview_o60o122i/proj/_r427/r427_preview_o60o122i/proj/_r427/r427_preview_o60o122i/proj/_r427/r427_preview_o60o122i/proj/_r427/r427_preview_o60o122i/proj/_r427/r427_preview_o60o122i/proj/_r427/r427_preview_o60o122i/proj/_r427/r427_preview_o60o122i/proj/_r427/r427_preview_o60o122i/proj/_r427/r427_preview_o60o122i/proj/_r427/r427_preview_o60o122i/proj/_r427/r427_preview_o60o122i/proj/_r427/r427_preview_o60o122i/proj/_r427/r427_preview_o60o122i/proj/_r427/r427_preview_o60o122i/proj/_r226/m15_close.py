import capstone,hashlib,re,struct
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
# A) factory body 0x7c2590: length, first ret, stores through out-param [esp+0x10]
body=[]
for i in md.disasm(data[f2o(0x7c2590):f2o(0x7c2590)+1400],0x7c2590):
    body.append(i)
    if i.mnemonic.startswith('ret'): break
print("=== factory 0x7c2590: %d insns, len %d B, first ret %08x"%(len(body),body[-1].address+body[-1].size-0x7c2590,body[-1].address))
print("  out-param [esp+0x10] uses:")
for i in body:
    if '[esp + 0x10]' in i.op_str: print("    %08x %-16s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print("  dword[eax] stores:")
for i in body:
    if i.op_str.startswith('dword ptr [eax]') and i.mnemonic=='mov': print("    %08x %-16s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
# B) enclosing fn of 0x7597b4
LO,HI=0x758000,0x75a200
ins=list(md.disasm(data[f2o(LO):f2o(HI)],LO))
starts=[]
for k,i in enumerate(ins):
    if i.mnemonic.startswith('ret'):
        j=k+1;n=0
        while j<len(ins) and ins[j].mnemonic=='nop': n+=1;j+=1
        if n>=1 and j<len(ins): starts.append(ins[j].address)
for s in (0x7597b4,0x759ac8,0x759b47,0x759d2a,0x759dde,0x759e34):
    p=[x for x in starts if x<=s]
    print("  site %08x -> enclosing %08x"%(s,p[-1]))
print()
# C) imm32 0x7dc occurrences in .text
pat=struct.pack('<I',0x7dc); seg=data[0x1000:0x1000+0x3e0000]
hits=[]; st=0
while True:
    i=seg.find(pat,st)
    if i<0: break
    hits.append(0x401000+i); st=i+1
print("  0x7dc imm32 raw occurrences in .text:",len(hits),['%08x'%x for x in hits[:20]])
aligned=[]
for h in hits:
    for i in md.disasm(data[f2o(h-8):f2o(h)+8],h-8):
        if i.address<i.address+i.size and i.address<=h<i.address+i.size and i.mnemonic=='push':
            aligned.append((i.address,i.mnemonic+' '+i.op_str))
print("  of which are push imm:",len(aligned),['%08x'%a for a,b in aligned])
print()
print("=== allocator callee 0x7c9430 head ===")
for i in list(md.disasm(data[f2o(0x7c9430):f2o(0x7c9430)+48],0x7c9430))[:12]:
    print("  %08x %-16s %-7s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
