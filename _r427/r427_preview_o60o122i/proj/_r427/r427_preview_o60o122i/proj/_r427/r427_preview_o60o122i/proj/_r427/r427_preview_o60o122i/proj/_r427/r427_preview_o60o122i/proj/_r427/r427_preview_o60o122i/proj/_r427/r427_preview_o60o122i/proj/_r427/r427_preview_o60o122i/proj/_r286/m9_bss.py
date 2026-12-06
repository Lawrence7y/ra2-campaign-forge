import pefile, capstone, struct
PE='ra2bench/gamemd.exe'
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[]
for s in pe.sections:
    secs.append((s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData))
data=open(PE,'rb').read()
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def sec_of(va):
    for t in secs:
        if t[1]<=va<t[1]+t[2]: return t
def va2off(va):
    t=sec_of(va); return t[3]+(va-t[1])
def off2va(off):
    for t in secs:
        if t[3]<=off<t[3]+t[4]: return t[1]+(off-t[3])
def contained(va):
    # anchored decode: try back offsets 0..7, pick instruction containing va
    for back in range(0,8):
        s=va-back
        t=sec_of(s)
        if not t or t[0]!='.text': continue
        o=va2off(s)
        for ins in md.disasm(data[o:o+16],s):
            if ins.address<=va<ins.address+ins.size: return ins
            break
    return None
def classify(ins,tgt):
    if ins is None: return '?'
    kind='?'
    for i,op in enumerate(ins.operands):
        if op.type==capstone.x86.X86_OP_MEM and op.mem.disp==tgt and op.mem.base==0 and op.mem.index==0:
            if i==0 and ins.mnemonic not in ('cmp','test','push'): kind='W'
            elif i==0: kind='R'
            else: kind='R'
            break
    if kind=='?' and ins.mnemonic=='lea': kind='LEA'
    return kind
print('=== scan BSS dword range 0xb0c1b0..0xb0cd30 for references in .text ===')
res={}
for v in range(0xb0c1b0,0xb0cd30,4):
    tb=struct.pack('<I',v); occ=[]; off=0
    while True:
        i=data.find(tb,off)
        if i<0: break
        occ.append(i); off=i+1
    if not occ: continue
    sites=[]
    for o in occ:
        va=off2va(o)
        if va is None: continue
        t=sec_of(va)
        if not t or t[0]!='.text': continue
        ins=contained(va)
        if ins is None: continue
        k=classify(ins,v)
        sites.append((ins.address,ins.mnemonic,ins.op_str,k))
    if sites: res[v]=sites
for v in sorted(res):
    kinds={}
    for s in res[v]: kinds[s[3]]=kinds.get(s[3],0)+1
    print('  %08x n=%d %s'%(v,len(res[v]),kinds))
    for s in res[v][:6]:
        print('       %08x %-7s %-34s %s'%(s[0],s[1],s[2],s[3]))
