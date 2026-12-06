import capstone,hashlib,re,struct
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True; md.skipdata=True
def body(entry,limit=1200):
    out=[]
    for i in md.disasm(data[f2o(entry):f2o(entry)+limit],entry):
        out.append(i)
        if i.mnemonic.startswith('ret'): break
    return out
def report(entry,tag):
    ins=body(entry)
    end=ins[-1].address+ins[-1].size
    print("=== %s entry %08x body %d B first ret %08x (insns %d)"%(tag,entry,end-entry,ins[-1].address,len(ins)))
    calls=[]; slots=[]; fields={}
    for i in ins:
        s=i.mnemonic+' '+i.op_str
        if i.mnemonic in ('call','jmp'):
            if i.op_str.startswith('0x'):
                calls.append((i.address,int(i.op_str,16)))
            else:
                slots.append((i.address,s))
        for m in re.finditer(r'\[(\w+)([^\]]*)\]', i.op_str):
            base=m.group(1); rest=m.group(2)
            mm=re.search(r'\+\s*(0x[0-9a-f]+)',rest)
            if base in('esi','ecx','eax','edx','ebx','edi') and mm:
                off=int(mm.group(1),16)
                fields.setdefault(off,[]).append(i.address)
    print("  direct call targets:", ['%08x->%08x'%c for c in calls])
    print("  indirect call/jmp:", ['%08x %s'%s for s in slots])
    print("  obj field touches (off: sites):")
    for off in sorted(fields):
        print("     +0x%03x  %d sites %s"%(off,len(fields[off]),['%08x'%x for x in fields[off]][:6]))
    return ins
il=report(0x7c2d00,'consumer-A')
report(0x7c3750,'consumer-B')
print()
print("=== context before two slot calls in 0x7c2d00 ===")
for a in (0x7c2f17,0x7c301c):
    print("  site %08x  prev12: %s"%(a,data[f2o(a)-12:f2o(a)].hex()))
