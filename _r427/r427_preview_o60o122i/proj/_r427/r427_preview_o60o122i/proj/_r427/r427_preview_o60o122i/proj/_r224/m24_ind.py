import capstone,struct,hashlib
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF,TRSZ=0x401000,0x1000,0x3e0000
buf=data[TOFF:TOFF+TRSZ]
def f2o(a): return TOFF+(a-TVA)
fails=[]
def chk(n,c,d=''):
    print(('PASS' if c else 'FAIL'),n,d)
    if not c: fails.append(n)
chk('S0 sha256',hashlib.sha256(data).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
print("=== all 'call/jmp dword ptr [reg + 0x784]' or [reg + 0x788] over whole .text (lite) ===")
rd=[0x784,0x788]
hits={0x784:[],0x788:[]}
for i in md.disasm(buf,TVA):
    o=i.op_str
    if 'dword ptr [' not in o: continue
    if i.mnemonic not in ('call','jmp'): continue
    for r in rd:
        if ('+ 0x%x]'%r) in o: hits[r].append((i.address,i.bytes.hex(),i.mnemonic,o))
for r in rd:
    print("  offset 0x%x : %d sites"%(r,len(hits[r])))
    for a,b,m,o in hits[r]: print("     %08x %-22s %s %s"%(a,b,m,o))
print()
print("=== all stores to [reg+0x784] / [reg+0x788] (mov dword ptr [...], src) ===")
for i in md.disasm(buf,TVA):
    o=i.op_str
    if i.mnemonic!='mov' or 'dword ptr [' not in o or ', ' not in o: continue
    dst=o.split(', ')[0]
    for r in rd:
        if ('+ 0x%x]'%r) in dst and '*' not in dst:
            print("     %08x %-22s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,o))
print()
chk('S1 indirect-call sites through 0x784 exist', len(hits[0x784])>0, str(len(hits[0x784])))
chk('S2 indirect-call sites through 0x788 exist', len(hits[0x788])>0, str(len(hits[0x788])))
print("FAIL count:",len(fails),fails)
