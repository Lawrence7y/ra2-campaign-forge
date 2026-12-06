import pefile, capstone, struct
PE='ra2bench/gamemd.exe'
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=open(PE,'rb').read()
def sec_of(va):
    for t in secs:
        if t[1]<=va<t[1]+t[2]: return t
def va2off(va):
    t=sec_of(va); return t[3]+(va-t[1])
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def lin(a0,a1):
    out=[]; a=a0
    while a<a1:
        o=va2off(a); got=False
        for ins in md.disasm(data[o:o+16],a):
            out.append((ins.address,ins.mnemonic,ins.op_str)); a=ins.address+ins.size; got=True; break
        if not got: a+=1
    return out
L=lin(0x6d0680,0x6d09b6)
print('=== all direct E8 calls in dispatcher with preceding global compare ===')
lastcmp=None
for a,m,o in L:
    if m=='cmp' and ('dword ptr [0x' in o or o.startswith('eax, 0x')): lastcmp=(a,o)
    if m=='call' and o.startswith('0x'):
        print('  call@%08x -> %-10s   cond: %s'%(a,o,lastcmp))
print('=== indirect calls ===')
for a,m,o in L:
    if m=='call' and o.startswith('dword ptr'): print('  %08x call %s'%(a,o))
print('=== card A claimed call targets existence ===')
for t in (0x731a30,0x730f30,0x730af0,0x730d60,0x730ea0,0x732950,0x7313a0,0x7311c0,0x7310d0,0x731af0):
    sec=sec_of(t)
    b=data[va2off(t):va2off(t)+8].hex() if sec and sec[0]=='.text' else None
    print('  %08x sec=%s bytes=%s'%(t,sec[0] if sec else None,b))
