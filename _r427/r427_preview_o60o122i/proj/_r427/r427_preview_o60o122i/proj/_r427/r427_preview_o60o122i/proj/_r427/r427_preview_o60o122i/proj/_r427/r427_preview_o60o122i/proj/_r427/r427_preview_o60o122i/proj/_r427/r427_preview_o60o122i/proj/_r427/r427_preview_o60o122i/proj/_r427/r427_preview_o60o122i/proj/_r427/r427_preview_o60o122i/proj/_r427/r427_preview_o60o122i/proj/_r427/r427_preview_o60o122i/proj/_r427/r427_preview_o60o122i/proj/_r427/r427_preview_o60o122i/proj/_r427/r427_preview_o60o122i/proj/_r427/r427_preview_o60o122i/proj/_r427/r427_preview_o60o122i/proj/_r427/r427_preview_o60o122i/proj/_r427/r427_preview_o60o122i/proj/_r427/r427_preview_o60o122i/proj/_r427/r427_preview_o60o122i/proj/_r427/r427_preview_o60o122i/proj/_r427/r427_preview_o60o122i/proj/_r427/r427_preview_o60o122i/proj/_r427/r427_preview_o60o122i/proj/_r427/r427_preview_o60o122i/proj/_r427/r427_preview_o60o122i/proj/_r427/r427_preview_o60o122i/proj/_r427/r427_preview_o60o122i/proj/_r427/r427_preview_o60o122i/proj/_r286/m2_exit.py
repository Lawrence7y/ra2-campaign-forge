import pefile, capstone, struct, json
PE='ra2bench/gamemd.exe'
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData) for s in pe.sections]
data=open(PE,'rb').read()
def sec_of(va):
    for n,vb,vs,pr in secs:
        if vb<=va<vb+vs: return (n,vb,vs,pr)
def va2off(va):
    n,vb,vs,pr=sec_of(va); return pr+(va-vb)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def dis(a0,a1):
    a=a0
    while a<a1:
        o=va2off(a); got=False
        for ins in md.disasm(data[o:o+16],a):
            print('  %08x %-20s %-7s %s'%(ins.address,ins.bytes.hex(),ins.mnemonic,ins.op_str)); a=ins.address+ins.size; got=True; break
        if not got: print('  %08x .byte %02x'%(a,data[o])); a+=1
print('=== 0x637a10 exit reader ===')
dis(0x637a10,0x637a9b)
print('=== callers (E8 & jmp E9) of wrappers 0x731a50 / 0x731a70 / 0x731a90 / 0x731a30 ===')
def callers(tgt):
    out=[]
    for n,vb,vs,pr in secs:
        b=data[pr:pr+vs]
        for i in range(len(b)-5):
            if b[i]==0xE8 and vb+i+5+struct.unpack_from('<i',b,i+1)[0]==tgt: out.append(('E8',n,vb+i))
            elif b[i]==0xE9 and vb+i+5+struct.unpack_from('<i',b,i+1)[0]==tgt: out.append(('E9',n,vb+i))
            elif b[i]==0x68 and struct.unpack_from('<I',b,i+1)[0]==tgt: out.append(('push',n,vb+i))
    return out
for t in (0x731a50,0x731a70,0x731a90,0x731a30,0x63a120,0x750920):
    c=callers(t)
    print('  %08x n=%d %s'%(t,len(c),' '.join('%s%s:%08x'%(a[0],a[1][1:],a[2]) for a in c[:12])))
print('=== symbols for interesting addrs ===')
d=json.load(open('out/reverse/symbols.json'))
cl=d.get('classes')
print(' classes type',type(cl), (len(cl) if hasattr(cl,'__len__') else ''))
import re
txt=json.dumps(d)
for t in ('0x6379c0','0x637a10','0xac4cf4','0x731a50','0x750920','0x63a120','0x6d1770','0x723ea0'):
    print('  ',t, t in txt or t.replace('0x','0X').upper() in txt.upper())
