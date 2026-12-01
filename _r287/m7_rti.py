# R287：TabClass 0x5518 视图虚表 COL 实证 + ShapeButtonClass 槽 vtable + [vtbl+0x48] 实现者 0x4e1960
import pefile, struct, capstone
PE='ra2bench/gamemd.exe'; raw=open(PE,'rb').read()
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for t in secs:
        if t[1]<=va<t[1]+t[2]: return t
def va2off(va):
    t=sec_of(va); return None if t is None else t[3]+(va-t[1])
def rd(va,n):
    o=va2off(va); return raw[o:o+n]
def dw(va): return struct.unpack('<I',rd(va,4))[0]
def sw(va): return struct.unpack('<i',rd(va,4))[0]
def cstr(va):
    o=va2off(va)
    if o is None: return None
    e=raw.find(b'\0',o); return raw[o:e].decode('latin1','replace')
def secname(va):
    t=sec_of(va); return t[0] if t else 'NONE'
t0,t1=0x401000,0x401000+0x3e0000
def colchain(vt):
    cp=dw(vt-4)
    print('VT',hex(vt),'COL',hex(cp),secname(cp))
    sig,off,cdo,ptd,pcd=[dw(cp+4*i) for i in range(5)]
    print('  sig',hex(sig),'offset',hex(off),'=',off,'cdOffset',hex(cdo))
    print('  pTD',hex(ptd),cstr(ptd+8),' pCHD',hex(pcd),secname(pcd))
    ch=[dw(pcd+4*i) for i in range(5)]
    print('  CHD sig',hex(ch[0]),'attr',hex(ch[1]),'numBase',ch[2],'pBCA',hex(ch[3]))
    pBCA=ch[3]
    names=[]
    if sec_of(pBCA) and 0<ch[2]<20:
        for i in range(ch[2]):
            bco=dw(pBCA+4*i); btd=dw(bco)
            md_,pm,vd=sw(bco+8),sw(bco+0xc),sw(bco+0x10)
            attr=dw(bco+0x14)
            names.append((cstr(btd+8) if sec_of(btd) else hex(btd),md_,pm,vd,hex(attr),hex(bco)))
    for n in names: print('   base:',n)
    return off
print('=== TabClass 0x5518 view vtable ===')
colchain(0x7edfac)
print()
print('=== command slot element vtable 0x7e8088 ===')
colchain(0x7e8088)
print()
print('=== 0x805ea0 (vtable slot1 value) 处内容 ===')
for a in range(0x805e90,0x805ec0,4): print(hex(a),hex(dw(a)),secname(dw(a)))
print()
print('=== [vtbl+0x48] 实现者 0x4e1960 ===')
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def dec(a0,a1):
    out=[];a=a0
    while a<a1:
        o=va2off(a); got=False
        for ins in md.disasm(raw[o:o+16],a):
            out.append((ins.address,ins.size,ins.mnemonic,ins.op_str)); a=ins.address+ins.size; got=True; break
        if not got: break
    return out
for a,s,m,o in dec(0x4e1960,0x4e19a0): print('  ',hex(a),m,o)
print()
print('=== 0x6d0a20 (vtable slot 18 / off 0x48 of 0x7edfac) 与 0x4e1960 关系 ===')
for a,s,m,o in dec(0x6d0a20,0x6d0a50): print('  ',hex(a),m,o)
