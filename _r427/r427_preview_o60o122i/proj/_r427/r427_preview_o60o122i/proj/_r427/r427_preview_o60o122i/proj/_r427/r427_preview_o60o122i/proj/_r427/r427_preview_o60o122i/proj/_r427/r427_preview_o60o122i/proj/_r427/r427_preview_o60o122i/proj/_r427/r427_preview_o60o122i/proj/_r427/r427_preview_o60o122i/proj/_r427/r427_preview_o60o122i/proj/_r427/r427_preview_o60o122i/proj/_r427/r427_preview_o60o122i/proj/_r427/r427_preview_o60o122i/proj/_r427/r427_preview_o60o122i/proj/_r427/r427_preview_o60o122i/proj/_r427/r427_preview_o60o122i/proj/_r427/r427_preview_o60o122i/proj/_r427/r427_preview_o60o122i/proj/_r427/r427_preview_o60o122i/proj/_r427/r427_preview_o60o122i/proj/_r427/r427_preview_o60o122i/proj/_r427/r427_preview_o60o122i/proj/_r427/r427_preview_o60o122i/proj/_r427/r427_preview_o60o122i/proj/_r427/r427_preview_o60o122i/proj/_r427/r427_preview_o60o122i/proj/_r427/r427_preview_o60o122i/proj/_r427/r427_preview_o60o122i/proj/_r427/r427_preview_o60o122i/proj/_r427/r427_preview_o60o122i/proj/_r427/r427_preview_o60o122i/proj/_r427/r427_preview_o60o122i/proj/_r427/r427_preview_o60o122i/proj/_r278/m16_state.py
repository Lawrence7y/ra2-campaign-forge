# R278 m16：+0x1c/+0x1e/+0x2c/+0x2d/+0x40/+0x4c 状态字节族 —— 全 35 虚槽访问统计 + 四状态字节构成例
import pefile, struct, capstone
PE='ra2bench/gamemd.exe'; raw=open(PE,'rb').read()
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for s in secs:
        if s[1]<=va<s[1]+s[2]: return s
def va2off(va):
    s=sec_of(va); return None if s is None else s[3]+(va-s[1])
def rd(va,n):
    o=va2off(va); return raw[o:o+n] if o is not None else b''
def dw(va):
    d=rd(va,4); return struct.unpack('<I',d)[0] if len(d)==4 else None
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def dec_n(a0,maxn=400):
    out=[];a=a0
    while len(out)<maxn:
        o=va2off(a)
        if o is None: break
        got=False
        for ins in md.disasm(raw[o:o+16],a):
            out.append((ins.address,ins.size,ins.mnemonic,ins.op_str,ins.bytes.hex())); a=ins.address+ins.size; got=True; break
        if not got: break
        if ins.mnemonic in ('ret','retf'): break
    return out
VT=0x7e8088
FIELDS={0x1c:'+0x1c',0x1e:'+0x1e',0x20:'+0x20',0x2c:'+0x2c',0x2d:'+0x2d',
        0x34:'+0x34',0x40:'+0x40',0x4c:'+0x4c'}
print('=== per-slot field access census (35 slots of 0x7e8088) ===')
tot={}
for i in range(35):
    v=dw(VT+i*4)
    if not v or sec_of(v)[0]!='.text': continue
    body=dec_n(v)
    for a,s,m,o,h in body:
        for off,label in FIELDS.items():
            for pat in ('+ 0x%x]'%off, '+0x%x]'%off):
                if pat in o:
                    tot.setdefault(label,[]).append((i,hex(a),m+' '+o))
for label in sorted(tot,key=lambda x:int(x,16)):
    print('  %s n=%d'%(label,len(tot[label])))
    for x in tot[label]: print('      slot=%d %s %s'%x)
print()
print('=== control: bogus offsets 0x1d/0x1f/0x2e should have ~0 hits in same 35 slots ===')
for off in (0x1d,0x1f,0x2e,0x3f):
    c=0
    for i in range(35):
        v=dw(VT+i*4)
        if not v or sec_of(v)[0]!='.text': continue
        for a,s,m,o,h in dec_n(v):
            if ('+ 0x%x]'%off) in o: c+=1
    print('  +0x%02x hits=%d'%(off,c))
