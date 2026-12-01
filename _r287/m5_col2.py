# R287：解析 .rdata 0x7e1000..0x811000 内被 vtable 前导的指针：是否为 MSVC COL
import pefile, struct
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
def cstr(va):
    o=va2off(va)
    if o is None: return None
    e=raw.find(b'\0',o); return raw[o:e].decode('latin1','replace')
t0,t1=0x401000,0x401000+0x3e0000
def vtinfo(vt):
    colp=dw(vt-4)
    d={'vt':vt,'col':colp}
    if not (0x7e1000<=colp<0x811000): return None
    sig,off,cdo,ptd,pcd=[dw(colp+4*i) for i in range(5)]
    d.update(sig=sig,off=off,cdo=cdo,ptd=ptd,pcd=pcd)
    d['tdname']=cstr(ptd+8) if 0x7e1000<=ptd<0x811000 else None
    if 0x7e1000<=pcd<0x811000:
        ch=[dw(pcd+4*i) for i in range(7)]
        d['chd']=ch; d['chdname']=cstr(ch[2]+0x10) if 0x7e1000<=ch[2]<0x811000 else None
        nb=ch[4]
        if 0<nb<8 and 0x7e1000<=ch[5]<0x811000:
            bl=[]
            for i in range(nb):
                bo=dw(ch[5]+4*i); btd=dw(bo+0x0c)
                md_,pm,vd=[struct.unpack('<i',rd(bo+4+4*k,4))[0] for k in range(3)]
                bl.append((cstr(btd+8) if 0x7e1000<=btd<0x811000 else hex(btd),md_,pm,vd,hex(dw(bo+0x10))))
            d['bases']=bl
    return d
for vt in (0x7edfac,0x7ee0b4,0x7e8088,0x7e1fc0,0x7fafc4):
    print(vtinfo(vt))
print()
print('--- walk .rdata for COL-pointer-preceded code runs ---')
a=0x7e1000; end=0x811000
seq=[]
while a<end:
    v=dw(a)
    if 0x7e1000<=v<0x811000:
        nxt=dw(a+4)
        if t0<=nxt<t1:
            info=vtinfo(a+4)
            if info and info.get('tdname'):
                seq.append((a+4,info['col'],info.get('tdname'),info.get('chdname')))
            a+=4; continue
    a+=4
print('VTS with TD name:',len(seq))
for s in seq:
    if 'Tab' in (s[2] or '') or 'Notice' in (s[2] or ''):
        print('  MATCH',hex(s[0]),hex(s[1]),s[2],s[3])
print('  first 12:',[(hex(x[0]),x[2]) for x in seq[:12]])
