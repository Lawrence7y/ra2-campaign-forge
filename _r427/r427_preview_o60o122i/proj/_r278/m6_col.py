# R278 m6：20 张共享 +0x2c..+0x60 槽块的类 COL 解析（sig/offset/pTD/numBase/类名）+ 继承关系
import pefile, struct
PE='ra2bench/gamemd.exe'; raw=open(PE,'rb').read()
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for s in secs:
        if s[1]<=va<s[1]+s[2]: return s
def va2off(va):
    s=sec_of(va); return None if s is None else s[3]+(va-s[1])
def rd(va,n):
    o=va2off(va); return raw[o:o+n]
def dw(va):
    d=rd(va,4); return struct.unpack('<I',d)[0] if len(d)==4 else None
def cstr(va):
    o=va2off(va)
    if o is None: return '?'
    e=raw.find(b'\0',o); return raw[o:e].decode('latin1')
bases=[0x7e4f84,0x7e5054,0x7e528c,0x7e5e3c,0x7e608c,0x7e7fcc,0x7e8088,0x7e8118,
       0x7e81a4,0x7e92bc,0x7e9384,0x7e9430,0x7ed10c,0x7ed21c,0x7f02bc,
       0x7f2f44,0x7f2fcc,0x7f3ea0,0x7f55dc,0x7f5b44]
print('n_base',len(bases))
for vb in bases:
    col=vb-4
    print('=== base',hex(vb),'COL',hex(col))
    for k in range(0,7):
        v=dw(col+k*4)
        print('    +0x%02x = %s'%(k*4, hex(v) if v is not None else None))
    ptd=dw(col+12); pchd=dw(col+16)
    print('    pTD',hex(ptd) if ptd else None,'->',cstr(ptd) if ptd else '?')
    if pchd:
        print('    pCHD',hex(pchd),'sig',dw(pchd),'numBase',dw(pchd+8))
        nb=dw(pchd+8)
        if nb and nb<40:
            for j in range(nb):
                e=pchd+0xc+j*0x10
                pd=dw(e+4); md_=dw(e+8); fl=dw(e+12)
                print('        [%d] pTD=%s mdisp=0x%x flags=0x%x'%(j,cstr(pd),md_ or 0,fl or 0))
print()
print('=== 0x7e8088 +0x2c..+0x64 slot block ===')
for off in range(0x2c,0x68,4):
    print('  +0x%02x = %s'%(off,hex(dw(0x7e8088+off))))
