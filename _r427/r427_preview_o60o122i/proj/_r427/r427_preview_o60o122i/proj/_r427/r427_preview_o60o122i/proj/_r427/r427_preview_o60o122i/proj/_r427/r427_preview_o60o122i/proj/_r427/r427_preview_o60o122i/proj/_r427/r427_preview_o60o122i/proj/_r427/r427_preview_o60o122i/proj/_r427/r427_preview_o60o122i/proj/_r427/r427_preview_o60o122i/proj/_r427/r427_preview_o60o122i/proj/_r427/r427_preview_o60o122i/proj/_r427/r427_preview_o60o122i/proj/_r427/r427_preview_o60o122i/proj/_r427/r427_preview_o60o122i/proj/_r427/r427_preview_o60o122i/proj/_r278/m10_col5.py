# R278 m10：确认 COL/PMD 语义（pTD 索引指针 -> PMD；PMD+0x8=numBase；PMD+0xc=pBase）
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
    o=va2off(va); return raw[o:o+n] if o is not None else b''
def dw(va):
    d=rd(va,4)
    return struct.unpack('<I', d)[0] if len(d)==4 else None
def cstr(va):
    o=va2off(va)
    if o is None: return '?'
    e=raw.find(b'\0',o); return raw[o:e].decode('latin1')
def cls_of(vt):
    """vt-4 = COL ptr ; COL+0xc = pTD(idx) -> PMD ; PMD+0xc = pBase -> TD ; TD+0 = name"""
    col=dw(vt-4)
    if not col or not sec_of(col): return None
    idx=dw(col+0xc)
    if not idx or not sec_of(idx): return None
    pmd=dw(idx)
    if not pmd or not sec_of(pmd): return None
    pbase=dw(pmd+0xc)
    nb=dw(pmd+8)
    nm=cstr(pbase) if pbase else '?'
    chain=[]
    if nb and 0<nb<40:
        for j in range(nb):
            pd=dw(pmd+0x10+j*0x10); mdisp=dw(pmd+0x10+j*0x10+4)
            chain.append((cstr(pd) if pd else '?', mdisp or 0))
    return col,pmd,nb,nm,chain
print('=== CALIBRATION ===')
r=cls_of(0x7e8088); print(' 0x7e8088 ->',r[3],'numBase',r[2])
assert r[3]=='.?AVShapeButtonClass@@', 'CAL FAIL'
print(' CAL PASS')
print()
print('=== positive control TabClass 0x7edfb4 ===')
r=cls_of(0x7edfb4); print(' pTD name',r[3],'numBase',r[2])
for nm,md_ in r[4]: print('    ',nm,'mdisp=0x%x'%md_)
print()
bases=[0x7e4f84,0x7e5054,0x7e528c,0x7e5e3c,0x7e608c,0x7e7fcc,0x7e8088,0x7e8118,
       0x7e81a4,0x7e92bc,0x7e9384,0x7e9430,0x7ed10c,0x7ed21c,0x7f02bc,
       0x7f2f44,0x7f2fcc,0x7f3ea0,0x7f55dc,0x7f5b44]
print('=== the 20 vtables sharing +0x2c..+0x60 block ===')
for vb in bases:
    r=cls_of(vb)
    if r is None: print(' %-9s ??'%hex(vb)); continue
    print(' %-9s nb=%-2s %s'%(hex(vb),r[2],r[3]))
print()
print('=== 0x7e8088 slot block +0x2c..+0x64 ===')
for off in range(0x28,0x68,4):
    v=dw(0x7e8088+off)
    tag=''
    if v and sec_of(v) and sec_of(v)[0]=='.text':
        pass
    print('   +0x%02x = %s'%(off,hex(v)))
