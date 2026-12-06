# R278 m11：MSVC RTTI 正确布局定标（TD name 在 +0x08；CHD+0x0c=pBaseClassArray 指针数组；BCD mdisp 在 +0x08）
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
    d=rd(va,4); return struct.unpack('<I',d)[0] if len(d)==4 else None
def cstr(va):
    o=va2off(va)
    if o is None: return '?'
    e=raw.find(b'\0',o); return raw[o:e].decode('latin1')
def cls_of(vt):
    col=dw(vt-4)
    if not col or not sec_of(col): return None
    ptd=dw(col+0xc); chd=dw(col+0x10)
    if not ptd or not sec_of(ptd): return None
    nm=cstr(ptd+8)
    if not chd or not sec_of(chd): return (col,ptd,nm,None,None,[])
    nb=dw(chd+8); arr=dw(chd+0xc)
    chain=[]
    if nb and 0<nb<40 and arr:
        for j in range(nb):
            bcd=dw(arr+j*4)
            if not bcd or not sec_of(bcd): continue
            pd=dw(bcd); mdisp=dw(bcd+8)
            chain.append((cstr(pd+8) if pd else '?', mdisp or 0))
    return (col,ptd,nm,nb,arr,chain)
print('=== CALIBRATION 0x7e8088 ===')
r=cls_of(0x7e8088); print(' name=',r[2],'numBase=',r[3])
assert r[2]=='.?AVShapeButtonClass@@' and r[3]==5, 'CAL FAIL'
print(' CAL PASS')
print()
print('=== positive control TabClass main 0x7edfb4 ===')
r=cls_of(0x7edfb4); print(' name=',r[2],'numBase=',r[3])
for nm,md_ in r[5]: print('    ',nm,'mdisp=0x%x'%md_)
print()
bases=[0x7e4f84,0x7e5054,0x7e528c,0x7e5e3c,0x7e608c,0x7e7fcc,0x7e8088,0x7e8118,
       0x7e81a4,0x7e92bc,0x7e9384,0x7e9430,0x7ed10c,0x7ed21c,0x7f02bc,
       0x7f2f44,0x7f2fcc,0x7f3ea0,0x7f55dc,0x7f5b44]
print('=== 20 vtables sharing +0x2c..+0x60 slot block ===')
names=[]
for vb in bases:
    r=cls_of(vb)
    if not r: print(' %-9s ??'%hex(vb)); continue
    names.append(r[2])
    print(' %-9s nb=%-2s %s'%(hex(vb),r[3],r[2]))
print(' uniq names',len(set(names)),'of',len(names))
print()
print('=== 0x7e8088 slot block 0x00..0x64 ===')
for off in range(0,0x68,4):
    print('   +0x%02x = %s'%(off,hex(dw(0x7e8088+off))))
