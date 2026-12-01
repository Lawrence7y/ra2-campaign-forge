# R287：0x7edfac 视图虚表的 COL/RTTI 归属与槽数边界（只读 .rdata，廉价）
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
print('=== dump 0x7edf80..0x7ee140 ===')
for a in range(0x7edf80,0x7ee140,4):
    v=dw(a)
    role='-'
    if a in (0x7edfa8,0x7edfa4): role='COL?'
    kind='CODE' if t0<=v<t1 else ('RDATA' if 0x7e1000<=v<0x7e1000+0x31000 else ('DATA' if 0x812000<=v<0x812000+0x367be4 else 'other'))
    print(hex(a),hex(v),kind,role)
print()
for vt in (0x7edfac,0x7edfe0,0x7e1fbc,0x7fafc4):
    colp=dw(vt-4)
    print('VT',hex(vt),'vtable-4 =',hex(colp))
    # MSVC COL: sig(4) offset(4) cdOffset(4) pTypeDescriptor(4) pClassDescriptor(4)
    if 0x7e1000<=colp<0x7e1000+0x22000:
        sig,off,cdo,ptd,pcd=[dw(colp+4*i) for i in range(5)]
        print('   COL sig',hex(sig),'offset',hex(off),'cd',hex(cdo),'pTD',hex(ptd),'pCHD',hex(pcd))
        print('   TD.name',cstr(ptd+8))
        # CHD: sig,off,cd,size,numBase, pBaseArray, pCHD
        ch=[dw(pcd+4*i) for i in range(7)]
        print('   CHD sig',hex(ch[0]),'offset',hex(ch[1]),'size',hex(ch[3]),'numBase',ch[4],'pBaseArray',hex(ch[5]))
        for i in range(ch[4]):
            bo=dw(ch[5]+4*i); btd=dw(bo+0x0c)
            mdisp,pmdisp,vdisp=[struct.unpack('<i',rd(bo+4+4*k,4))[0] for k in range(3)]
            print('     base',i,'BCO',hex(bo),'TD',cstr(btd+8) if btd>0x7e1000 else hex(btd),'mdisp',mdisp,'pdisp',pmdisp,'vdisp',vdisp,'off',hex(dw(bo+0x10)))
