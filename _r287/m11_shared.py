# R287：0x4e1960 的 17 处 .rdata 出现是否都位于「虚表+0x48」；以及 0x4e1570（槽 0x2c 实现者）同法核查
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
T0,T1=0x401000,0x7e1000
def iscode(v): return T0<=v<T1
def vtstart(pos):
    """从 pos 往回找到代码槽连续段的起点（前一 dword 必须非代码）"""
    a=pos
    while iscode(dw(a-4)): a-=4
    return a
for target in (0x4e1960,0x4e1570):
    pat=struct.pack('<I',target); locs=[]
    i=raw.find(pat,va2off(0x7e1000))
    while i!=-1 and i<va2off(0x7e1000)+0x31000:
        locs.append(0x7e1000+(i-va2off(0x7e1000))); i=raw.find(pat,i+1)
    print('TARGET',hex(target),'locs',len(locs))
    for p in locs:
        vt=vtstart(p); off=p-vt
        colp=dw(vt-4)
        name='?'
        if 0x7e1000<=colp<0x811000:
            ptd=dw(colp+0xc)
            if 0x7e1000<=ptd<0x812000+0x367be4:
                o=va2off(ptd+8); e=raw.find(b'\0',o); name=raw[o:e].decode('latin1','replace')
        print('   %s vt=%s off=%s COL=%s %s' % (hex(p),hex(vt),hex(off),hex(colp),name))
