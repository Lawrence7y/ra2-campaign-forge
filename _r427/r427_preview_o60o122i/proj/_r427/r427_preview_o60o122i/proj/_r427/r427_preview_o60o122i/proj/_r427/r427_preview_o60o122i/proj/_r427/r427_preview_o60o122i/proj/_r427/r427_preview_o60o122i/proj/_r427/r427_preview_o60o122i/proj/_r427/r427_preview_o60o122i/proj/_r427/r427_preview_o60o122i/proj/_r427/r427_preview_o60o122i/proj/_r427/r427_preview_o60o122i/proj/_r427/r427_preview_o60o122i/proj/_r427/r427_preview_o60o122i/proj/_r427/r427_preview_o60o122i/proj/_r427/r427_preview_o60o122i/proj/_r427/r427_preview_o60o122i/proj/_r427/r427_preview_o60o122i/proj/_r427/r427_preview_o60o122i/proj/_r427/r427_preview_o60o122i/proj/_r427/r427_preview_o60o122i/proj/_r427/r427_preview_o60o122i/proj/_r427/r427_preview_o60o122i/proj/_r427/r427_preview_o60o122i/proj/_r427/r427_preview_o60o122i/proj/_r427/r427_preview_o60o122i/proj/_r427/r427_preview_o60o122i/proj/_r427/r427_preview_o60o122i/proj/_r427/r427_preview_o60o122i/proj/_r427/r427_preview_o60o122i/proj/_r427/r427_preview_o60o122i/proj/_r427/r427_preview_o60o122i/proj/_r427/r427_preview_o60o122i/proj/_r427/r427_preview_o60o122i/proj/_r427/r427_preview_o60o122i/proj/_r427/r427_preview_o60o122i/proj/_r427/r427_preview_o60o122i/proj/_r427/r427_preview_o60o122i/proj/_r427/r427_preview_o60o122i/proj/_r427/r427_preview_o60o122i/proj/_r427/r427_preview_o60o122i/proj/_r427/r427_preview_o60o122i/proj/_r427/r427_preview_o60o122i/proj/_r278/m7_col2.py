# R278 m7：修正 COL 解析（dw(vb-4)=COL 指针 -> COL 本体在 .rdata），列出 20 张共享槽块虚表的类名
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
bases=[0x7e4f84,0x7e5054,0x7e528c,0x7e5e3c,0x7e608c,0x7e7fcc,0x7e8088,0x7e8118,
       0x7e81a4,0x7e92bc,0x7e9384,0x7e9430,0x7ed10c,0x7ed21c,0x7f02bc,
       0x7f2f44,0x7f2fcc,0x7f3ea0,0x7f55dc,0x7f5b44]
print('%-10s %-8s %-6s %-8s %-30s %-8s'%('vbase','COL','sig','offset','pTD','numBase'))
rows=[]
for vb in bases:
    col=dw(vb-4)
    s=sec_of(col)
    if s is None or s[0]!='.rdata':
        print('%-10s %-8s BAD-COL'%(hex(vb),hex(col) if col else 'None')); continue
    sig=dw(col); off=dw(col+4); ptd=dw(col+12); pchd=dw(col+16)
    nb=dw(pchd+8) if pchd else None
    nm=cstr(ptd)
    rows.append((vb,col,sig,off,nm,nb,pchd))
    print('%-10s %-8s %-6d %-8s %-30s %-8s'%(hex(vb),hex(col),sig or 0,hex(off or 0),nm,nb if nb is not None else '?'))
print()
print('=== numBase chain details for the 20 ===')
for vb,col,sig,off,nm,nb,pchd in rows:
    print('--- %s %s numBase=%s'%(hex(vb),nm,nb))
    if not nb or nb>40: continue
    hdr=dw(pchd+0xc) if pchd else None
    for j in range(nb):
        e=pchd+0x10+j*0x10
        pd=dw(e+4); mdisp=dw(e+8); fl=dw(e+12)
        print('     [%d] pTD=%s mdisp=0x%x flags=0x%x'%(j,cstr(pd) if pd else '?',mdisp or 0,fl or 0))
print()
print('=== positive control: TabClass main view 0x7edfb4 ===')
col=dw(0x7edfb0); print(' dw(0x7edfb0)=',hex(col))
print(' sig',dw(col),'offset',hex(dw(col+4) or 0),'pTD',cstr(dw(col+12)))
