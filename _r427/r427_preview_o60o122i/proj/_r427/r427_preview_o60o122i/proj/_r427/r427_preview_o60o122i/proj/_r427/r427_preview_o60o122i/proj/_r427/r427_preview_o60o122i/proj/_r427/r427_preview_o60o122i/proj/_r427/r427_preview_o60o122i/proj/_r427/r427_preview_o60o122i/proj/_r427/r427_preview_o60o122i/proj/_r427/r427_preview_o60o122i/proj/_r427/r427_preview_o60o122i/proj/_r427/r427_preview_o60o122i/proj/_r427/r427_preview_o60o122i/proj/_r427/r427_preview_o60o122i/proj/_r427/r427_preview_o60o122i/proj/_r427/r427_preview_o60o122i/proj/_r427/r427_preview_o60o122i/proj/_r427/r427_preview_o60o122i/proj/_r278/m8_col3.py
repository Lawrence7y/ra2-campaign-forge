# R278 m8：COL 字段顺序修正（+0xc=pCHD, +0x10=pTD，先用 0x7e8088 已知值做校准正控）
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
print('=== CALIBRATION on 0x7e8088 (known: pCHD 0x7fffa8 numBase 5, pTD 0x8202b8 .?AVShapeButtonClass@@) ===')
col=dw(0x7e8084)
print(' COL=',hex(col))
for k in range(0,8):
    print('   COL+0x%02x = %s'%(k*4,hex(dw(col+k*4))))
print('   interp: sig=%d offset=0x%x cdOff=0x%x pCHD=%s pTD=%s'%(dw(col),dw(col+4),dw(col+8),hex(dw(col+12)),hex(dw(col+16))))
print('   pTD string:',cstr(dw(col+16)))
print('   pCHD numBase:',dw(dw(col+12)+8))
assert cstr(dw(col+16))=='.?AVShapeButtonClass@@', 'calibration FAILED'
print(' CALIBRATION PASS')
print()
bases=[0x7e4f84,0x7e5054,0x7e528c,0x7e5e3c,0x7e608c,0x7e7fcc,0x7e8088,0x7e8118,
       0x7e81a4,0x7e92bc,0x7e9384,0x7e9430,0x7ed10c,0x7ed21c,0x7f02bc,
       0x7f2f44,0x7f2fcc,0x7f3ea0,0x7f55dc,0x7f5b44]
print('=== 20 vtables sharing the +0x2c..+0x60 block ===')
print('%-9s %-8s %-5s %-30s %s'%('vbase','COL','nb','pTD(.?AV*)','numBase chain'))
for vb in bases:
    col=dw(vb-4); s=sec_of(col)
    if s is None or s[0]!='.rdata': print(hex(vb),'BAD'); continue
    pchd=dw(col+12); ptd=dw(col+16); nb=dw(pchd+8)
    chain=[]
    if nb and nb<40:
        for j in range(nb):
            pd=dw(pchd+0x10+j*0x10)
            chain.append(cstr(pd) if pd else '?')
    print('%-9s %-8s %-5s %-30s %s'%(hex(vb),hex(col),nb,cstr(ptd),' | '.join(chain)))
print()
print('=== positive control: TabClass main 0x7edfb4 ===')
col=dw(0x7edfb0); pchd=dw(col+12); nb=dw(pchd+8)
print(' COL',hex(col),'pTD',cstr(dw(col+16)),'numBase',nb)
for j in range(nb):
    pd=dw(pchd+0x10+j*0x10); mdisp=dw(pchd+0x10+j*0x10+4)
    print('   [%d] %s mdisp=0x%x'%(j,cstr(pd) if pd else '?',mdisp or 0))
