# R287：0x7e8088（命令槽元素类虚表）前导 COL + 槽清单 + 槽 0x48 定界；0x7edfac 槽数边界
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
def cstr(va):
    o=va2off(va)
    if o is None: return None
    e=raw.find(b'\0',o); return raw[o:e].decode('latin1','replace')
t0,t1=0x401000,0x401000+0x3e0000
def in_rdata(v): return 0x7e1000<=v<0x811000
def in_data(v):  return 0x812000<=v<0x812000+0x367be4
print('=== 0x7e8060..0x7e80f0 dword dump ===')
for a in range(0x7e8060,0x7e80f0,4):
    v=dw(a); kind='CODE' if t0<=v<t1 else ('RDATA' if in_rdata(v) else ('DATA' if in_data(v) else 'other'))
    print(hex(a),hex(v),kind)
print()
def col(vt):
    p=dw(vt-4)
    if not (in_rdata(p) or in_data(p)): return None
    sig,off,cdo,ptd,pcd=[dw(p+4*i) for i in range(5)]
    out={'col':hex(p),'sig':sig,'offset':hex(off),'cd':hex(cdo),'pTD':hex(ptd),'pCHD':hex(pcd)}
    out['TDname']=cstr(ptd+8) if (in_rdata(ptd) or in_data(ptd)) else None
    if in_rdata(pcd) or in_data(pcd):
        out['CHD']=[hex(dw(pcd+4*i)) for i in range(7)]
        out['CHDname']=cstr(dw(pcd+2*4)+0x10) if (in_rdata(dw(pcd+8)) or in_data(dw(pcd+8))) else None
    return out
for vt in (0x7edfac,0x7e8088):
    print('VT',hex(vt),col(vt))
print()
print('=== vtable 0x7edfac slot list (stop at first non-code) ===')
a=0x7edfac; i=0
while True:
    v=dw(a)
    if not (t0<=v<t1): print('  STOP at',hex(a),'val',hex(v),'slotidx',i); break
    if i<64: print('  slot',i,'off',hex(4*i),hex(v))
    a+=4; i+=1
print('  slots=',i,'range',hex(0x7edfac),hex(a))
print()
print('=== vtable 0x7e8088 slot list ===')
a=0x7e8088; i=0; slots=[]
while True:
    v=dw(a)
    if not (t0<=v<t1): print('  STOP at',hex(a),'val',hex(v),'slotidx',i); break
    slots.append(v)
    if i<32: print('  slot',i,'off',hex(4*i),hex(v))
    a+=4; i+=1
print('  slots=',i,'range',hex(0x7e8088),hex(a))
print('  slot@0x48 =', hex(slots[0x48//4]) if len(slots)>0x48//4 else 'N/A')
print('  slot@0x2c =', hex(slots[0x2c//4]) if len(slots)>0x2c//4 else 'N/A')
