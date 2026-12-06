import struct,sys,re
sys.path.insert(0,'_r275')
from common import B
lo,hi=0x497040,0x497040+0x2718-0x40
def find(val,label,span=None):
    pat=struct.pack('<I',val); out=[]; s=lo if span is None else span[0]
    e=hi if span is None else span[1]
    while True:
        j=B.find(pat,s,e)
        if j<0: break
        out.append(j); s=j+1
    print('%-42s %08x -> %d %s'%(label,val,len(out),[hex(x) for x in out[:6]]))
    return out
BASE=0x793000
stub_off=0x497040
find(BASE+0xd68,'0x793000+0xd68 (xyr.dll)')
find(BASE+0xd70,'0x793000+0xd70 (KERNEL32.dll)')
find(BASE,'0x793000 base itself')
# how many dwords in the stub fall in [0x793000, 0x793000+0x26d8)
cnt=0; samp=[]
for i in range(lo,hi-3,4):
    v=struct.unpack_from('<I',B,i)[0]
    if BASE<=v<BASE+0x2718:
        cnt+=1
        if len(samp)<8: samp.append((hex(i),hex(v)))
print('dwords in stub pointing into [0x793000, 0x793000+0x2718):',cnt,samp)
# where is 0x108 (e_lfanew) pointing to, relative to base?
print('at stub+0x108 (=0x793108):',B[stub_off+0x108:stub_off+0x108+0x20].hex(' '))
print('at stub+0x40:',B[stub_off+0x40:stub_off+0x40+0x20].hex(' '))
print('at stub+0x140:',B[stub_off+0x140:stub_off+0x140+0x20].hex(' '))
print('at stub+0x608 (dword @.detour+0x24):',B[stub_off+0x608:stub_off+0x608+0x20].hex(' '))
print('at stub+0x140-4 / check pointer 0x40f0e0 as RVA in host:',hex(0x40f0e0),B[0x1000+(0x40f0e0-0x400000)-0x1000+0x1000:0x10] if False else '')
# check 0x40f0e0 as host VA
o=0x1000+(0x40f0e0-0x401000)
print('host VA 0x40f0e0 bytes:',B[o:o+0x20].hex(' '))
