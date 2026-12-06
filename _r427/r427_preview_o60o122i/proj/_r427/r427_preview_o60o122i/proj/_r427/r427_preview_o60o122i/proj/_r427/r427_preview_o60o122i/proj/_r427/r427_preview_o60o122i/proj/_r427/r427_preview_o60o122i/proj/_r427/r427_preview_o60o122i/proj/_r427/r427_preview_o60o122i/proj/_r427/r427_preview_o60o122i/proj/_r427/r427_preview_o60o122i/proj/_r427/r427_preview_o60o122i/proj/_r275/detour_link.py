import struct,sys,re,collections
sys.path.insert(0,'_r275')
from common import B,sec_of,dw,raw_span
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
# (a) what lives in .rdata[0,0x608) = VA [0x7e1000,0x7e1608)
print('== (a) .rdata[0,0x608) content ==')
tivft=0x7f9594
nz=0; ptrs=0; code=0
for va in range(0x7e1000,0x7e1608,4):
    v=dw(va)
    if v: nz+=1
    if v and sec_of(v)[0]=='.text': code+=1
print('  dwords',0x608//4,'nonzero',nz,'pointing into .text',code)
# our census vtables in that range
name_re=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
def tdname(td):
    nm,o=sec_of(td)
    if o is None or o+0xd0>len(B): return None
    if struct.unpack_from('<I',B,o)[0]!=tivft or not name_re.match(B[o+8:o+8+200]): return None
    return B[o+8:B.find(b'\0',o+8)].decode('ascii')
vts=[]
for va in range(0x7e1000,0x7e1608,4):
    v0=dw(va)
    if v0 is None or sec_of(v0)[0]!='.text': continue
    p=dw(va-4)
    if p is None: continue
    if dw(p)==0 and dw(p+0xc) and tdname(dw(p+0xc)): vts.append(va)
print('  census vtables starting in that range:',len(vts),[hex(x) for x in vts[:8]])
print('== (b) is 0x40f0e0 a function entry? ==')
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code_b=B[0x1000:0x1000+0x3df38d]
calls=0
CH=64*1024
for off in range(0,len(code_b),CH):
    for (a,sz,mn,op) in md.disasm_lite(code_b[off:off+CH],0x401000+off):
        if mn in ('call','jmp') and op=='0x40f0e0': calls+=1
print('  direct call/jmp to 0x40f0e0:',calls)
print('  bytes 0x40f0d0..0x40f0f0:',B[0x1000+(0x40f0d0-0x401000):0x1000+(0x40f0f0-0x401000)].hex(' '))
print('== (c) .detour VA 0xb93000+0x25c0 = 0xb955c0 ==')
o=0x497000+0x25c0
print('  fileoff',hex(o),'bytes:',B[o:o+0x40].hex(' '))
print('  as dwords:',[hex(x) for x in struct.unpack_from('<16I',B,o)])
print('  section vsize 0x2718, so 0x25c0..0x2718 =',0x2718-0x25c0,'bytes')
print('  is 0x25c0 within section? yes. payload at 0x40 len',0x2718-0x40)
print('== (d) 0x140 and 0x608 as offsets ==')
print('  0xb93000+0x140 =',hex(0xb93000+0x140),' bytes:',B[0x497140:0x497160].hex(' '))
print('  0xb93000+0x608 =',hex(0xb93000+0x608),' bytes:',B[0x497608:0x497628].hex(' '))
print('  0x140 as byte count from stub start 0x497040 -> 0x497180:',B[0x497180:0x4971a0].hex(' '))
