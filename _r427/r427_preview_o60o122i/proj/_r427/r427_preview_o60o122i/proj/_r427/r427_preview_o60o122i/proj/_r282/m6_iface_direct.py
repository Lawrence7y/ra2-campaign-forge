#!/usr/bin/env python3
# R282 main: the "thin interface" COLs (mdisp 0 named INoticeSink/INoticeSource) and their users.
import sys, struct
sys.path.insert(0,'_r279')
from common import B, TIVFT, sec_of, dw
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def tdn(td):
    if td is None or dw(td)!=TIVFT: return None
    o=sec_of(td+8)[1]
    if o is None: return None
    r=B[o:o+96].split(b'\x00')[0]
    try: s=r.decode('ascii')
    except Exception: return None
    return s if '.?A' in s else None
def show_col(vt):
    col=vt-4
    print('  vt=0x%x COL=0x%x sig=%s mdisp=%s td=%s chd=0x%x'%(vt,col,dw(col),dw(col+4),tdn(dw(col+0xc)),dw(col+0x10)))
def dump(va,n):
    nm,o=sec_of(va)
    code=B[o:o+n]
    for ins in md.disasm(code,va):
        print('    0x%x  %-24s %s %s'%(ins.address,ins.bytes.hex(' '),ins.mnemonic,ins.op_str))
for vt in (0x7e1fb4,0x7e1fbc,0x7e1fd4,0x7e1fdc,0x7e1fe4):
    print('=== standalone view ==='); show_col(vt)
    print('  slots:', ' '.join('%d:0x%x'%(i,dw(vt+4*i)) for i in range(0,6)))
print('=== ctor region 0x410120..0x410215 (installs INoticeSource/INoticeSink thin vtables) ===')
dump(0x410120,0xf5)
print('=== MouseClass site 0x40d270..0x40d2b0 ===')
dump(0x40d270,0x40)
print('=== TabClass site 0x5be990..0x5be9f0 ===')
dump(0x5be990,0x60)
print('=== ScrollClass site 0x6922a0..0x6922e0 ===')
dump(0x6922a0,0x40)
print('=== 0x5bda40..0x5bda80 and 0x5be090..0x5be0d0 ===')
dump(0x5bda40,0x40); dump(0x5be090,0x40)
