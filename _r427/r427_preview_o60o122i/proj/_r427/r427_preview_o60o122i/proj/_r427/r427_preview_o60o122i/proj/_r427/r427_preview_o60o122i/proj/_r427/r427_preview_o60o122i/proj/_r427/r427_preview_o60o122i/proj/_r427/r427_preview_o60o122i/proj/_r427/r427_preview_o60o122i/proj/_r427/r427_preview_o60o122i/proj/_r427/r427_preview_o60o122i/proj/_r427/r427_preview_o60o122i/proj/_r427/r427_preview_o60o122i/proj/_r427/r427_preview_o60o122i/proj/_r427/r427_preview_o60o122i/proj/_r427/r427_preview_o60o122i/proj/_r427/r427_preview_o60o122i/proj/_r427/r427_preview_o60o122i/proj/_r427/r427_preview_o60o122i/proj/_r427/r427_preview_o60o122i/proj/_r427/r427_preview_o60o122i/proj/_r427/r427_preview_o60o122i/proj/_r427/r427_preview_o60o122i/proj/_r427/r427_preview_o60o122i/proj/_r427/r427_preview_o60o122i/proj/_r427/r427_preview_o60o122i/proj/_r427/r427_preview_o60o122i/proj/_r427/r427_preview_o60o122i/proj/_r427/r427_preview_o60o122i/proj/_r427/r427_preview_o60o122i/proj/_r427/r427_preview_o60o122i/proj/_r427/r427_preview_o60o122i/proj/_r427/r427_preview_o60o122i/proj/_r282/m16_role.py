#!/usr/bin/env python3
# R282 main: identify (a) what 0x4c9150 is, (b) COL of 0x7e1964, (c) the enclosing functions of the
# double-write pairs ([+0x5518] INoticeSink then TabClass; [+8]/[+0xc] INoticeSink/Source then
# AbstractClass subviews), (d) the ctor chain start addresses.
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
def colof(vt):
    c=dw(vt-4)
    if c is None or dw(c)!=0: return None
    return (hex(c), tdn(dw(c+0xc)), dw(c+4), hex(dw(c+0x10) or 0))
print('=== vtable -> COL ===')
for vt in (0x7e1964,0x7e195c,0x7e1fbc,0x7e1fb4,0x7e1f50,0x7e1f2c):
    print('  vt=0x%x -> %s'%(vt, colof(vt)))
print('=== 0x4c9150 disassembly (and callers count) ===')
o=sec_of(0x4c9150)[1]
for ins in md.disasm(B[o:o+0x40],0x4c9150):
    print('   0x%x %-20s %s %s'%(ins.address,ins.bytes.hex(' '),ins.mnemonic,ins.op_str))
print('=== 0x410580/0x410590 slot0 in 75/78 subviews; standalone views use 0x4c9150 ===')
print('  vt 0x7e1fbc(INoticeSink standalone) slots:', [hex(dw(0x7e1fbc+4*i) or 0) for i in range(2)])
print('  vt 0x7e1fb4(INoticeSource standalone) slots:', [hex(dw(0x7e1fb4+4*i) or 0) for i in range(2)])
print('  vt 0x7e1f2c(AbstractClass mdisp=8) slots:', [hex(dw(0x7e1f2c+4*i) or 0) for i in range(24)])
print('  vt 0x7e1f24(AbstractClass mdisp=12) slot0:', hex(dw(0x7e1f24) or 0))
def fn_start(va, limit=0x400):
    """walk back to the previous ret/nop-padding boundary (best effort)."""
    o=sec_of(va-limit)[1]
    buf=B[o:o+limit+16]
    for ins in md.disasm(buf,va-limit):
        pass
    return None
print('=== enclosing functions of double-write sites ===')
for site in (0x410174,0x410198,0x5be9bd,0x5be9cd,0x6cfe3c,0x40d29b):
    # find nearest preceding 0xCC/int3 or >=4 nops
    for back in range(0,0x200,1):
        a=site-back
        o=sec_of(a)[1]
        if o is None: break
        if B[o-6:o]==b'\x90'*6 or B[o-6:o]==b'\xcc'*6:
            print('  site 0x%x -> function start ~0x%x (gap %d B)'%(site,a,back)); break
    else:
        print('  site 0x%x -> no boundary within 0x200 B'%site)
