# -*- coding: utf-8 -*-
import struct,sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw; sec=P.sec_of
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
print('== exact bytes around each 0x87f7e8 store, with 16 candidate starts ==')
for hdr in (0x4f4228,0x4f4c00):
    print('  region 0x%x:'%hdr)
    print('   ',RAW[r2o(hdr):r2o(hdr)+0x20].hex())
    for start in range(hdr,hdr+8):
        ins=list(md.disasm(RAW[r2o(start):r2o(start)+10],start))
        if ins and ins[0].mnemonic=='mov' and '0x87f7e8' in ins[0].op_str:
            print('    decoded at 0x%x : %s %s (%d B)'%(start,ins[0].mnemonic,ins[0].op_str,ins[0].size))
print('== check misalignment: which offsets contain c7 05 e8 f7 87 00 fc a6 7e 00 ==')
pat=bytes.fromhex('c705e8f78700fca67e00')
i=RAW.find(pat)
while i>=0:
    va=None
    for s in P.SECS:
        if s['rawptr']<=i<s['rawptr']+s['rawsize']: va=s['lo']+(i-s['rawptr']); break
    print('   VA 0x%x'%va if va else '   off %x'%i)
    i=RAW.find(pat,i+1)
print('== and pattern for 0x7e1964 ==')
pat2=bytes.fromhex('c705e8f7870064197e00')
i=RAW.find(pat2)
while i>=0:
    va=None
    for s in P.SECS:
        if s['rawptr']<=i<s['rawptr']+s['rawsize']: va=s['lo']+(i-s['rawptr']); break
    print('   VA 0x%x'%va if va else '   off %x'%i)
    i=RAW.find(pat2,i+1)
print('== 0x7c978a identity: called with push <fn> => onexit registration; count callers ==')
from capstone import Cs as C
n=0; addrs=[]
T=P.B['.text']; n0=r2o(T['lo']); n1=r2o(T['hi_file']); TLO=T['lo']; i=n0
while i<n1-4:
    if RAW[i]==0xe8:
        rel=struct.unpack_from('<i',RAW,i+1)[0]; va=TLO+(i-n0)
        if va+5+rel==0x7c978a: addrs.append(va)
    i+=1
print('   callers=%d, first 6=%s'%(len(addrs),[hex(a) for a in addrs[:6]]))
print('   each is preceded by push imm32(fn)? sample 0x40d19f:', RAW[r2o(0x40d19a):r2o(0x40d1a4)].hex())
