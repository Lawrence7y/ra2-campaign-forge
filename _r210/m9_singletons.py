# -*- coding: utf-8 -*-
import struct,sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw; sec=P.sec_of
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
T=P.B['.text']; RD=P.B['.rdata']
def va_of(off):
    for s in P.SECS:
        if s['rawptr']<=off<s['rawptr']+s['rawsize']: return s['lo']+(off-s['rawptr'])
    return None
print("== CRT static-init loop @0x7cbd80 ==")
o=r2o(0x7cbd80); print('  bytes:',RAW[o:o+0xc0].hex())
for i in list(md.disasm(RAW[o:o+0xc0],0x7cbd80)):
    print('   0x%08x %-22s %-7s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print("== c7 05 imm32 imm32 census (whole file) ==")
n0=r2o(T['lo']); n1=r2o(T['hi_file'])
tot=0; bss_vptr=[]; bss_other=[]; nondata=[]
i=n0
while i<n1-10:
    if RAW[i]==0xc7 and RAW[i+1]==0x05:
        dst,val=struct.unpack_from('<II',RAW,i+2)
        va=T['lo']+(i-n0)
        tot+=1
        dst_bss = r2o(dst) is None
        val_code = (RD['lo']<=val<RD['hi_file']) or (val>=0x7e1000 and val<0x820000)
        if dst_bss and val_code: bss_vptr.append((hex(va),hex(dst),hex(val)))
        elif dst_bss: bss_other.append((hex(va),hex(dst),hex(val)))
        i+=10
    else: i+=1
print('  total c7 05 sites = %d ; dst-BSS & value-in-.rdata = %d ; dst-BSS other = %d'%(tot,len(bss_vptr),len(bss_other)))
print('  --- dst-BSS & value .rdata sites (all) ---')
for s in bss_vptr: print('    va=%s dst=%s val=%s'%s)
print('  --- dst-BSS other (first 20) ---')
for s in bss_other[:20]: print('    va=%s dst=%s val=%s'%s)
print()
print("== who installs 0x87f7e8 / 0x89a29c ==")
for val in (0x87f7e8,0x89a29c):
    tgt=struct.pack('<I',val); k=RAW.find(tgt); out=[]
    while k>=0:
        va=va_of(k)
        if va: out.append(hex(va))
        k=RAW.find(tgt,k+1)
    out=[x for x in out if int(x,16)<0x7e1000]
    print('  0x%x text-sites=%d first=%s'%(val,len(out),out[:8]))
print()
print("== 0x815da4 consumer context (init loop call site) ==")
o=r2o(0x7cbd90); print('  bytes:',RAW[o:o+0x80].hex())
