# -*- coding: utf-8 -*-
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
def dump(va,n=20,maxb=160,label=''):
    print('--- %s %08x'%(label,va))
    for i in list(X.md_d.disasm(R[X.r2o(va):X.r2o(va)+maxb],va))[:n]:
        print('   %08x %-9s %s'%(i.address,i.mnemonic,i.op_str))
dump(0x7d35c1,26,label='setmbcp fail path')
dump(0x7cd93d,12,label='second amsg_exit')
dump(0x7d58f0,14,label='caller1')
dump(0x7d5b79,14,label='caller2')
print('== IAT for NMSG ==')
for va in (0x7e11a8,0x7e11a0,0x7e12cc,0x7e12d0):
    print(hex(va),X.iatn(va))
print('== strings ==')
for va in (0x7f9c5c,0x7f9c58,0x7f9c3c,0x7f9c14,0x83f318):
    print(hex(va),repr(X.cstr_at(va,80)))
print('== 0x7dae9f / 0x7d4a10 / 0x7d15a0 / 0x7d4bf0 / 0x7d4c00 / 0x7c91d0 heads ==')
for va in (0x7dae9f,0x7d4a10,0x7d15a0,0x7d4bf0,0x7d4c00,0x7c91d0):
    ins=list(X.md_d.disasm(R[X.r2o(va):X.r2o(va)+48],va))[:6]
    print(' %08x: %s'%(va,' ; '.join('%s %s'%(i.mnemonic,i.op_str) for i in ins)))
print('== 0x7cbe1c head ==')
dump(0x7cbe1c,12,label='doexit candidate')
print('== 0xb78bb8 flag & 0x87c2a4 ==')
print('0x87c2a4',hex(struct.unpack_from('<I',R,X.r2o(0x87c2a4))[0]))
