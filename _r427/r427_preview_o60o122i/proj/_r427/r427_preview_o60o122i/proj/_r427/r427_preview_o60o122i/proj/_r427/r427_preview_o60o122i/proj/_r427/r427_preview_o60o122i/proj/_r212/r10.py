# -*- coding: utf-8 -*-
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
calls=json.load(open('_r212/r4_calls.json'))['calls']
tg=[(int(k,16),v) for k,v in calls.items()]
hits=[(t,s) for t,s in tg if 0x6bdf00<=t<=0x6be0cb]
hits.sort()
print('== E8 targets landing in [0x6bdf00,0x6be0cb] ==')
for t,s in hits: print('  %08x <- %s'%(t,[hex(x) for x in s]))
print('== 0x6be0cb area disasm from 0x6be040 ==')
for i in list(X.md_d.disasm(R[X.r2o(0x6be040):X.r2o(0x6be040)+0x140],0x6be040))[:60]:
    print('   %08x %-9s %s'%(i.address,i.mnemonic,i.op_str))
print('== imm32 dword refs to 0x6be0cb / 0x6be1c0 anywhere 4-aligned ==')
for t in (0x6be0cb,0x6be1c0):
    pat=struct.pack('<I',t); out=[]; i=R.find(pat)
    while i>=0:
        out.append(i); i=R.find(pat,i+1)
    print(' %08x file_offs=%s'%(t,[hex(x) for x in out]))
