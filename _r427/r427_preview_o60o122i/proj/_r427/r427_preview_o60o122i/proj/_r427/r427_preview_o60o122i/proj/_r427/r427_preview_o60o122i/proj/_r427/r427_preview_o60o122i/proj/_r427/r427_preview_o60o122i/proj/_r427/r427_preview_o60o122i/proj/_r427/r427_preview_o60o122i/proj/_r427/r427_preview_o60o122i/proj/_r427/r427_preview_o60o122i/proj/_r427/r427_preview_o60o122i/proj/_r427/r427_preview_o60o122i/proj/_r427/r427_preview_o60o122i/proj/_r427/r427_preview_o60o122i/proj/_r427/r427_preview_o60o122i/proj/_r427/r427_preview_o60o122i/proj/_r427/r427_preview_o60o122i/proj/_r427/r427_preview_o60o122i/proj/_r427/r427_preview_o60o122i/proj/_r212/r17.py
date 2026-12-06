# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
def dump(va,n=30,maxb=200,label=''):
    print('--- %s %08x'%(label,va))
    for i in list(X.md_d.disasm(R[X.r2o(va):X.r2o(va)+maxb],va))[:n]:
        print('   %08x %-9s %s'%(i.address,i.mnemonic,i.op_str))
dump(0x7cbdaf,26,label='_initterm')
print('== callers of 0x7cbdaf with args ==')
import json
calls=json.load(open('_r212/r4_calls.json'))['calls']
print(calls.get('0x7cbdaf'))
for s in calls.get('0x7cbdaf',[]):
    for i in list(X.md_d.disasm(R[X.r2o(s)-14:X.r2o(s)+8],s-14)):
        print('   %08x %-9s %s'%(i.address,i.mnemonic,i.op_str))
