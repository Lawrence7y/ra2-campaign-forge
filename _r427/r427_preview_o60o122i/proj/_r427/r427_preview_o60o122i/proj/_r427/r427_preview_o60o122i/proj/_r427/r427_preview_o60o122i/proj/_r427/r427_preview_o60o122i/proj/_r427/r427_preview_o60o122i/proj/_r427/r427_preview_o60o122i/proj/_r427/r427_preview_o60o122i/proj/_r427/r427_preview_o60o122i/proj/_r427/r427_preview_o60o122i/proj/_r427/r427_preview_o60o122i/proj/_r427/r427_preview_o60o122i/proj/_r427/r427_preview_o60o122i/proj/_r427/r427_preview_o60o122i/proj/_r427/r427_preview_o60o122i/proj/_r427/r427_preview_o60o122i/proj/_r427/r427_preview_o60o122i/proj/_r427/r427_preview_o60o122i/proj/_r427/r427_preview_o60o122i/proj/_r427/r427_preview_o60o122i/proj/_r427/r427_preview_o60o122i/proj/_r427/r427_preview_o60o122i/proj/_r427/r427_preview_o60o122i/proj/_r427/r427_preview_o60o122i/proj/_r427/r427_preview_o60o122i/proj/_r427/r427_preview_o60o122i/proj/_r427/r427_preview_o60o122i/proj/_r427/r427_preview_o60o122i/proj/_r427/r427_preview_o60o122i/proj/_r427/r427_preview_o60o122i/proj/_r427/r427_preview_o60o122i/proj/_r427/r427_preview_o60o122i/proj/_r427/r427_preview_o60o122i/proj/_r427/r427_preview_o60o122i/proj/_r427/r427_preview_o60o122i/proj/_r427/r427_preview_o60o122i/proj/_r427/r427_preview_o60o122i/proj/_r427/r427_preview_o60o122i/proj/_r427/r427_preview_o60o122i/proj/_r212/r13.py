# -*- coding: utf-8 -*-
import sys,struct,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
lo_f=X.r2o(0x6b0000); seg=R[lo_f:X.r2o(0x6be0cb)]
# SEH prologue: 6a ff 68 xx xx xx xx 68 xx xx xx xx 64 a1 00 00 00 00
pats=[('6aff68..64a1',re.compile(rb'\x6a\xff\x68....\x68....\x64\xa1')),
      ('55 8bec',re.compile(rb'\x55\x8b\xec'))]
for nm,p in pats:
    print(nm,[hex(0x6b0000+m.start()) for m in p.finditer(seg)][-10:])
# enclosing: last prologue before 0x6be0cb
best=None
for m in pats[0][1].finditer(seg):
    best=0x6b0000+m.start()
print('last SEH prologue before 0x6be0cb:',hex(best) if best else None)
if best:
    for ins in list(X.md_d.disasm(R[X.r2o(best):X.r2o(best)+64],best))[:8]:
        print('   %08x %-9s %s'%(ins.address,ins.mnemonic,ins.op_str))
    # E8 callers of best
    import json
    calls=json.load(open('_r212/r4_calls.json'))['calls']
    print('  E8 callers:',calls.get(hex(best)))
print('== 0x6be1c0 imm32 ref context ==')
print(R[0x2bd821:0x2bd851].hex())
for ins in list(X.md_d.disasm(R[0x2bd821:0x2bd851],0x6bd821))[:14]:
    print('   %08x %-9s %s'%(ins.address,ins.mnemonic,ins.op_str))
