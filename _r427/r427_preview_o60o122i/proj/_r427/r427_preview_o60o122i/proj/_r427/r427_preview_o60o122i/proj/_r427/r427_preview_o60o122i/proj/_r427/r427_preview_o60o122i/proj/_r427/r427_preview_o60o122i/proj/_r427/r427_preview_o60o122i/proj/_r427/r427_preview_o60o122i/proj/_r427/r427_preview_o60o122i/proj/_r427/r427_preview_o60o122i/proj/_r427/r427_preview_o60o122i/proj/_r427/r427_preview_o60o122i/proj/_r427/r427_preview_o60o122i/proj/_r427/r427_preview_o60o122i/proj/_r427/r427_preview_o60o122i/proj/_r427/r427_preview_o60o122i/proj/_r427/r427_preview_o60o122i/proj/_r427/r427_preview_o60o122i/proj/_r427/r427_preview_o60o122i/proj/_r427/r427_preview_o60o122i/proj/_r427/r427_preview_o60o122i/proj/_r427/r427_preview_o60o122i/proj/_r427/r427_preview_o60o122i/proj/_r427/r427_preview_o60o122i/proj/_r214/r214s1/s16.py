# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
secs=X.SECS
def va2o(va):
    for s in secs:
        l=s.get('lo',s.get('va')); sz=s.get('vsize',s.get('rawsize'))
        if l<=va<l+sz: return s['rawptr']+(va-l)
    return None
print('secs:',[(s['name'],hex(s['va']),hex(s['vsize']),hex(s['rawptr']),hex(s['rawsize'])) for s in secs])
for base in (0xb78298,0xb78520,0xb78518):
    o=va2o(base)
    if o is None: print(hex(base),'unmapped'); continue
    print('--0x%x = %s'%(base,[hex(struct.unpack_from('<I',R,o+4*k)[0]) for k in range(6)]))
print('=== 0x7d4bf0 head ===')
o=X.r2o(0x7d4bf0)
for i in list(X.md_d.disasm(R[o:o+0x60],0x7d4bf0))[:14]: print('   %08x %-9s %s'%(i.address,i.mnemonic,i.op_str))
print('=== 0x7cdf2e head ===')
o=X.r2o(0x7cdf2e)
for i in list(X.md_d.disasm(R[o:o+0x80],0x7cdf2e))[:18]: print('   %08x %-9s %s'%(i.address,i.mnemonic,i.op_str))
