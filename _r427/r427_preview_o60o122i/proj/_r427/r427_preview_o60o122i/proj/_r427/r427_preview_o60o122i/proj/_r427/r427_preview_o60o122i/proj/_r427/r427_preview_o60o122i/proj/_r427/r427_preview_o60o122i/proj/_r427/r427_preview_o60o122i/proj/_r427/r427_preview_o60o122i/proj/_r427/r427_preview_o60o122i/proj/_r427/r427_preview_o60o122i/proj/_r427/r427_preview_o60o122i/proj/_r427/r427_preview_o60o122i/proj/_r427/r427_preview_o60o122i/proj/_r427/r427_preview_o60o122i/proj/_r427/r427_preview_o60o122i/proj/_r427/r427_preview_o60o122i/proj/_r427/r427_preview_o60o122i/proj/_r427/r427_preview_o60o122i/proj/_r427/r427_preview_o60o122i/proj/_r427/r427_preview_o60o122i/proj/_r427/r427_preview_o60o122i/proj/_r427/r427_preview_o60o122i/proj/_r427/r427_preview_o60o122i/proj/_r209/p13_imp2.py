# -*- coding: utf-8 -*-
"""解析 [0x7e14a4] 对应的 USER32 导入函数名。"""
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
ILT=0xb933dc; IAT0=0x7e1394; slot=0x7e14a4
idx=(slot-IAT0)//4
print('idx=%d'%idx)
for k in range(idx-2,idx+3):
    thunk=struct.unpack_from('<I',P.RAW,P.r2o(ILT)+4*k)[0]
    if thunk & 0x80000000:
        print('  [%d] IAT 0x%x ordinal=%d'%(k,IAT0+4*k,thunk&0xffff))
    else:
        o=P.r2o(thunk+2)
        nm=P.RAW[o:P.RAW.find(b'\0',o,o+64)].decode('latin1') if o else '?'
        hint=struct.unpack_from('<H',P.RAW,P.r2o(thunk))[0]
        print('  [%d] IAT 0x%x hint=%d name=%s'%(k,IAT0+4*k,hint,nm))
print('slot 0x%x -> idx %d'%(slot,idx))
# also the neighbour at 0x7e14a0, 0x7e14a8
for s in (0x7e149c,0x7e14a0,0x7e14a4,0x7e14a8):
    k=(s-IAT0)//4
    thunk=struct.unpack_from('<I',P.RAW,P.r2o(ILT)+4*k)[0]
    o=P.r2o(thunk+2)
    print('  0x%x idx=%d name=%s'%(s,k,P.RAW[o:P.RAW.find(b'\0',o,o+64)].decode('latin1') if o and not (thunk&0x80000000) else 'ORD'))
