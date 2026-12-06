# R275: what IS the .detour payload at VA 0xb93040? MZ-looking header but e_lfanew->0x00008001.
import struct,sys
sys.path.insert(0,'_r275')
from common import B,sec_of,dw
raw=0x497000
va=0xb93000
print('.detour 32-byte header:',B[raw:raw+0x20].hex(' '))
head=B[raw:raw+0x40]
print('rec4 dwords:',[hex(x) for x in struct.unpack('<16I',head)[:16]])
p=raw+0x40
print('payload first 0x40:',B[p:p+0x40].hex(' '))
e=struct.unpack_from('<I',B,p+0x3c)[0]
print('e_lfanew',hex(e),'-> bytes',B[p+e:p+e+8].hex(' '))
# is the payload compress-looking? entropy of .detour[0x40:0x2718]
import math,collections
seg=B[p:raw+0x2718]
c=collections.Counter(seg); n=len(seg)
H=-sum(v/n*math.log2(v/n) for v in c.values())
print('payload len',n,'distinct bytes',len(c),'entropy %.4f bits/byte'%H)
# compare: .text entropy sample and .rdata sample of same length
for nm,off in (('.text',0x1000),('.rdata',0x3e1000),('.data',0x412000)):
    s=B[off:off+n]; cc=collections.Counter(s); H2=-sum(v/n*math.log2(v/n) for v in cc.values())
    print('  %-7s entropy %.4f  distinct %d'%(nm,H2,len(cc)))
# does it contain ASCII strings suggesting a tool?
import re
strs=re.findall(rb'[ -~]{6,}',seg)
print('ascii runs >=6:',len(strs),'sample',[s.decode('latin1') for s in strs[:12]])
# PDB / tool markers in whole image
for pat in (b'RSDS',b'Rich',b'.detour',b'Dtr',b'xyr',b'xwis'):
    idx=[i for i in range(len(B)) if B.startswith(pat,i)][:6]
    print('marker',pat,'->',[hex(i) for i in idx])
