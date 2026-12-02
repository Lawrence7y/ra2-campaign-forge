import sys,re,struct
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,window,fbody,fbody_tbl
c=Corpus(); S=Strings()
# find true function start containing 0x55ddaa: scan backwards to nop/int3/ret boundary
def startof(a):
    i=c.a2i[a]
    while i>0:
        pm=c.ins[i-1]
        if pm[2] in ('nop','int3') or pm[2].startswith('ret'): return c.ins[i][0]
        i-=1
    return c.ins[0][0]
for t in (0x55ddaa,0x55dbcd,0x55dacb):
    print(hex(t),'-> start',hex(startof(t)))
s=startof(0x55ddaa)
for a,mn,op in window(c,s,0x55dedb):
    print('%x %s %s'%(a,mn,op))
