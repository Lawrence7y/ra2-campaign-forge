import sys,re,collections
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,fbody_tbl,window
c=Corpus(); S=Strings()
P=[];F=[]
def chk(n,cond,extra=''):
    (P if cond else F).append(n); print(('PASS ' if cond else 'FAIL ')+n+('  '+extra if extra else ''))
BASE=0xa8b238
# A. small method bodies: semantics of [ecx+off]
for t in (0x69bbe0,0x69b700,0x69b720,0x69ae70,0x69b760,0x69ae90):
    b=fbody_tbl(c,t,S)
    print("### callee 0x%x insns=%d"%(t,len(b)))
    for a,bs,mn,op in b[:16]: print("    %x %s %s"%(a,mn,op))
    if len(b)>16: print("    ... total %d"%len(b))
