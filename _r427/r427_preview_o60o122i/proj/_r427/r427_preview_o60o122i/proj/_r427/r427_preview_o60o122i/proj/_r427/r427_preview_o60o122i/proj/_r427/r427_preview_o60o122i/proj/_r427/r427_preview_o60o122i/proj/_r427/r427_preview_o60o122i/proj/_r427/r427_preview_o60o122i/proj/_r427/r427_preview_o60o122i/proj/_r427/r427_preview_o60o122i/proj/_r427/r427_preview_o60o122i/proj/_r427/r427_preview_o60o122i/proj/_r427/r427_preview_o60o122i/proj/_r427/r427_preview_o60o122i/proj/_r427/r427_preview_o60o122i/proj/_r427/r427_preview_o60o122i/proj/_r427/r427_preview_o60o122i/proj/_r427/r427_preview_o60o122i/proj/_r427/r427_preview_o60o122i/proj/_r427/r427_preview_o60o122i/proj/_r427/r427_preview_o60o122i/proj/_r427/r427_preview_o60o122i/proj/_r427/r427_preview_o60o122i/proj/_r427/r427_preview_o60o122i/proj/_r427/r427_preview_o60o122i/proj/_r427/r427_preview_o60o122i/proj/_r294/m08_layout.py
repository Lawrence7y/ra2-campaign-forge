import sys,re,struct
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,fbody,fbody_tbl,window
c=Corpus(); S=Strings()
P=[];F=[]
def chk(n,cond,extra=''):
    (P if cond else F).append(n); print(('PASS ' if cond else 'FAIL ')+n+('  '+extra if extra else ''))
def dump(t,limit=200):
    b=fbody_tbl(c,t,S)
    print("### 0x%x insns=%d range %x..%x"%(t,len(b),b[0][0],b[-1][0]))
    for a,bs,mn,op in b[:limit]: print("   %x %s %s"%(a,mn,op))
    return b
print("=== ctor2 0x558790 ==="); b2=dump(0x558790)
print("=== slot4 0x559ed0 ==="); b4=dump(0x559ed0,140)
print("=== 0x69bb40 head ==="); 
for a,mn,op in window(c,0x69bb40,0x69bbb0): print("   %x %s %s"%(a,mn,op))
print("=== 0x67fd20 head ==="); b5=dump(0x67fd20,120)
print("RESULT %d PASS/%d FAIL"%(len(P),len(F)))
