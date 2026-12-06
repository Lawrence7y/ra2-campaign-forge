import sys,re
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,fbody_tbl
c=Corpus(); S=Strings()
P=[];F=[]
def chk(n,cond,extra=''):
    (P if cond else F).append(n); print(('PASS ' if cond else 'FAIL ')+n+('  '+extra if extra else ''))
# NOTE bug fix: op field excludes mnemonic. m27 patterns with leading 'mov ' were wrong.
w=[(a,mn,op) for a,bs,mn,op in c.ins if mn=='mov' and op.startswith('dword ptr [0xa8b238]')]
r=[(a,mn,op) for a,bs,mn,op in c.ins if mn=='mov' and re.match(r'^(eax|ecx|edx|esi|edi|ebx), dword ptr \[0xa8b238\]$',op)]
print("field0 direct writes=%d; register reads=%d"%(len(w),len(r)))
for a,mn,op in w[:10]: print("   W %x %s"%(a,op))
print("write values dist:",{})
import collections
vals=collections.Counter(op.split(',',1)[1].strip() for _,_,op in w)
print("write RHS:",dict(vals))
chk("field 0 (GameType) has direct writers", len(w)>0, str(len(w)))
chk("field 0 read directly into registers", len(r)>0, str(len(r)))
# negative control: bogus address must yield 0
bogus=[1 for a,bs,mn,op in c.ins if '0xa8b2ff' in op]
chk("negative control: bogus global 0xa8b2ff has few refs", len(bogus)<5, str(len(bogus)))
print("RESULT %d PASS / %d FAIL"%(len(P),len(F)))
