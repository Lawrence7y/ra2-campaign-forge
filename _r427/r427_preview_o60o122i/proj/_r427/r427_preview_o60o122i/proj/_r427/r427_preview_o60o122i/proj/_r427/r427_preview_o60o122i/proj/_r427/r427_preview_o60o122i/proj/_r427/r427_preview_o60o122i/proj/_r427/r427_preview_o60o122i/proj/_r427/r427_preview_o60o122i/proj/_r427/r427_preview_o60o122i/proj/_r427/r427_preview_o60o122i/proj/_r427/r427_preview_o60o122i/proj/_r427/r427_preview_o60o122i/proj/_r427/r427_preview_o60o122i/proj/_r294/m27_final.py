import sys,re,collections
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,fbody_tbl,window
c=Corpus(); S=Strings()
P=[];F=[]
def chk(n,cond,extra=''):
    (P if cond else F).append(n); print(('PASS ' if cond else 'FAIL ')+n+('  '+extra if extra else ''))
BASE=0xa8b238
# 1) writes to field 0 (direct addressing)
w=[(a,mn,op) for a,bs,mn,op in c.ins if re.match(r'^mov dword ptr \[0xa8b238\], ',op)]
r=[(a,mn,op) for a,bs,mn,op in c.ins if re.match(r'^mov (eax|ecx|edx|esi|edi|ebx), dword ptr \[0xa8b238\]$',op)]
print("field0 direct writes=%d reads(reg)=%d"%(len(w),len(r)))
print("writers:",[(hex(a),op) for a,op in [(x,o) for x,_,o in w]][:12])
# 2) ebp in 0x684a9a
print("=== ebp defs in host 0x684a9a ===")
b=fbody_tbl(c,0x684a9a,S)
for a,bs,mn,op in b:
    if op.startswith('ebp') or op.endswith(', ebp') or op=='ebp': print("   %x %s %s"%(a,mn,op))
# 3) 0x69b170 full body
print("=== 0x69b170 full body (%d) ==="%len(b))
b2=fbody_tbl(c,0x69b170,S)
for a,bs,mn,op in b2[:60]: print("   %x %s %s"%(a,mn,op))
chk("field 0 has direct writers", len(w)>0, str(len(w)))
chk("field 0 has direct register readers", len(r)>0, str(len(r)))
# 4) is BASE ever pushed as an argument (address escape)?
push=[(a,op) for a,bs,mn,op in c.ins if mn=='push' and op=='0xa8b238']
print("push 0xa8b238 sites:",len(push))
chk("address never escapes via push", len(push)==0, str(len(push)))
print("RESULT %d PASS / %d FAIL"%(len(P),len(F)))
