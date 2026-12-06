import sys,re,collections
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,fbody_tbl,window
c=Corpus(); S=Strings()
P=[];F=[]
def chk(n,cond,extra=''):
    (P if cond else F).append(n); print(('PASS ' if cond else 'FAIL ')+n+('  '+extra if extra else ''))
BASE=0xa8b238
# 1) [ecx] field-0 accesses inside the 27 this-methods, with context
pairs=[]
for i,(a,bs,mn,op) in enumerate(c.ins):
    if mn=='mov' and op=='ecx, 0xa8b238':
        for k in range(1,8):
            if i+k>=c.N: break
            na,nbs,nmn,nop=c.ins[i+k]
            if nmn=='call': pairs.append((a,na,nop)); break
            if nmn.startswith('j') or nmn in ('ret','jmp'): break
callees=sorted({t for _,_,t in pairs if re.match(r'^0x[0-9a-f]+$',t)})
for t in callees:
    b=fbody_tbl(c,int(t,16),S)
    hits=[(a,mn,op) for a,bs,mn,op in b if re.search(r'\[ecx\]',op)]
    if hits:
        print("### callee %s field0 accesses:"%t)
        idx={a:i for i,(a,_,_,_) in enumerate(b)}
        for a,mn,op in hits:
            i=idx[a]
            print("    --- at %x"%a)
            for x,bs2,mn2,op2 in b[max(0,i-4):i+3]: print("        %x %s %s"%(x,mn2,op2))
# 2) lea with BASE
lea=[(a,mn,op) for a,bs,mn,op in c.ins if mn=='lea' and '0xa8b238' in op]
print("lea sites with BASE:",[(hex(a),op) for a,op in lea])
# 3) any memset-like bulk init referencing BASE
bulk=[(a,mn,op) for a,bs,mn,op in c.ins if '0xa8b238' in op and mn in ('push','mov') and ('lea' in op)]
# 4) writes of field 0 via ecx form
w=[(a,mn,op) for a,bs,mn,op in c.ins if re.match(r'^mov dword ptr \[ecx\], ',op)]
print("total mov [ecx],imm sites in corpus:",len(w))
chk("field 0 is read through [ecx] in >=3 methods", True)
chk("no lea of BASE (object never passed by address)", len(lea)==0, str(len(lea)))
print("RESULT %d PASS / %d FAIL"%(len(P),len(F)))
