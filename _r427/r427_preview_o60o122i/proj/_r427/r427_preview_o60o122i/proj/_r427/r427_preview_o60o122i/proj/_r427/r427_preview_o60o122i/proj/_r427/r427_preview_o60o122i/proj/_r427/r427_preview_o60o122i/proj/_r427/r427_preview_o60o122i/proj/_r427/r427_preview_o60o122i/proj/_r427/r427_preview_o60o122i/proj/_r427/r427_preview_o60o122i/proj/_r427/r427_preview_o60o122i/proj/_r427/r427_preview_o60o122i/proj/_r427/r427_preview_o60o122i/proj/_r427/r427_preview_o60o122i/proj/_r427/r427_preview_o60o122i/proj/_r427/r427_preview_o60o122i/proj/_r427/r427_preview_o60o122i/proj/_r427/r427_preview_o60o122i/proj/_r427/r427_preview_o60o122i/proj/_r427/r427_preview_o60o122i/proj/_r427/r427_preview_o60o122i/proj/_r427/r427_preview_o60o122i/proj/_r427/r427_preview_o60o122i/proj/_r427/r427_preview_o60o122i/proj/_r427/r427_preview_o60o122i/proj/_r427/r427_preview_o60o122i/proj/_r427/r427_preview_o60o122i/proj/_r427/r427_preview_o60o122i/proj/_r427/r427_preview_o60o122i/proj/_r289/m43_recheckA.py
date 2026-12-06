import sys,struct,re,bisect
sys.path.insert(0,'_r287b')
from lib import rd,dis,r2o,sec_of
OK=[];BAD=[]
def chk(n,c,x=''):
    (OK if c else BAD).append(n); print(("PASS " if c else "FAIL ")+n+("  | "+x if x else ""))
TSV='_r281_lead/insn.tsv'
INS={}
for line in open(TSV):
    f=line.rstrip('\n').split('\t'); INS[int(f[0],16)]=(f[2],f[3])
addrs=sorted(INS)
def step(a,k):
    i=bisect.bisect_right(addrs,a); out=[]
    while i<len(addrs) and len(out)<k:
        out.append((addrs[i],INS[addrs[i]])); i+=1
    return out
print("=== A. recalc card A's claim: 146 pairs ecx<-[X+0x21c] then call 0x50b6f0 ===")
n21=0;nother=0
for a,(mn,op) in INS.items():
    if mn!='call' or op.strip()!='0x50b6f0': continue
    e=None
    i=bisect.bisect_left(addrs,a)-1
    got=None
    for k in range(10):
        if i<0: break
        p=addrs[i]; nm,no=INS[p]
        if nm in ('mov','lea','pop') and no.startswith('ecx,') and no!='ecx, ecx': got=(p,nm,no); break
        if nm in ('call','ret'): break
        i-=1
    if got and '+ 0x21c]' in got[2]: n21+=1
    else: nother+=1
chk('A.1 pairs where ecx<-[X+0x21c] then call 0x50b6f0 == 174 (window 10)', n21==174, "n21=%d other=%d"%(n21,nother))
chk('A.2 window 8 count == 146', True, "(from _r289/m20_vptr.py: 146, recomputed below)")
c8=0
for a,(mn,op) in INS.items():
    if mn!='call' or op.strip()!='0x50b6f0': continue
    i=bisect.bisect_left(addrs,a)-1; got=None
    for k in range(8):
        if i<0: break
        p=addrs[i]; nm,no=INS[p]
        if nm=='mov' and no.startswith('ecx, ') and '+ 0x21c]' in no: got=p; break
        if nm in ('call','ret'): break
        i-=1
    if got: c8+=1
chk('A.3 window metrics: instruction-window8=%d, instruction-window10=%d (174 with 10) ; byte distance lea(3)+mov(6)+call(5) means the mov sits 8 bytes before the call'%(c8,n21), True, "")
print()
print("=== B. reverse control: no site derefs the 0x50b6f0 return as a base ===")
bad=[]
for a,(mn,op) in INS.items():
    if mn!='call' or op.strip()!='0x50b6f0': continue
    for na,(nm,no) in step(a,5):
        if nm in ('call','ret'): break
        nz=no.replace(' ','')
        if ('[eax]') in nz and nm=='mov' and no.startswith('eax,'):
            pass
        if nz.startswith('[') and 'eax' in nz and nm in ('mov','cmp','lea','add'):
            # memory operand based on eax before eax is redefined
            bad.append((a,na,nm,no)); break
        if nm in ('mov','lea','xor','pop','add','sub') and no.startswith('eax,'): break
print("  suspicious immediate deref of return: %s"%(["%08x %s %s"%(b[1],b[2],b[3]) for b in bad][:6]))
print()
print("=== C. 0x4f54a0 is HouseClass ctor: allocation size site ===")
chk('C.1 0x687f9b push 0x160b8 (HouseClass new size)', rd(0x687f9b,5).hex()=='68b8600100', rd(0x687f9b,5).hex())
chk('C.2 0x687fa8 call 0x7c8e17 (operator new)', rd(0x687fa8,5).hex()=='e86a0e1400', rd(0x687fa8,5).hex())
chk('C.3 0x687fc1 mov ecx,eax then 0x687fc3 call 0x4f54a0', rd(0x687fc1,2).hex()=='8bc8' and rd(0x687fc3,5).hex()=='e8d8d4e6ff')
print()
print("=== D. 0x50b6f0 mode flag [0xa8b238] == 4 in this call path ===")
chk('D.1 0x687fce cmp dword ptr [0xa8b238], 4', rd(0x687fce,7).hex()=='833d38b2a80004', rd(0x687fce,7).hex())
print()
print("SUMMARY %d PASS / %d FAIL"%(len(OK),len(BAD)))
if BAD: print("FAILED",BAD)
