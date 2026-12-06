import sys,re,collections
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings
c=Corpus()
def imm(t):
    t=t.strip()
    try: return int(t,16) if t.startswith('0x') else int(t,10)
    except: return None
cat1=[];c2={1:[],2:[],3:[],4:[]};regform1=[]
for i,(a,bs,mn,op) in enumerate(c.ins):
    if mn!='cmp': continue
    if op.startswith('dword ptr [0xa8b238],'):
        v=imm(op.split(',',1)[1])
        if v is not None: cat1.append((a,v))
        else: regform1.append((a,op.split(',',1)[1].strip()))
        continue
    m=re.match(r'^(eax|edx|ecx|ebx|esi|edi), (\S+)$',op)
    if not m: continue
    v=imm(m.group(2))
    if v is None: continue
    for k in (1,2,3,4):
        if i-k<0: break
        pa,pbs,pmn,pop=c.ins[i-k]
        if pmn=='mov' and pop=='%s, dword ptr [0xa8b238]'%m.group(1):
            c2[k].append((a,v)); break
print("cat1 cmp [mem],imm =",len(cat1),dict(sorted(collections.Counter(v for _,v in cat1).items())))
print("cat1 register-form [mem],reg =",len(regform1),"targets=",sorted(set(t for _,t in regform1)))
for k in (1,2,3,4):
    print("cat2 within %d = %d  dist=%s"%(k,len(c2[k]),dict(sorted(collections.Counter(v for _,v in c2[k]).items()))))
