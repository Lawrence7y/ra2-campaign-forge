import pickle,pefile,struct,re,json,bisect
from collections import Counter
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
p=pefile.PE('ra2bench/gamemd.exe'); base=p.OPTIONAL_HEADER.ImageBase
M=json.load(open('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_r264/C_audit/main252.json'))
kinds={a:k for k in M for a in M[k]}; S=set(kinds)
vas=[v for v,b,t in ins]
print("=== A. 5 sentinel loops: write-address set ∩ slot set ===")
loops=[('4a88c0',0x8a0360,0x18,0x8a03d8),('545150',0xaa1060,0x4,0xaa1070),('56c210',None,4,0xabd458),
       ('59640a',0xabe328,0x8,0xabe368),('758b70a',0xb45a90,0x4,0xb45ad0),('758b70b',0xb45ad0,0x4,0xb45b10)]
for nm,st,step,end in loops:
    if st is None:
        print("  loop %-8s base not immediate (start %s) -> indeterminate by static imm"%(nm,hex(end))); continue
    addrs=list(range(st,end,step))
    hit=[a for a in addrs if a in S]
    near=[a for a in S if st<=a<end]
    print("  loop %-8s writes %d dwords in [%08x,%08x) step %d ; write-addr hits slots=%d ; slots inside range=%d %s"%(
      nm,len(addrs),st,end,step,len(hit),len(near),['%08x'%a for a in near[:4]]))
print("=== B. shape-start reachability as data dword anywhere in file ===")
raw=open('ra2bench/gamemd.exe','rb').read()
starts=[ins[s-5][0] for s in [i for i,(v,b,t) in enumerate(ins) if t.strip()=='call   0x4cad50' and tuple(ins[i+k][2].split(None,1)[0] for k in range(-5,7))==('nop','fld','fsub','sub','fstp','call','fmul','add','fmul','call','mov','ret')]]
cnt=0; ex=[]
for a in starts:
    pat=struct.pack('<I',a); n=raw.count(pat)
    if n: cnt+=1; ex.append(('%08x'%a,n))
print("  shape starts appearing as dword anywhere: %d/252 ; samples %s"%(cnt,ex[:6]))
print("=== C. indirect-write check: slot address loaded into register then stored through [reg] ===")
ind=[]
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    m=re.match(r'(mov|lea)\s+(\w+),(0x[0-9a-f]{6,8})$',ts)
    if not m: continue
    a=int(m.group(3),16)
    if a not in S: continue
    reg=m.group(2)
    for j in range(i+1,min(i+30,len(ins))):
        tj=ins[j][2].strip()
        if re.match(r'mov\s+(DWORD|QWORD|WORD|BYTE) PTR \[%s'%reg,tj) or re.match(r'(fstp|fst|fistp)\s+(DWORD|QWORD|WORD) PTR \[%s'%reg,tj):
            ind.append(('%08x'%v,'%08x'%ins[j][0],ts,tj)); break
print("  suspicious indirect stores via slot address:",len(ind))
for x in ind[:6]: print("   ",x)
print("=== D. final item-3 histogram (textual, dest-aware) ===")
def classify(ts):
    mn=ts.split(None,1)[0]; rest=ts.split(None,1)[1] if ' ' in ts else ''
    ops=[];d=0;cur=''
    for ch in rest:
        if ch=='[':d+=1
        elif ch==']':d-=1
        if ch==',' and d==0: ops.append(cur);cur=''
        else: cur+=ch
    if cur: ops.append(cur)
    ops=[o.strip() for o in ops]
    if mn.startswith('fst') or mn.startswith('fist'): return 'W'
    if mn.startswith('mov'): return 'W' if ops and ops[0].startswith('ds:') else 'R'
    return 'R'
wr=Counter(); rd=Counter(); tot=0
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    if 'ds:0x' not in ts: continue
    acc=classify(ts)
    seen=set()
    for m in re.finditer(r'ds:0x([0-9a-f]{5,8})',ts):
        a=int(m.group(1),16)
        if a in S and a not in seen:
            seen.add(a); tot+=1
            (wr if acc=='W' else rd)[a]+=1
print("  write-count hist over 1008 slots:",dict(Counter(wr[a] for a in S)))
print("  read-count hist:",dict(Counter(rd[a] for a in S)))
print("  total textual slot refs:",tot)
print("=== E. item-5 bit extraction negatives recomputed ===")
for cc in (0x0E7F,0x027F,0x0A7F,0x1E7F,0x0E7E,0x067F):
    print("  cw=0x%04x -> RC bits[11:10]=%d (0=near,1=down,2=up,3=trunc) ; PC bits[9:8]=%d"%(cc,(cc>>10)&3,(cc>>8)&3))
