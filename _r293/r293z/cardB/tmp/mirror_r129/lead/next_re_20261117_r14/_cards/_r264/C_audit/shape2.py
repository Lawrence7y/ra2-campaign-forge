import pickle,re
from collections import Counter
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
tan=[i for i,(v,b,t) in enumerate(ins) if t.strip()=='call   0x4cad50']
print("sites",len(tan))
def mn(i):
    return ins[i][2].split(None,1)[0]
def op(i):
    p=ins[i][2].split(None,1)
    return p[1] if len(p)>1 else ''
pat=Counter()
rows=[]
for s in tan:
    seq=tuple(mn(s+k) for k in range(-5,7))
    pat[seq]+=1
for k,n in pat.most_common(): print(n,k)
print("distinct patterns",len(pat))
# canonical shape detail for main pattern: collect A,B,C,W
main=[s for s in tan if tuple(mn(s+k) for k in range(-5,7))==pat.most_common(1)[0][0]]
print("main count",len(main))
addr=lambda s,k: op(s+k).split('ds:')[-1] if 'ds:' in op(s+k) else op(s+k)
A=[];B=[];C=[];W=[]
for s in main:
    a=int(op(s-4).split('ds:')[1],16); b=int(op(s-3).split('ds:')[1],16); c=int(op(s+1).split('ds:')[1],16)
    w=int(op(s+5).split('ds:')[1].split(',')[0],16)
    A.append(a);B.append(b);C.append(c);W.append(w)
print("main W: n=%d uniq=%d min=%08x max=%08x sorted_inc=%s"%(len(W),len(set(W)),min(W),max(W),W==sorted(W)))
print("A uniq",len(set(A)),"B uniq",len(set(B)),"C uniq",len(set(C)))
print("A range %08x..%08x B %08x..%08x C %08x..%08x"%(min(A),max(A),min(B),max(B),min(C),max(C)))
print("W first3",["%08x"%x for x in W[:3]],"last3",["%08x"%x for x in W[-3:]])
# all 1008 slots
alls=set(A)|set(B)|set(C)|set(W)
print("union slots",len(alls),"total entries",len(A)+len(B)+len(C)+len(W))
diff=[s for s in tan if s not in main]
print("non-main sites",len(diff))
for s in diff:
    print("DIFF at %08x"%ins[s][0])
    for k in range(-6,8): print("   ",("%08x"%ins[s+k][0]),ins[s+k][2])
import json
json.dump({"A":A,"B":B,"C":C,"W":W,"alls":sorted(alls)},open('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_r264/C_audit/slots.json','w'))
