import pickle,pefile,struct,re,json,bisect,math
from collections import Counter,defaultdict
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
p=pefile.PE('ra2bench/gamemd.exe'); base=p.OPTIONAL_HEADER.ImageBase
va2i={v:i for i,(v,b,t) in enumerate(ins)}
st=[0]
for i in range(1,len(ins)):
    if ins[i-1][2].strip().startswith(('ret','int3','hlt')):
        j=i
        while j<len(ins) and ins[j][2].strip().startswith(('nop','int3','hlt')): j+=1
        if j<len(ins): st.append(j)
st=sorted(set(st)); fof=lambda i: ins[st[bisect.bisect_right(st,i)-1]][0]
# rebuild 252 main slots
main=[]
for s in [i for i,(v,b,t) in enumerate(ins) if t.strip()=='call   0x4cad50']:
    if tuple(ins[s+k][2].split(None,1)[0] for k in range(-5,7))==('nop','fld','fsub','sub','fstp','call','fmul','add','fmul','call','mov','ret'): main.append(s)
A=[];B=[];C=[];W=[]
for s in main:
    op=lambda k: ins[s+k][2].split(None,1)[1]
    A.append(int(op(-4).split('ds:')[1],16)); B.append(int(op(-3).split('ds:')[1],16))
    C.append(int(op(1).split('ds:')[1],16)); W.append(int(op(5).split('ds:')[1].split(',')[0],16))
json.dump({"A":A,"B":B,"C":C,"W":W},open('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_r264/C_audit/main252.json','w'))
kinds={}
for nm,L in (('A',A),('B',B),('C',C),('W',W)):
    for a in L: kinds[a]=nm
S=set(kinds)
# write sites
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
    if mn.startswith('mov'):
        return 'W' if ops and ops[0].startswith('ds:') else 'R'
    return 'R'
wr=defaultdict(list); rd=defaultdict(list); taken=[]
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    if 'ds:0x' in ts:
        acc=classify(ts)
        for m in re.finditer(r'ds:0x([0-9a-f]{5,8})',ts):
            a=int(m.group(1),16)
            if a in S:
                (wr if acc=='W' else rd)[a].append((v,fof(i),ts))
    else:
        for m in re.finditer(r'\b0x([0-9a-f]{6,8})\b',ts):
            a=int(m.group(1),16)
            if a in S: taken.append((v,ts,fof(i),a))
print("== ITEM3 ===")
print("slots=%d ; write-site count hist=%s ; read-only slots=%d ; multi-write slots=%d"%(
  len(S),dict(Counter(len(wr[a]) for a in S)),sum(1 for a in S if not wr[a]),sum(1 for a in S if len(wr[a])>1)))
print("write mnemonics:",dict(Counter(w[2].split(None,1)[0] for a in S for w in wr[a])))
print("address-taken (bare immediate) hits:",len(taken))
for t in taken[:12]: print("   %08x %-16s %s func=%08x slot=%s"%(t[0],t[1],"",t[2],kinds[t[3]]))
print("== ITEM6 ===")
raw=open('ra2bench/gamemd.exe','rb').read()
pat=struct.pack('<d',0.017453292519943295); offs=[];i=raw.find(pat)
while i!=-1: offs.append(i); i=raw.find(pat,i+1)
copies=[]
for o in offs:
    for s in p.sections:
        if s.PointerToRawData<=o<s.PointerToRawData+s.SizeOfRawData:
            copies.append(base+s.VirtualAddress+(o-s.PointerToRawData)); break
print("copies=%d uniq=%d"%(len(copies),len(set(copies))))
copyset=set(copies)
pi=defaultdict(list)
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    for m in re.finditer(r'ds:0x([0-9a-f]{5,8})',ts):
        a=int(m.group(1),16)
        if a in copyset: pi[a].append((v,fof(i),ts))
writerfuncs={f for a in S for v,f,ts in wr[a]}
print("A/B/C/W writer funcs=%d"%len(writerfuncs))
for nm,L in (('A',A),('B',B),('C',C),('W',W)):
    fs={wr[a][0][1] for a in L if wr[a]}
    print("  %s slots=%d distinct writer funcs=%d"%(nm,len(L),len(fs)))
rec_reads=0; rec_n=0
dist=[]
for a in sorted(copyset):
    L=pi[a]; fr=[x for x in L if x[1] in writerfuncs]
    if fr: rec_n+=1; rec_reads+=len(fr)
    dist.append((len(L),len(fr),'%08x'%a,[ '%08x'%x[1] for x in L][:4]))
print("copies read by record writer funcs: %d ; total such read sites: %d"%(rec_n,rec_reads))
print("(totalrefs, recordrefs, addr, funcs) histogram:",dict(Counter((d[0],d[1]) for d in dist)))
print("copies with 0 record reads:",[d[2] for d in dist if d[1]==0])
print("0x7e5ed0 detail:",[('%08x'%v,'%08x'%f,t) for v,f,t in pi[0x7e5ed0]][:8])
print("0x7f4fb8 detail:",[('%08x'%v,'%08x'%f,t) for v,f,t in pi[0x7f4fb8]])
print("0x839530 detail:",[('%08x'%v,'%08x'%f,t) for v,f,t in pi[0x839530]])
# does 0x712170 / 0x659ac0 touch record slots?
for f in (0x712170,0x659ac0,0x659ff0):
    hits=[('%08x'%a,kinds[a]) for a in S for v,ff,ts in rd[a]+wr[a] if ff==f]
    print("func %08x touches record slots: %d %s"%(f,len(hits),hits[:5]))
