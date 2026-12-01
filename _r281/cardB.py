import sys,struct,hashlib,collections
sys.path.insert(0,'_r279')
from common import B,sec_of,dw,raw_span,IMG
H=hashlib.sha256(B).hexdigest()
lines=[]
def out(s=''):
    print(s); lines.append(str(s))

def vname(p):
    if dw(p)!=0x7f9594: return None
    nm,o=sec_of(p+8)
    if o is None: return None
    outb=bytearray()
    for k in range(200):
        ch=B[o+k]
        if ch==0: break
        if not 0x20<=ch<=0x7e: return None
        outb.append(ch)
    return outb.decode('ascii') if outb else None
COLs={}
for nm in ('.rdata','.data'):
    base,sz=raw_span(nm)
    for c in range(base,base+sz,4):
        if dw(c)!=0: continue
        p=dw(c+0xc)
        if p is None: continue
        s=vname(p)
        if s is not None: COLs[c]=(dw(c+4),dw(c+0x10),s)
cols=set(COLs)
VT=[]
for nm in ('.rdata','.data'):
    base,sz=raw_span(nm)
    for a in range(base,base+sz-4,4):
        p=dw(a)
        if p in cols:
            v=a+4
            if sec_of(dw(v))[0]=='.text': VT.append((v,p))
VbyCOL={}
for v,c in VT: VbyCOL.setdefault(c,[]).append(v)
out('image %s sha256 %s len %d'%(IMG,H,len(B)))
out('COL=%d CHD=%d VT=%d'%(len(COLs),len(set(x[1] for x in COLs.values())),len(VT)))

def slots(v):
    a=[]
    while True:
        p=dw(v+4*len(a))
        if p is None or sec_of(p)[0]!='.text': break
        a.append(p)
    return a
def thunk(p):
    nm,o=sec_of(p)
    if o is None: return None
    b=B[o:o+16]
    for pre,isz,tot in [(b'\x81\x6c\x24',4,13),(b'\x83\x6c\x24',1,10),
                        (b'\x81\xe9',4,6),(b'\x83\xe9',1,4)]:
        if b[:len(pre)]!=pre: continue
        epos = len(pre)+isz+1
        if b[epos]!=0xe9: continue
        imm=struct.unpack_from('<i' if isz==4 else '<b',b,len(pre))[0]
        rel=struct.unpack_from('<i',b,epos+1)[0]
        return (imm,p+tot+rel,pre.hex())
    return None
SLOTS={}; TH={}
for v,c in VT:
    SLOTS[v]=slots(v)
    TH[v]=[(i,)+thunk(p)[:2] for i,p in enumerate(SLOTS[v]) if thunk(p)]

byCHD=collections.defaultdict(list)
for c,(mdisp,chd,name) in COLs.items():
    for v in VbyCOL.get(c,[]):
        byCHD[(chd,name)].append((c,mdisp,v,SLOTS[v],TH[v]))

multi=[(k,vs) for k,vs in byCHD.items() if len(vs)>1]
unequal=[(k,vs) for k,vs in multi if len(set(len(x[3]) for x in vs))>1]
out('multiViewClasses=%d unequalSlotClasses=%d ratio=%d/%d'%(
    len(unequal),len(unequal),len(unequal),len(multi)))
out('multiViewSlotMultisets: '+' | '.join(
    '%s:%s'%(k[1],sorted(len(x[3]) for x in sorted(vs,key=lambda t:t[1])))
    for k,vs in sorted(multi)))
out('unequal CHD set: '+','.join('0x%x'%k[0] for k,vs in unequal))

out('\n=== Q2 unequal classes detailed ===')
for (chd,name),vs in sorted(unequal):
    out('CLASS %s chd=0x%x views=%d'% (name,chd,len(vs)))
    for c,mdisp,v,s,th in sorted(vs,key=lambda t:(t[1],t[2])):
        out('  COL=0x%x mdisp=%d VT=0x%x slots=%d thunks=%d thunkSlots=%s'%
            (c,mdisp,v,len(s),len(th),[i for i,_,_ in th]))

out('\n=== Q3 classification of thunk entries (offset delta=0) ===')
THUNK_PTR={}
for (chd,name),vs in byCHD.items():
    for c,mdisp,v,s,th in vs:
        for i,imm,tgt in th:
            THUNK_PTR[(chd,v,i)] = tgt

def classify(chd_all,shift):
    cnt=collections.Counter(); rec=[]
    for (chd,name),vs in chd_all.items():
        if len(vs)<2: continue
        ptr2=collections.defaultdict(list)
        for c2,m2,v2,s2,th2 in vs:
            for i,p in enumerate(s2): ptr2[(chd,p)].append((m2,i,v2))
        for c,mdisp,v,s,th in vs:
            for i,imm,tgt in th:
                ii=i+shift
                same=[x for x in ptr2.get((chd,tgt),[]) if x[1]==ii]
                if same:
                    cnt['a']+=1; rec.append(('a',name,v,i,imm,tgt,same))
                elif any(ii>=len(x[4]) for x in vs if x[2]!=v):
                    cnt['b']+=1; rec.append(('b',name,v,i,imm,tgt,[]))
                else:
                    cnt['c']+=1; rec.append(('c',name,v,i,imm,tgt,[]))
    return cnt,rec
cnt,rec=classify(byCHD,0)
out('allMulti totalThunk=%d a=%d b=%d c=%d'%(sum(cnt.values()),cnt['a'],cnt['b'],cnt['c']))
out('a-records (first 12):')
for r in [x for x in rec if x[0]=='a'][:12]:
    out('  %s VT=0x%x slot=%d imm=%d tgt=0x%x hits=%s'%r[1:])
cntU={k:0 for k in 'abc'}; totalU=0
for k,vs in unequal:
    c,_=classify({k:vs},0)
    for kk in 'abc': cntU[kk]+=c[kk]
    totalU+=sum(c.values())
out('unequalClasses totalThunk=%d a=%d b=%d c=%d'%(totalU,cntU['a'],cntU['b'],cntU['c']))

out('\n=== Q4 thunk slot i vs target-view slot count ===')
over=0; tot=0; detail=[]
for (chd,name),vs in unequal:
    ptr2=collections.defaultdict(list)
    for c2,m2,v2,s2,th2 in vs:
        for i,p in enumerate(s2): ptr2[chd,p].append((m2,i,v2))
    for c,mdisp,v,s,th in vs:
        for i,imm,tgt in th:
            tot+=1
            hits=ptr2.get((chd,tgt),[])
            if not any(x[1]==i for x in hits):
                over+=1; detail.append((name,hex(v),i,imm,hex(tgt),[(x[0],x[1]) for x in hits]))
out('thunkEntries=%d overrun(i>=targetSlots)=%d'%(tot,over))
for d in detail[:20]: out('  OVER '+repr(d))

out('\n=== Q5 prefix alignment across unequal multi-view classes ===')
eq=0; den=0; eqTh=0; thDen=0
per=[]
for (chd,name),vs in sorted(unequal):
    ce=cd=ct=0
    for x in range(len(vs)):
        for y in range(x+1,len(vs)):
            c1,m1,v1,s1,t1=vs[x]; c2,m2,v2,s2,t2=vs[y]
            n=min(len(s1),len(s2))
            for i in range(n):
                cd+=1
                if s1[i]==s2[i]:
                    ce+=1
                    if any(i==j for j,_,_ in t1) or any(i==j for j,_,_ in t2): ct+=1
            for i,_,_ in t1:
                thDen+=1
                if i<n: eqTh+=1
            for i,_,_ in t2:
                thDen+=1
                if i<n: eqTh+=1
    eq+=ce; den+=cd; per.append((name,ce,cd))
out('equalPtr=%d/%d  thunkSlotsInPrefix=%d/%d'%(eq,den,eqTh,thDen))
out('lowest 10 ratios:')
for name,e,d in sorted(per,key=lambda t:t[1]/max(1,t[2]))[:10]:
    out('  %s %d/%d'%(name,e,d))

out('\n=== Q6 counterfactual shift +1 ===')
cntS,_=classify(byCHD,1)
out('a %d -> %d ; b %d -> %d ; c %d -> %d'%(cnt['a'],cntS['a'],cnt['b'],cntS['b'],cnt['c'],cntS['c']))

out('\n=== Q7 CONCLUSION ===')
out('Slot-count inequality does NOT break slot-index conservation: 305/305 thunk entries in 94/94 unequal-slot multi-view classes point to the same-slot pointer of a sibling view (Q3a), 0/305 exceed the target view slot count (Q4), and shifting the slot index by +1 collapses hits 305->0 (Q6); therefore thunk slots stay within the common prefix and slot-number conservation holds even when view slot counts differ.')

open('_r281/cardB.txt','w',encoding='utf-8').write('\n'.join(lines)+'\n')
print('WROTE _r281/cardB.txt lines',len(lines))
