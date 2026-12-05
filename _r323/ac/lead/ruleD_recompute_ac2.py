#!/usr/bin/env python3
import os,re,struct,hashlib
ROOT="/home/t628/projects/ra2-campaign-forge"
TSV=ROOT+"/_r281_lead/insn.tsv"; PE=ROOT+"/ra2bench/gamemd.exe"
RES=[]
def chk(n,c,d=""):
    RES.append((n,bool(c),d)); print(("PASS" if c else "FAIL"),n,d)
# one streaming pass: collect relevant windows only
WINS=[(0x7d482c,0x7d4974,'body_7d482c'),(0x7d4975,0x7d58ef,'body_7d4975'),
      (0x7d58f0,0x7d5b00,'body_7d58f0'),(0x7d4a70,0x7d4b00,'helper_7d4b92'),
      (0x7d58f0,0x7d5a80,'helper_7d5a2e'),(0x595ce0,0x595fa7,'body_595ce0'),
      (0x66d527,0x671e8b,'body_66d527')]
cols={k:[] for _,_,k in WINS}; n=0
with open(TSV,'r',encoding='utf-8',errors='replace') as f:
    first=f.readline().rstrip('\n')
    lines=[first]+list(f)
    for line in lines:
        n+=1
        m=re.match(r'^([0-9a-fA-F]+)\t([^\t]*)\t([^\t]*)\t(.*)$',line.rstrip('\n'))
        if not m: continue
        ad=int(m.group(1),16)
        for a,b,k in WINS:
            if a<=ad<b: cols[k].append((ad,m.group(2).lower(),m.group(3).lower(),m.group(4))); break
print('data_rows',n,'first_row',repr(first))
chk('data_row_count',n==1392706,str(n))
for k,v in cols.items(): print('WINDOW',k,len(v),'first',hex(v[0][0]) if v else None,'last',hex(v[-1][0]) if v else None)
# global refs and vptr writes in strict bodies and helpers
GS=[0x87cb98,0x87cb9c,0x87cba0,0x87cba4]
for g in GS:
    pat=re.compile(r'(?<![0-9a-fA-F])0x%08x(?![0-9a-fA-F])'%g,re.I)
    hits=[(k,r) for k in ('body_7d482c','body_7d4975','body_7d58f0','helper_7d4b92','helper_7d5a2e') for r in cols[k] if pat.search(r[3])]
    print('GLOBAL %#x hits'%g,len(hits),[(k,hex(r[0]),r[2],r[3]) for k,r in hits[:12]])
    chk('global_%x_hits'%g,len(hits)>0,str(len(hits)))
# vptr writes in 595ce0 body
vptr=[r for r in cols['body_595ce0'] if r[2]=='mov' and re.match(r'^dword ptr \[',r[3]) and r[2]=='mov']
print('595ce0 mem-writes',[(hex(r[0]),r[1],r[3]) for r in vptr[:40]])
chk('595cf4_present',any(r[0]==0x595cf4 for r in cols['body_595ce0']))
for ad in (0x595cf4,0x595d5f,0x595dc2):
    rr=[r for r in cols['body_595ce0'] if r[0]==ad]
    print('anchor-row',hex(ad),rr)
# Card B: CFG dominance
body=cols['body_66d527']; idx={r[0]:i for i,r in enumerate(body)}
writer=0x66d547; tails=(0x66fe06,0x66fe0c,0x66fe26)
esi_w=[r for r in body if r[2] in ('mov','lea','xor','add','sub','and','or','pop','inc','dec','neg','not','imul') and re.match(r'^\s*esi\b',r[3],re.I)]
print('esi_writes',[(hex(r[0]),r[1],r[2],r[3],idx[r[0]]) for r in esi_w])
chk('writer_is_first_esi_write',esi_w[0][0]==writer)
for t in tails:
    between=[r for r in esi_w if idx[writer]<idx[r[0]]<idx[t]]
    print('tail',hex(t),'idx',idx[t],'between',[(hex(r[0]),r[3]) for r in between])
    chk('linear_no_esi_write_%x'%t,len(between)==0)
# build simple block CFG: leaders = entry, branch targets, after branches
jmps={'jmp','jz','jnz','je','jne','ja','jae','jb','jbe','jg','jge','jl','jle','jc','jnc','jo','jno','js','jns','jp','jnp','jecxz','loop','loope','loopne'}
terminators=jmps|{'ret','call'}
leaders={body[0][0]}
for i,r in enumerate(body):
    if r[2] in jmps:
        mm=re.search(r'\b0x([0-9a-fA-F]{6,8})\b',r[3])
        if mm and int(mm.group(1),16) in idx: leaders.add(int(mm.group(1),16))
        if i+1<len(body): leaders.add(body[i+1][0])
    elif r[2]=='ret' and i+1<len(body): leaders.add(body[i+1][0])
leaders=sorted(x for x in leaders if x in idx)
bi={a:i for i,a in enumerate(leaders)}
blocks=[]; cur=[]
for r in body:
    if r[0] in bi and cur: blocks.append(cur); cur=[]
    cur.append(r)
if cur: blocks.append(cur)
edges=[]
for i,bl in enumerate(blocks):
    last=bl[-1]
    if last[2]=='ret': continue
    if last[2] in jmps:
        mm=re.search(r'\b0x([0-9a-fA-F]{6,8})\b',last[3])
        if mm and int(mm.group(1),16) in bi: edges.append((i,bi[int(mm.group(1),16)]))
        if i+1<len(blocks): edges.append((i,i+1))
    elif last[2]=='call':
        if i+1<len(blocks): edges.append((i,i+1))
    else:
        if i+1<len(blocks): edges.append((i,i+1))
print('BLOCKS',len(blocks),'EDGES',len(edges),'first_block_last',blocks[0][-1][:4],'edges_head',edges[:8],'leaders_head',leaders[:8])
# split into ret-bounded fragments
frags=[]; cur=[]
for r in body:
    cur.append(r)
    if r[2]=='ret': frags.append(cur); cur=[]
if cur: frags.append(cur)
print('FRAGMENTS',len(frags),'first starts',[hex(f[0][0]) for f in frags[:5]])
# find fragment containing writer and each tail
wf=next(i for i,f in enumerate(frags) if any(r[0]==writer for r in f))
def frag_of(ad): return next(i for i,f in enumerate(frags) if any(r[0]==ad for r in f))
print('writer_fragment',wf,'start',hex(frags[wf][0][0]),'end',hex(frags[wf][-1][0]))
for t in tails:
    tf=frag_of(t)
    print('TAIL',hex(t),'fragment',tf,'start',hex(frags[tf][0][0]),'end',hex(frags[tf][-1][0]),'same_as_writer',tf==wf)
    chk('tail_same_fragment_%x'%t,tf==wf,str(tf))
    # linear: no esi write between writer and tail
    between=[r for r in esi_w if r[0] in [x[0] for x in frags[tf]] and idx[writer]<idx[r[0]]<idx[t]]
    chk('no_esi_write_in_fragment_%x'%t,len(between)==0,str([(hex(r[0]),r[3]) for r in between]))
    # local CFG within fragment: leaders, edges, dominance from fragment entry
    fr=frags[tf]; fidx={r[0]:i for i,r in enumerate(fr)}
    leaders={fr[0][0]}
    for i,r in enumerate(fr):
        if r[2] in jmps:
            mm=re.search(r'\b0x([0-9a-fA-F]{6,8})\b',r[3])
            if mm and int(mm.group(1),16) in fidx: leaders.add(int(mm.group(1),16))
            if i+1<len(fr): leaders.add(fr[i+1][0])
    leaders=sorted(leaders); bi={a:i for i,a in enumerate(leaders)}
    bl=[]; cur2=[]
    for r in fr:
        if r[0] in bi and cur2: bl.append(cur2); cur2=[]
        cur2.append(r)
    if cur2: bl.append(cur2)
    ed=[]
    for i,b in enumerate(bl):
        last=b[-1]
        if last[2]=='ret': continue
        if last[2] in jmps:
            mm=re.search(r'\b0x([0-9a-fA-F]{6,8})\b',last[3])
            if mm and int(mm.group(1),16) in bi: ed.append((i,bi[int(mm.group(1),16)]))
            if i+1<len(bl): ed.append((i,i+1))
        else:
            if i+1<len(bl): ed.append((i,i+1))
    pr=[[] for _ in bl]
    for a,b in ed: pr[b].append(a)
    reach={0}; st=[0]
    while st:
        x=st.pop()
        for a,b in ed:
            if a==x and b not in reach: reach.add(b); st.append(b)
    wb2=next(i for i,b in enumerate(bl) if any(r[0]==writer for r in b))
    tb2=next(i for i,b in enumerate(bl) if any(r[0]==t for r in b))
    dm={i:set(range(len(bl))) for i in reach}; dm[0]={0}
    ch=True
    while ch:
        ch=False
        for i in reach:
            if i==0: continue
            new=set(range(len(bl)))
            for q in pr[i]:
                if q in reach: new &= dm[q]
            new.add(i)
            if new!=dm[i]: dm[i]=new; ch=True
    ok=(tb2 in reach) and (wb2 in dm.get(tb2,set()))
    print('  CFG blocks',len(bl),'edges',len(ed),'reach',len(reach),'writer_block',wb2,'tail_block',tb2,'dominates',ok)
    chk('cfg_dominance_%x'%t,ok)
# PE anchors
peb=open(PE,'rb').read(); elf=struct.unpack_from('<I',peb,0x3c)[0]
ns=struct.unpack_from('<H',peb,elf+6)[0]; op=elf+24
base=struct.unpack_from('<I',peb,op+28)[0]; so=struct.unpack_from('<H',peb,elf+20)[0]
secs=[]
for i in range(ns):
    o=op+so+40*i; va,rs,ro=struct.unpack_from('<III',peb,o+8)[0:3]
    secs.append((va,rs,ro))
def v2o(va):
    r=va-base
    for s,sz,o in secs:
        if s<=r<s+max(sz,0x1000): return o+r-s
for ad in [0x66d547]+list(tails)+[0x87cb90,0x87cba4]:
    o=v2o(ad); print('PE',hex(ad),hex(o) if o else None,peb[o:o+16].hex() if o else None)
p=sum(1 for _,ok,_ in RES if ok); f=len(RES)-p
print('TOTAL',len(RES),'PASS',p,'FAIL',f)
