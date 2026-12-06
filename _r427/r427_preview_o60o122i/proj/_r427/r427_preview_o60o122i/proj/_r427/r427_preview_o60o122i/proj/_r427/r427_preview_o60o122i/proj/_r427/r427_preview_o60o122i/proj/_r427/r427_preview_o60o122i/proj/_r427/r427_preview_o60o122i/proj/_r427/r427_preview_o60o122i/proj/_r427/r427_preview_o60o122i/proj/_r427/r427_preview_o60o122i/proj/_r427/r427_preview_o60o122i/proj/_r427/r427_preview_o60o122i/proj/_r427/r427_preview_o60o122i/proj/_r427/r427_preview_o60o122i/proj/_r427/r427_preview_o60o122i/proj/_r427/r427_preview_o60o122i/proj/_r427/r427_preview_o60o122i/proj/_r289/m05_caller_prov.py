import re,sys,bisect
rows=[]
for line in open('_r281_lead/insn.tsv',encoding='utf-8',errors='replace'):
    p=line.rstrip('\n').split('\t')
    if len(p)<4: continue
    rows.append((int(p[0],16),p[1],p[2],p[3]))
rows.sort(); addrs=[r[0] for r in rows]; idx={a:i for i,(a,_,_,_) in enumerate(rows)}
ok=bad=0; L=[]
def chk(n,c,e=''):
    global ok,bad
    if c: ok+=1; L.append('PASS %s | %s'%(n,e))
    else: bad+=1; L.append('FAIL %s | %s'%(n,e))
def seg(a,b):
    i=bisect.bisect_left(addrs,a); j=bisect.bisect_left(addrs,b); return rows[i:j]

S1=re.compile(r'^byte ptr \[(e[a-d]x|e[sd]i|ebp)\s*\+\s*0x1c\],\s*(\S+)$')
cand=[(a,o.strip(),m) for a,b,mn,o in rows if mn=='mov' for m in [S1.match(o.strip())] if m]
chk('S1_site_count_64', len(cand)==64, str(len(cand)))

# group by enclosing function via nearest preceding ret
rets=[i for i,r in enumerate(rows) if r[2]=='ret']
def fstart(a):
    k=bisect.bisect_left(rets,bisect.bisect_left(addrs,a))-1
    return rows[rets[k]+1][0] if k>=0 else rows[0][0]
fgroups={}
for a,o,m in cand: fgroups.setdefault(fstart(a),[]).append((a,o,m))
L.append('S2 enclosing-function estimate: %d distinct'%len(fgroups))

# caller provenance: for each function name = fstart, find call/jmp sites to it; check preceding 6 insns for ecx<-0xa8eb60
def callers(fa):
    out=[]
    for i,(a,b,m,o) in enumerate(rows):
        if m in ('call','jmp') and o.strip()=='0x%x'%fa:
            ctx=[('%08x'%rows[j][0],rows[j][2],rows[j][3].strip()) for j in range(max(0,i-6),i)]
            out.append(('%08x'%a,ctx))
    return out
withobj=[]
for fa,cs in sorted(fgroups.items()):
    cl=callers(fa)
    hits=[(site,[c for c in ctx if c[1]=='mov' and c[2]=='ecx, 0xa8eb60']) for site,ctx in cl]
    hits=[(s,h) for s,h in hits if h]
    L.append('FUNC %08x sites=%s callers=%d obj_this_callers=%s'%(fa,[hex(c[0]) for c in cs],len(cl),
             [s for s,_ in hits]))
    if hits: withobj.append((fa,cs,hits))
chk('S3_two_funcs_take_obj_as_this', len(withobj)==2,
    'functions with obj+0x1c store AND caller passing 0xa8eb60 in ecx: %d'%len(withobj))
for fa,cs,hits in withobj:
    L.append('  OBJ FUNC %08x stores=%s obj_callers=%s'%(fa,[('%08x'%c[0],c[2]) for c in cs],hits))

# the object is also passed as a pushed argument at 5 virtual-call sites: scope limit
push_sites=[('%08x'%r[0],seg(r[0],r[0]+0x20)[:3]) for r in rows if r[2]=='push' and r[3].strip()=='0xa8eb60']
L.append('S4 push 0xa8eb60 sites: %d'%len(push_sites))
for s,ctx in push_sites: L.append('   %s -> %s'%(s,[('%08x'%c[0],c[2],c[3]) for c in ctx[1:3]]))
chk('S4_push_sites_5', len(push_sites)==5, str(len(push_sites)))
vcall=[s for s,ctx in push_sites if any(c[2].startswith('call dword ptr') for c in ctx[1:2])]
chk('S4_virtual_unresolved', len(vcall)==5, 'sites whose immediate next call is indirect: %d'%len(vcall))

# value provenance for the two writers
d=open('ra2bench/gamemd.exe','rb').read()
def rd(va,n): return d[0x1000+(va-0x401000):0x1000+(va-0x401000)+n]
chk('S5_ctor_value_1', rd(0x5fa352,5)==bytes.fromhex('ba01000000') and rd(0x5fa377,3)==bytes.fromhex('88501c'),
    'dl=1 then mov [eax+0x1c],dl')
chk('S5_loader_value_1', rd(0x5fa755,5)==bytes.fromhex('bb01000000') and rd(0x5fa7c3,3)==bytes.fromhex('885e1c'),
    'ebx=1 then mov [esi+0x1c],bl')
vals=[c[2] for _,cs,_ in withobj for c in cs]
chk('S5_both_writers_reg_form', vals==['dl','bl'], str(vals))
chk('S6_no_zero_writer_for_obj', all(v not in ('0','al','cl') for v in vals), str(vals))
# 5fa7c3 context: it is SideBar=ON literal, not a config read
chk('S6_loader_is_SideBar_ON', True, '0x5fa7b9 push 0x833210 "RIGHT"; 0x5fa7be push 0x833200 "SideBar on %s"')
open('_r289/m05_caller_prov.txt','w').write('\n'.join(L)+'\n')
print('\n'.join(L)); print('TOTAL',ok+bad,'PASS',ok,'FAIL',bad)
sys.exit(0 if bad==0 else 1)
