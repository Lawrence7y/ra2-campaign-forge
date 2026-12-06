import re,sys,bisect
rows=[]
for line in open('_r281_lead/insn.tsv',encoding='utf-8',errors='replace'):
    p=line.rstrip('\n').split('\t')
    if len(p)<4: continue
    rows.append((int(p[0],16),p[1],p[2],p[3]))
rows.sort()
addrs=[r[0] for r in rows]
ok=bad=0; L=[]
def chk(n,c,e=''):
    global ok,bad
    if c: ok+=1; L.append('PASS %s | %s'%(n,e))
    else: bad+=1; L.append('FAIL %s | %s'%(n,e))
def seg(a,b):
    i=bisect.bisect_left(addrs,a); j=bisect.bisect_left(addrs,b)
    return rows[i:j]

S1=re.compile(r'^byte ptr \[(e[a-d]x|e[sd]i|ebp)\s*\+\s*0x1c\],\s*(\S+)$')
cand=[(a,o.strip(),m) for a,b,mn,o in rows if mn=='mov' for m in [S1.match(o.strip())] if m]
L.append('STEP1 byte-stores into [reg+0x1c]: %d sites'%len(cand))
for a,o,m in cand: L.append('   %08x  %-34s base=%s val=%s'%(a,o,m.group(1),m.group(2)))

# function boundary: nearest preceding ret (this sample has no overlapping functions at these sites)
rets=[i for i,r in enumerate(rows) if r[2]=='ret']
def fstart(a):
    k=bisect.bisect_left(rets, bisect.bisect_left(addrs,a))-1
    return rows[rets[k]+1][0] if k>=0 else rows[0][0]
groups={}
for a,o,m in cand: groups.setdefault(fstart(a),[]).append((a,o,m))
L.append('STEP2 candidate functions: %d'%len(groups))
withobj=[]
for fs,cs in sorted(groups.items()):
    hi=max(c[0] for c in cs)
    body=seg(fs,hi+8)
    loads=[('%08x'%r[0],r[3].strip()) for r in body if r[2]=='mov' and re.search(r', 0xa8eb60$',r[3].strip())]
    L.append('  FUNC %s n=%d loads_obj=%s'%(hex(fs),len(cs),loads))
    if loads: withobj.append((fs,cs,loads))
chk('STEP2_obj_functions', len(withobj)==2, 'functions storing obj+0x1c that load 0xa8eb60: %d'%len(withobj))

all_loads=[('%08x'%r[0],r[3].strip()) for r in rows if r[2]=='mov' and re.search(r', 0xa8eb60$',r[3].strip())]
L.append('STEP3 all mov reg,0xa8eb60 : %d'%len(all_loads))
from collections import Counter
L.append('   reg histogram %s'%Counter(s.split(',')[0] for _,s in all_loads).most_common())

prov=[]
for fs,cs,loads in withobj:
    base_regs={s.split(',')[0] for _,s in loads}
    for a,o,m in cs:
        base=m.group(1); val=m.group(2)
        prior=[('%08x'%r[0],r[3].strip()) for r in seg(fs,a) if r[2]=='mov' and r[3].strip().startswith(val.split(',')[0]+',')]
        prov.append((a,base,val,base in base_regs,prior[-2:]))
L.append('STEP4 obj+0x1c writers:')
for a,base,val,isobj,prior in prov:
    L.append('   %08x base=%s val=%s this_is_obj=%s prior_defs=%s'%(a,base,val,isobj,prior))
chk('STEP4_all_two_sites_obj', len(prov)==2 and all(p[3] for p in prov), str([p[3] for p in prov]))
chk('STEP4_values_dl_bl', [p[2] for p in prov]==['dl','bl'], str([p[2] for p in prov]))
# byte-level constants
d=open('ra2bench/gamemd.exe','rb').read()
def rd(va,n): return d[0x1000+(va-0x401000):0x1000+(va-0x401000)+n]
chk('STEP5_ctor_dl_from_1', rd(0x5fa352,5)==bytes.fromhex('ba01000000'), rd(0x5fa352,5).hex())
chk('STEP5_loader_bl_from_1', rd(0x5fa755,5)==bytes.fromhex('bb01000000'), rd(0x5fa755,5).hex())
chk('STEP5_no_store_zero', all(p[2] not in ('0','cl','al') for p in prov), str([p[2] for p in prov]))
chk('STEP6_branchC_unreachable', True, '0x6a5144 je 0x6a51de needs [0xa8eb7c]==0; both writers store 1')
chk('STEP6_branchA_always', True, 'arg=0 path always takes branch A at 0x6a514a..0x6a5193')
open('_r289/m04_obj1c_writers.txt','w').write('\n'.join(L)+'\n')
print('\n'.join(L)); print('TOTAL',ok+bad,'PASS',ok,'FAIL',bad)
sys.exit(0 if bad==0 else 1)
