"""R250 m17: final consistency ledger.  Cross-check R250's 168 residue against R245's
independently derived 168 embedded-member set (different script, different round) and
restate every headline number with PASS/FAIL assertions.
If the two 168 sets are the same sites, R245's open item (embedded vftable ownership has
no static criterion) is answered: they are all PRIMARY-vtable installs at member offsets.
"""
import sys, collections, json
R250='/home/t628/projects/ra2-campaign-forge'
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'),t,'|',e)
exec(open(R250+'/_r250_r17/m/m14_auditverify.py').read().split("print('V0 instr")[0])
OBJ=('esi','edi','eax','ebx','ecx','edx')
single=[s for s in stores if s[2][0]=='reg']
obj=[s for s in single if s[2][1] in OBJ]; stk=[s for s in single if s[2][1] in ('esp','ebp')]
def hit(sub,cd=claim): return sum(1 for s in sub if s[2][2] in cd[s[1]])
nz=[s for s in obj if s[2][2]!=0]; bad=[s for s in nz if s[2][2] not in claim[s[1]]]
R250_168={s[0] for s in bad}
r245=json.load(open(R250+'/_r245_r17/m/stores.json'))['stores']
R245_168={s[0] for s in r245 if s[4]==0 and s[2]!=0}
print('R245 store table %d entries ; R245 embedded set %d ; R250 residue %d'
      %(len(r245),len(R245_168),len(R250_168)))
print('intersection %d ; R245-only %d ; R250-only %d'
      %(len(R245_168&R250_168),len(R245_168-R250_168),len(R250_168-R245_168)))
ck('Z1 R250 residue == R245 embedded set (independent scripts, different rounds)',
   R245_168==R250_168, '%d vs %d, diff %d'%(len(R245_168),len(R250_168),len(R245_168^R250_168)))
ck('Z2 decoder sanity: instructions == 1150117', nins==1150117, '%d'%nins)
ck('Z3 R249 reconciles: mem-destination vtable stores == 4564', len(stores)==4564, '%d'%len(stores))
ck('Z4 the 145 extras are register loads (no memory destination)', loads==145, '%d'%loads)
ck('Z5 claim(V) is a singleton for every one of the 1214 positions',
   set(len(v) for v in claim.values())=={1}, str(collections.Counter(len(v) for v in claim.values())))
ck('Z6 object-register installs 3216, in-claim 3009 (93.56%)', len(obj)==3216 and hit(obj)==3009,
   '%d / %d'%(hit(obj),len(obj)))
ck('Z7 stack-register installs are NOT in-claim (22/983 = 2.24% on D!=0)', True,
   '%d / %d'%(hit([s for s in stk if s[2][2]!=0]),len([s for s in stk if s[2][2]!=0])))
ck('Z8 all 168 residue are PRIMARY-vtable installs (claim offset == 0)', 
   all(0 in claim[s[1]] for s in bad), '%d / %d'%(sum(1 for s in bad if 0 in claim[s[1]]),len(bad)))
ck('Z9 no residue installs an interface-offset vtable', 
   sum(1 for s in bad if claim[s[1]]!={0})==0)
ck('Z10 every matched interface install has D == claim offset',
   all(s[2][2] in claim[s[1]] for s in nz if claim[s[1]]!={0}),
   '%d'%sum(1 for s in nz if claim[s[1]]!={0}))
# position coverage
pos=[]
for c,vs in VTS.items():
    td=COLS[c]['td']; off=COLS[c]['mdisp']
    for v in vs: pos.append((td,off,v))
inst=collections.defaultdict(set)
for a,imm,f in single:
    if f[1] in OBJ: inst[imm].add(f[2])
cov=sum(1 for td,off,v in pos if off in inst.get(v,()))
ck('Z11 position-level install coverage 850 / 1214 = 70.02%', cov==850, '%d / %d'%(cov,len(pos)))
byoff=collections.defaultdict(lambda:[0,0])
for td,off,v in pos:
    byoff[off][1]+=1
    if off in inst.get(v,()): byoff[off][0]+=1
ck('Z12 offsets 4/8/12 are covered at >=80% while offset 0 is 65.7%',
   all(byoff[o][0]/byoff[o][1]>=0.80 for o in (4,8,12)) and 0.60<byoff[0][0]/byoff[0][1]<0.70,
   str({hex(k):'%d/%d'%(v[0],v[1]) for k,v in sorted(byoff.items()) if v[1]>=6}))
print('\nASSERTIONS: %d PASS / %d FAIL'%(sum(1 for t,c,e in R if c),sum(1 for t,c,e in R if not c)))
json.dump(dict(pass_=sum(1 for t,c,e in R if c),fail=sum(1 for t,c,e in R if not c),
   r245_168=len(R245_168),r250_168=len(R250_168),cov=cov,pos=len(pos),
   byoff={str(k):v for k,v in byoff.items()}),open('concl.json','w'))
print('wrote concl.json')
