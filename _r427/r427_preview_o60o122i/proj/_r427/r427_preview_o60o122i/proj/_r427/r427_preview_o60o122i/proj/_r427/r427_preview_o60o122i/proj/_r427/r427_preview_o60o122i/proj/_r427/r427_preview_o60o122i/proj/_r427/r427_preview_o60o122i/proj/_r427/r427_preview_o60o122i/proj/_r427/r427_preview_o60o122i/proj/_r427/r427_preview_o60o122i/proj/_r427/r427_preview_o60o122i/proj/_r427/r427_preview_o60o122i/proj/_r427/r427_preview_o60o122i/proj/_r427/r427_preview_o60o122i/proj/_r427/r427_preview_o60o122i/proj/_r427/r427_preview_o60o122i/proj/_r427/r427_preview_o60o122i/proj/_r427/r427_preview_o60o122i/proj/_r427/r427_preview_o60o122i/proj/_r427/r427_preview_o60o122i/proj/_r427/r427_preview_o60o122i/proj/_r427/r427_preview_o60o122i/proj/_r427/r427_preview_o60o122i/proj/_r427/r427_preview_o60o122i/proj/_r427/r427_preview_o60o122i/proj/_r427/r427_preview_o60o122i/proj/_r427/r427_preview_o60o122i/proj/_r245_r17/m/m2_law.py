"""R245 m2: locator law.  For class X, its CompleteObjectLocator offset set is exactly
     {mdisp(slot) : slot in BCA(X), slot.pTD has its own RTTI unit}
i.e. X gets a vtable+COL at offset o iff some base subobject at o is a class with its own
CHD/BCA (self included, at offset 0).  Pure interface TDs (no own unit) predict nothing."""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)

colof = collections.defaultdict(set)
for c in COLS.values(): colof[c['td']].add(dd(c['mdisp']))
pred = {X: set(dd(r['mdisp']) for r in P[X]['recs'] if r['ptd'] in CLASS) for X in P}
bad = [(P[X]['name'], sorted(pred[X]), sorted(colof[X])) for X in P if pred[X] != colof[X]]
print('L0 classes with prediction != observed: %d' % len(bad))
for b in bad[:10]: print('   ', b)
ck('L1 prediction equals observed locator set for all 954 classes', not bad, '%d' % len(bad))
tot_pred = sum(len(pred[X]) for X in P); tot_obs = sum(len(colof[X]) for X in P)
print('L2 sum |predicted| = %d ; sum |observed| = %d' % (tot_pred, tot_obs))
ck('L2 predicted total vtable count 1214 reproduced', tot_pred == 1214, '%d' % tot_pred)
ck('L3 predicted total == observed total', tot_pred == tot_obs, '%d/%d' % (tot_pred, tot_obs))
# controls
c0 = collections.Counter(len(colof[X]) for X in P if len(colof[X]) > 1)
print('L4 classes with >1 locator: %d ; histogram %s' % (sum(c0.values()), dict(sorted(c0.items()))))
alt = {X: set([0]) for X in P}
ck('X1 control: the trivial predictor {0} undercounts (954 != 1214)',
   sum(len(v) for v in alt.values()) == 954, '%d' % sum(len(alt.values())))
alt2 = {X: set(dd(r['mdisp']) for r in P[X]['recs']) for X in P}
ck('X2 control: using every BCA slot overcounts to 1235',
   sum(len(v) for v in alt2.values()) == 1235, '%d' % sum(len(alt2.values())))
# how many predictions rely on a non-self class-typed slot (i.e. the law is not self-only)
gain = sum(1 for X in P if colof[X] - {0})
print('L5 classes whose locator set exceeds {0}: %d ; extra offsets %d'
      % (gain, sum(len(colof[X] - {0}) for X in P)))
mult = [(P[X]['name'], sorted(colof[X])) for X in P if len(colof[X]) > 4]
print('L6 classes with >=5 locators: %s' % mult)
# slot-level: distinct class-typed pTD per class repeated? check offset collisions
dup = [(P[X]['name'], o, len(v)) for X in P for o, v in
       collections.Counter(dd(r['mdisp']) for r in P[X]['recs']).items() if v > 1]
print('L7 (class,offset) slots carrying >1 record: %d' % len(dup))
ck('L7 no offset carries two records', not dup, str(dup[:3]))
print('%d assertions, %d FAIL' % (len(R), sum(1 for _,c,_ in R if not c)))
