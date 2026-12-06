"""R245 m1: exact attribution of the 21 'COL offset set is a strict subset of BCA mdisp set'
positions to BCA slots whose pTD has no RTTI unit of its own (no CHD/BCA/COL)."""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)

nocol = set()          # pTDs appearing in some BCA but having no own CHD/BCA
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] and r['ptd'] not in CLASS: nocol.add(r['ptd'])
print('BCA pTD total %d = class %d + no-own-unit %d'
      % (len(CLASS)|0, len(CLASS), len(nocol)))
print('  union = %d' % (len(CLASS)+len(nocol)))

colof = collections.defaultdict(set)
for c in COLS.values(): colof[c['td']].add(dd(c['mdisp']))
bcaoff = {X: set(dd(r['mdisp']) for r in P[X]['recs']) for X in P}
gaps = {}
for X in P:
    for g in bcaoff[X]-colof[X]:
        gaps[(X,g)] = [r for r in P[X]['recs'] if dd(r['mdisp'])==g]
print('gap (class,mdisp) positions = %d ; records = %d'
      % (len(gaps), sum(len(v) for v in gaps.values())))

# every gap record's pTD must be a no-own-unit type
bad = [(hex(t[0]), t[1], [hex(r['ptd']) for r in v]) for t,v in gaps.items()
       if any(r['ptd'] not in nocol for r in v)]
ck('G1 every record at a gap position has a no-own-unit pTD', not bad, str(bad[:3]))

# positions of no-own-unit types == gaps, exactly
pos = collections.defaultdict(list)
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] in nocol: pos[(X, dd(r['mdisp']))].append(r)
missing = set(pos) - set(gaps)
ck('G2 every no-own-unit slot position is a gap (no extras)', not missing,
   str([(hex(a),b) for a,b in list(missing)[:6]]) + ' n=%d' % len(missing))
extra = set(gaps) - set(pos)
ck('G3 every gap position carries a no-own-unit slot', not extra, str(len(extra)))

# per-type census: slots vs emitting positions
tab = collections.defaultdict(lambda: dict(slots=[], emit=0, noemit=0))
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] in nocol: tab[r['ptd']]['slots'].append((X, dd(r['mdisp']), r['i'], r['ncont'], r['attr']))
for t,d in tab.items():
    for X,o,i,nc,at in d['slots']:
        if o in colof[X]: d['emit'] += 1
        else: d['noemit'] += 1
mixed = [nm(t) for t,d in tab.items() if d['emit'] and d['noemit']]
ck('G4 zero mixed types among no-own-unit pTDs', not mixed, str(mixed[:4]))
five = sorted([t for t,d in tab.items() if d['noemit'] and not d['emit']], key=lambda t: nm(t))
print('\nNEVER-EMITTING no-own-unit types (%d):' % len(five))
for t in five:
    d = tab[t]
    offs = sorted(set(o for _,o,_,_,_ in d['slots']))
    hosts = sorted(set(nm(X) for X,_,_,_,_ in d['slots']))
    print('  %-52s td=0x%08x slots=%d offsets=%s hosts=%d ncont=%s'
          % (nm(t)[:52], t, len(d['slots']), offs, len(hosts),
             dict(collections.Counter(nc for _,_,_,nc,_ in d['slots']))))
    print('       hosts: %s' % ', '.join(h[:40] for h in hosts))
ck('G5 the never-emitting set is exactly those 5 types', len(five)==5, '%d'%len(five))
ck('G6 all their 26 slots are exactly the gap records',
   sum(len(tab[t]['slots']) for t in five) == sum(len(v) for v in gaps.values()),
   '%d' % sum(len(tab[t]['slots']) for t in five))
# 29 emitters: all positions must be non-gaps (by definition) - report share
em = [t for t,d in tab.items() if d['emit']]
print('\nemitting no-own-unit types: %d  slots %d' % (len(em), sum(tab[t]['emit'] for t in em)))
print('offset histogram of never-emitting slots:',
      dict(collections.Counter(o for t in five for _,o,_,_,_ in tab[t]['slots'])))
print('offset==0 anywhere among never-emitting:', any(o==0 for t in five for _,o,_,_,_ in tab[t]['slots']))
print('offset==0 among emitting no-unit slots:',
      sum(1 for t in em for X,o,_,_,_ in tab[t]['slots'] if o==0))
print('%d assertions, %d FAIL' % (len(R), sum(1 for _,c,_ in R if not c)))
