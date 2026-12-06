import sys, collections, time
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
t0 = time.time()
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

# ---------- B1 census (reproduce R243 baseline) ----------
tot = sum(len(P[t]['recs']) for t in P)
self_slots = sum(1 for t in P for r in P[t]['recs'] if r['ptd'] == t)
foreign = [(t, r) for t in P for r in P[t]['recs'] if r['ptd'] != t]
fcls = [x for x in foreign if x[1]['ptd'] in CLASS]
fifc = [x for x in foreign if x[1]['ptd'] not in CLASS]
print('B1 slots=%d self=%d foreign=%d classPTD=%d ifacePTD=%d classes=%d' %
      (tot, self_slots, len(foreign), len(fcls), len(fifc), len(P)))
ck('B1 baseline reproduces R243: 2615/954/1661/959/702',
   tot == 2615 and self_slots == 954 and len(foreign) == 1661 and len(fcls) == 959
   and len(fifc) == 702 and len(P) == 954,
   '%d/%d/%d/%d/%d/%d' % (tot, self_slots, len(foreign), len(fcls), len(fifc), len(P)))

# ---------- B2 direct-base derivation ----------
# P is a DIRECT base of X iff P in base[X], P != X, and no Q in base[X]\{X,P} has P in base[Q]
direct = {}
for X in P:
    bx = base[X]
    d = set()
    for Q in bx:
        if Q == X or Q not in base: pass
    for Pb in bx:
        if Pb == X: continue
        if Pb not in base:
            d.add(Pb); continue            # pure interface: no own base list -> direct by construction
        if not any(Q != Pb and Q != X and Pb in base.get(Q, ()) for Q in bx):
            d.add(Pb)
    direct[X] = d
nd = sum(1 for X in P if len(direct[X]) > 1)
print('B2 direct-base sets derived for %d classes; classes with >1 direct base = %d' % (len(direct), nd))
print('   avg |direct| = %.3f  avg |base| = %.3f' % (
    sum(len(v) for v in direct.values())/len(direct),
    sum(len(v) for v in base.values())/len(base)))

# ---------- B3 classify the 959 class-PTD foreign slots ----------
cat = collections.Counter(); indirect_ex = []
for X, r in fcls:
    Pb = r['ptd']
    if Pb in direct[X]: cat['direct'] += 1
    else:
        # is it inherited via some direct base Q with Pb in base[Q] ?
        wit = [Q for Q in direct[X] if Q in base and Pb in base[Q]]
        if wit:
            cat['indirect_via_direct'] += 1
            if len(indirect_ex) < 10: indirect_ex.append((P[X]['name'], nm(Pb), nm(wit[0]), r['mdisp']))
        else:
            wit2 = [Q for Q in base[X] if Q in base and Pb in base[Q] and Q != Pb]
            if wit2:
                cat['indirect_via_any'] += 1
                if len(indirect_ex) < 20: indirect_ex.append((P[X]['name'], nm(Pb), nm(wit2[0]) + '(non-direct)', r['mdisp']))
            else:
                cat['unexplained'] += 1
                if len(indirect_ex) < 30: indirect_ex.append((P[X]['name'], nm(Pb), 'NO WITNESS', r['mdisp']))
print('B3 959 class-pTD foreign slots:', dict(cat))
for e in indirect_ex[:12]: print('    ', e)
ck('B3 every class-pTD foreign slot is a base of its host',
   cat['unexplained'] == 0, 'unexplained=%d' % cat['unexplained'])

# ---------- B4 control: the trivial test "P in base[X]" is ALWAYS true (circular) ----------
triv = sum(1 for X, r in fcls if r['ptd'] in base[X])
print('B4 control: slots passing the trivial test "pTD in base[host]" = %d / %d' % (triv, len(fcls)))
ck('B4 trivial base-membership test is circular (always true)', triv == len(fcls) == 959,
   '%d/%d' % (triv, len(fcls)))

# ---------- B5 mdisp addition law ----------
# for indirect slot (X, Pb, m): pick witness Q direct-in-X with Pb in base[Q];
# require mdisp_X(Pb) == mdisp_X(Q) + mdisp_Q(Pb)
law = collections.Counter(); lawbad = []
for X, r in fcls:
    Pb = r['ptd']; mX = r['mdisp']
    if Pb in direct[X]: continue
    wits = [Q for Q in direct[X] if Q in base and Pb in base[Q]]
    if not wits: continue
    ok = False; det = None
    for Q in wits:
        mXQ = md_of(X, Q); mQP = md_of(Q, Pb)
        if mXQ is None or mQP is None: continue
        if dd(mX) == dd(mXQ) + dd(mQP): ok = True; break
        det = (dd(mX), dd(mXQ), dd(mQP))
    if ok: law['holds'] += 1
    else:
        law['viol'] += 1
        if len(lawbad) < 15: lawbad.append((P[X]['name'], nm(Pb), det, [nm(q) for q in wits[:3]]))
print('B5 mdisp addition law on indirect class slots:', dict(law))
for b in lawbad: print('     VIOL', b)
print('B5 elapsed %.1fs' % (time.time() - t0))
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _, c, _ in R if not c)))
