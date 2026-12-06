"""R242 m10: exact laws for the two RTTI attribute fields (measured, with controls).
  CHD attributes: {0,1,5}.  BCD attributes: {0,2,9}.
Law candidates:
  L1 bit1 of BCD attributes (0x2) <=> the referencing class has CHD bit0 (multi-inheritance)
  L2 CHD bit2 (0x4) <=> the class's BCA contains a repeated pTypeDescriptor at a different mdisp
  L3 BCD bit3 (0x8, value 9) <=> ??? (4 records only)
Controls: permute CHD attributes among classes and re-test L1; use the 855 attr=0 classes as
a negative population."""
import sys, collections, random
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g = {'__name__': 'x'}; exec(src, g)
COLS = g['COLS']; rd32 = g['rd32']; cstr_at = g['cstr_at']; sec_of = g['sec_of']
COLofTD = collections.defaultdict(list)
for p, c in COLS.items(): COLofTD[c['td']].append(p)
P = {}
for td, pv in COLofTD.items():
    v0 = [p for p in pv if rd32(p + 4) == 0][0]
    chd = rd32(v0 + 0x10); num = rd32(chd + 8); bca = rd32(chd + 0xc)
    vals = [rd32(bca + 4 * i) for i in range(num)]
    P[td] = dict(num=num, bca=bca, chd=chd, cols=sorted(pv), attr=rd32(chd + 4),
                 name=COLS[v0]['name'], vals=vals,
                 ptd=[rd32(v) if v else None for v in vals],
                 md=[rd32(v + 8) if v else None for v in vals],
                 ba=[rd32(v + 0x14) if v else None for v in vals],
                 vd=[rd32(v + 0x10) if v else None for v in vals])
allb = set(v for d in P.values() for v in d['vals'] if v)

def ck(t, c, e=''): print(('PASS' if c else 'FAIL'), t, '|', e)

print('=== R1 field invariant: vdisp(+0x10) ===')
ck('R1a vdisp==0 for all 1002 records', all(rd32(v + 0x10) == 0 for v in allb), '1002')

print('\n=== R2 law L1: BCD bit1 (0x2) <=> referencing class has CHD bit0 ===')
# per (record, class) pair: is BCD bit1 set exactly when class has CHD bit0?
pair_n = pair_ok = 0; viol = []
for td, d in P.items():
    for v in d['vals']:
        if not v: continue
        pair_n += 1
        want = bool(rd32(v + 0x14) & 0x2)
        got = bool(d['attr'] & 0x1)
        if want == got: pair_ok += 1
        elif len(viol) < 12: viol.append((d['name'], hex(v), rd32(v + 0x14), d['attr']))
print('R2a (record,class) pairs = %d ; bit match = %d ; violations = %d' % (pair_n, pair_ok, pair_n - pair_ok))
for x in viol: print('     viol %-46s rec=%s battr=%d chdattr=%d' % x)

print('\n=== R3 law L2: CHD bit2 (0x4) <=> BCA has repeated pTD at different mdisp ===')
def l2(td):
    d = P[td]; idx = collections.defaultdict(list)
    for i, t in enumerate(d['ptd']):
        if t: idx[t].append(i)
    return any(len(set(d['md'][i] for i in v)) > 1 for v in idx.values() if len(v) > 1)
tp = [t for t in P if P[t]['attr'] & 0x4]
tn = [t for t in P if not (P[t]['attr'] & 0x4)]
ck('R3a bit2 set => L2 holds', all(l2(t) for t in tp), '%d/%d' % (sum(1 for t in tp if l2(t)), len(tp)))
print('R3b bit2 clear but L2 holds = %d (these are the false positives)'
      % sum(1 for t in tn if l2(t)))
fp = [P[t]['name'] for t in tn if l2(t)]
print('     %s' % sorted(fp))
# refined: L2 + "the repeated record is NOT the class own record"
def l2s(td):
    d = P[td]; own = d['ptd'][0] if d['ptd'] else None
    idx = collections.defaultdict(list)
    for i, t in enumerate(d['ptd']):
        if t: idx[t].append(i)
    for t, v in idx.items():
        if len(v) > 1 and t != own and len(set(d['md'][i] for i in v)) > 1: return True
    return False
ck('R3c STRICT L2 (repeat of a base, not self) <=> bit2', all(l2s(t) for t in tp) and not any(l2s(t) for t in tn),
   'set=%d/%d clear-but-true=%d' % (sum(1 for t in tp if l2s(t)), len(tp), sum(1 for t in tn if l2s(t))))
print('R3d the 33 bit2 classes: #repeated-base count per class =',
      dict(sorted(collections.Counter(sum(1 for k, v in collections.Counter([x for x in P[t]['ptd'] if x]).items() if v > 1) for t in tp).items())))

print('\n=== R4 law L3: BCD bit3 (0x8, value 9) ===')
nine = [(td, i, v) for td, d in P.items() for i, v in enumerate(d['vals'])
        if v and (rd32(v + 0x14) & 0x8)]
print('R4a records with BCD bit3 = %d' % len(nine))
for td, i, v in sorted(nine, key=lambda x: P[x[0]]['name']):
    d = P[td]
    print('     %-46s slot%-2d rec=0x%06x battr=%d ncont=%d mdisp=%d chdattr=%d refcount=%d'
          % (d['name'], i, v, rd32(v + 0x14), rd32(v + 4), rd32(v + 8), d['attr'],
             sum(1 for t in P if v in P[t]['vals'])))
print('R4b distinct records with bit3 = %d' % len(set(v for _, _, v in nine)))

print('\n=== R5 control: shuffle CHD attributes among classes, re-test L1 ===')
random.seed(7)
names = list(P); attrs = [P[t]['attr'] for t in names]
sh = attrs[:]; random.shuffle(sh); SH = dict(zip(names, sh))
ok = 0; n = 0
for t in names:
    for v in P[t]['vals']:
        if not v: continue
        n += 1
        if bool(rd32(v + 0x14) & 0x2) == bool(SH[t] & 0x1): ok += 1
print('R5a shuffled-bit0 agreement = %d/%d (%.2f%%) vs real 100%%' % (ok, n, 100.0 * ok / n))

print('\n=== R6 control: is BCD bit1 constant per record (COMDAT fold)? ===')
byrec = collections.defaultdict(set)
for td, d in P.items():
    for v in d['vals']:
        if v: byrec[v].add(bool(rd32(v + 0x14) & 0x2))
print('R6a records whose bit1 differs across referencing classes = %d/%d'
      % (sum(1 for v, s in byrec.items() if len(s) > 1), len(byrec)))
