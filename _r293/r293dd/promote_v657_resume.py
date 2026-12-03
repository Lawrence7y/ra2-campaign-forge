#!/usr/bin/env python3
# R293DD promotion resume from step 4: re-pin facts_floors.py and gate_runner.py.
import hashlib, re
from pathlib import Path
ROOT = Path('/home/t628/projects/ra2-campaign-forge')
TIER = ROOT / 'lead/next_re_20261117_r14'
NEW = TIER / 'R17_R131_FACTINDEX_V657' / 'FACT_INDEX.tsv'
FP = ROOT / '_r160/facts_floors.py'
GP = ROOT / '_r161/gate_runner.py'
BAK = ROOT / 'R17_LEAD_BASELINE'

def sha(b): return hashlib.sha256(b).hexdigest()
def rb(p): return p.read_bytes()
new_raw = rb(NEW)
new_sha, new_len = sha(new_raw), len(new_raw)
assert new_sha == '54ba09d84e44136f661a5d904a11ddd864629cd3302176f8bff8621babd0c1ef'
assert new_len == 571709 and len(new_raw.splitlines()) == 75 and b'\r' not in new_raw

# Verify backups are exact copies of files still on disk.
for p in (FP, GP):
    bp = BAK / ('R293DD_' + p.name + '.bak')
    assert sha(rb(bp)) == sha(rb(p))

def once(s, old, new):
    assert s.count(old) == 1, (old[:80], s.count(old))
    return s.replace(old, new)

f = rb(FP).decode('utf-8')
f = once(f, "EXPECT_CUR = os.path.join(TIER, 'R17_R131_FACTINDEX_V656', 'FACT_INDEX.tsv')",
            "EXPECT_CUR = os.path.join(TIER, 'R17_R131_FACTINDEX_V657', 'FACT_INDEX.tsv')")
f = once(f, "CUR_SHA256 = '62fe21c2fde124e2f0cd5a039e5b72b0d3561d636f652af001324aeb203ccd1d'",
            "CUR_SHA256 = '" + new_sha + "'")
f = once(f, 'TOTAL_BYTES = 570696', 'TOTAL_BYTES = %d' % new_len)
ev_anchor = "'_r205/m18_e8.py', '_r205/m18_e8.json'],"
ev_add = ("'_r205/m18_e8.py', '_r205/m18_e8.json',\n"
          "           '_r293/r293dd/EVIDENCE_R293DD.md', '_r293/r293dd/lead_recalc.py',\n"
          "           '_r293/r293dd/lead_recalc.txt', '_r293/r293dd_cardA/cardA.py',\n"
          "           '_r293/r293dd_cardA/cardA.txt', '_r293/r293dd_cardB/cardB.py',\n"
          "           '_r293/r293dd_cardB/cardB.txt'],")
f = once(f, ev_anchor, ev_add)
f01_evid = new_raw.decode('utf-8').splitlines()[1].split('\t')[3]
f = once(f, "    'F01': 725,", "    'F01': %d," % len(f01_evid.encode()))

# Compute ITEMS/UNIQ from EVID literal exactly as the gate does.
m = re.search(r'EVID = (\{.*?\n\})', f, re.S)
EVID = eval(m.group(1))
all_ev = [p for paths in EVID.values() for p in paths]
items, uniq = len(all_ev), len(set(all_ev))
f = once(f, 'ITEMS = 567', 'ITEMS = %d' % items)
f = once(f, 'UNIQ = 457', 'UNIQ = %d' % uniq)

# Compute MASTER after all other edits.
ns = {'__file__': str(FP)}
exec(compile(f.split('# ---- D0')[0], '<facts>', 'exec'), ns)
canon_g, canon_f, canon_e, canon_eb, canon_l = (ns[k] for k in ('canon_g','canon_f','canon_e','canon_eb','canon_l'))
master = hashlib.sha256(('\n'.join([ns['CUR_SHA256'], str(ns['TOTAL_BYTES']),
    canon_g(ns['GRADES']), canon_f(ns['FLOORS']), canon_e(ns['EVID']),
    canon_eb(ns['EVIDB']), canon_l(ns['LOST']),
    str(ns['ITEMS']), str(ns['UNIQ']), str(ns['LOST_ITEMS']), str(ns['LOST_UNIQ'])])).encode()).hexdigest()
f = once(f, "MASTER_SHA256 = '24c79f02c606ae871ed9a4724a738704387d2d5e38a0e5ff28bf44145b7e1403'",
            "MASTER_SHA256 = '" + master + "'")
FP.write_bytes(f.encode('utf-8'))

g = rb(GP).decode('utf-8')
g = once(g, "LEDGER = os.path.join(TIER, 'R17_R131_FACTINDEX_V656', 'FACT_INDEX.tsv')",
            "LEDGER = os.path.join(TIER, 'R17_R131_FACTINDEX_V657', 'FACT_INDEX.tsv')")
GP.write_bytes(g.encode('utf-8'))

print('NEW_SHA', new_sha, 'BYTES', new_len, 'LINES', len(new_raw.splitlines()))
print('F01_EVID_BYTES', len(f01_evid.encode()), 'ITEMS', items, 'UNIQ', uniq)
print('MASTER_SHA256', master)
print('RESUME_PROMOTION_OK')
