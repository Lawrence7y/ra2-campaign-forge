import os, hashlib, re, io

ROOT = '/home/t628/projects/ra2-campaign-forge'
TIER = ROOT + '/lead/next_re_20261117_r14'
FF = ROOT + '/_r160/facts_floors.py'
GR = ROOT + '/_r161/gate_runner.py'
PT = TIER + '/FACT_INDEX_CURRENT.md'
NEWDIR = 'R17_R131_FACTINDEX_V647'
NEWTSV = TIER + '/' + NEWDIR + '/FACT_INDEX.tsv'
BAK = ROOT + '/R17_LEAD_BASELINE'
TS = '20261202T060000'

def sha(b):
    return hashlib.sha256(b).hexdigest()

newb = open(NEWTSV, 'rb').read()
NEWSHA = sha(newb)
NEWLEN = len(newb)
NEWLINES = newb.count(b'\n')
print('new tsv: %d bytes sha %s lines %d' % (NEWLEN, NEWSHA, NEWLINES))
assert newb.count(b'\r') == 0

# ---- 1. backup all three targets with wx, assert old sha ----
for p, want in ((FF, 'd10021e8'), (GR, None), (PT, None)):
    d = open(p, 'rb').read()
    bak = os.path.join(BAK, os.path.basename(p) + '.r290fact_' + TS + '.bak')
    if os.path.exists(bak):
        prev = open(bak, 'rb').read()
        assert sha(prev) == sha(d), ('backup exists but content differs', p)
        print('BAK(existing, sha match) %s %d sha %s' % (bak, len(prev), sha(prev)[:16]))
    else:
        with open(bak, 'xb') as f:
            f.write(d)
        print('BAK %s %d sha %s' % (bak, len(d), sha(d)[:16]))

# ---- 2. facts_floors: EXPECT_CUR / CUR_SHA256 / TOTAL_BYTES ----
s = open(FF, encoding='utf8').read()
old_exp = "EXPECT_CUR = os.path.join(TIER, 'R17_R131_FACTINDEX_V646', 'FACT_INDEX.tsv')"
assert s.count(old_exp) == 1
s = s.replace(old_exp, "EXPECT_CUR = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')" % NEWDIR)
m = re.search(r"^CUR_SHA256 = '([0-9a-f]{64})'", s, re.M)
assert m and m.group(1) == '6de764421ea974a2f7074cb7d75ec245e3bb784df002c07008e5300289310238'
s = s.replace(m.group(1), NEWSHA)
m = re.search(r"^TOTAL_BYTES = (\d+)", s, re.M)
assert m and m.group(1) == '531303'
s = s.replace('TOTAL_BYTES = 531303', 'TOTAL_BYTES = %d' % NEWLEN)

# ---- 3. recompute MASTER_SHA256 from the constants actually in the file ----
head, sep, tail = s.partition("print('--- facts_floors.py (R160 v2) ---')")
assert sep, 'marker not found'
g = {'__file__': FF, '__name__': 'facts_floors_consts'}
exec(compile(head, FF, 'exec'), g)
_master = hashlib.sha256(('\n'.join([
    NEWSHA, str(NEWLEN), g['canon_g'](g['GRADES']), g['canon_f'](g['FLOORS']),
    g['canon_e'](g['EVID']), g['canon_eb'](g['EVIDB']), g['canon_l'](g['LOST']),
    str(g['ITEMS']), str(g['UNIQ']), str(g['LOST_ITEMS']), str(g['LOST_UNIQ'])])).encode()).hexdigest()
m = re.search(r"^MASTER_SHA256 = '([0-9a-f]{64})'", s, re.M)
print('master old %s new %s' % (m.group(1)[:16], _master[:16]))
s = s.replace(m.group(1), _master)
open(FF, 'wb').write(s.encode('utf8'))
d = open(FF, 'rb').read()
print('facts_floors: cr=%d lf=%d bytes=%d sha=%s' % (d.count(b'\r'), d.count(b'\n'), len(d), sha(d)[:16]))

# ---- 4. gate_runner LEDGER ----
s = open(GR, encoding='utf8').read()
old = "LEDGER = os.path.join(TIER, 'R17_R131_FACTINDEX_V646', 'FACT_INDEX.tsv')"
assert s.count(old) == 1
s = s.replace(old, "LEDGER = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')" % NEWDIR)
open(GR, 'wb').write(s.encode('utf8'))
d = open(GR, 'rb').read()
print('gate_runner: cr=%d lf=%d bytes=%d sha=%s' % (d.count(b'\r'), d.count(b'\n'), len(d), sha(d)[:16]))

# ---- 5. pointer file ----
s = open(PT, encoding='utf8').read()
old_dir = '| 版本目录 | R17_R131_FACTINDEX_V646 |'
old_sha = '| sha256 | 6de764421ea974a2f7074cb7d75ec245e3bb784df002c07008e5300289310238 |'
old_by = '| 字节数 | 531303 |'
old_rel = '| 相对路径 | lead/next_re_20261117_r14/R17_R131_FACTINDEX_V646/FACT_INDEX.tsv |'
for o in (old_dir, old_sha, old_by, old_rel):
    assert s.count(o) == 1, o
s = s.replace(old_dir, '| 版本目录 | %s |' % NEWDIR)
s = s.replace(old_sha, '| sha256 | %s |' % NEWSHA)
s = s.replace(old_by, '| 字节数 | %d |' % NEWLEN)
s = s.replace(old_rel, '| 相对路径 | lead/next_re_20261117_r14/%s/FACT_INDEX.tsv |' % NEWDIR)
m = re.search(r'\| 行数 \| (\d+)（', s)
assert m
s = s[:m.start(1)] + str(NEWLINES) + s[m.end(1):]
m = re.search(r'\| 声明轮次 \| R289（', s)
if m:
    s = s[:m.start()] + '| 声明轮次 | R290（' + s[m.end():]
open(PT, 'wb').write(s.encode('utf8'))
d = open(PT, 'rb').read()
print('pointer: cr=%d lf=%d bytes=%d sha=%s' % (d.count(b'\r'), d.count(b'\n'), len(d), sha(d)[:16]))
print('pointer rows:')
for line in d.decode('utf8').split('\n'):
    if line.startswith('| 版本目录') or line.startswith('| 相对路径') or line.startswith('| sha256') or line.startswith('| 字节数') or line.startswith('| 行数') or line.startswith('| 声明轮次'):
        print('   ', line[:120])
