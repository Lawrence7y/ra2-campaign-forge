import os, re, hashlib

BASE = 'lead/next_re_20261117_r14/R17_LEAD_BASELINE'
P = 'lead/next_re_20261117_r14/check_disc.py'


def sha(p):
    return hashlib.sha256(open(p, 'rb').read()).hexdigest()


src = open(P, 'rb').read()
old = sha(P)
cr = src.count(b'\r')
bak = os.path.join(BASE, 'check_disc.py.r294_c16pin.bak')
fd = os.open(bak, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
with os.fdopen(fd, 'wb') as f:
    f.write(src)
assert sha(bak) == old

t = src.decode('utf-8')
# measure current section sizes
rc = open('lead/next_re_20261117_r14/R14_COMMON.md', encoding='utf-8').read()
cur = None
buf = {}
for l in rc.split('\n'):
    m = re.match(r'^##\s+2\.(\d+)\b', l)
    if m:
        cur = int(m.group(1))
        buf[cur] = []
    elif cur is not None:
        buf[cur].append(l)
for k in (362, 363):
    assert k not in re.findall(r'^\s+(\d+):', t.split('C16_FLOORS = {')[1].split('\n}')[0], re.M), k
    sz = len('\n'.join(buf[k]).encode('utf-8'))
    assert sz > 0, (k, sz)
    print("section 2.%d = %d B (floor set to measured, no-shrink)" % (k, sz))
    t = re.sub(r'^(\s+361: \d+,)$', r'\1\n    %d: %d,' % (k, sz), t, count=1 if k == 362 else 0, flags=re.M)
    if k == 363:
        t = re.sub(r'^(\s+362: \d+,)$', r'\1\n    363: %d,' % sz, t, count=1, flags=re.M)

# recompute normalised sha over the table
body = re.search(r'C16_FLOORS = \{(.*?)\n\}', t, re.S).group(1)
pairs = [(int(a), int(b)) for a, b in re.findall(r'^\s+(\d+): (\d+),', body, re.M)]
norm = '\n'.join('%d:%d' % (k, v) for k, v in sorted(pairs))
newsha = hashlib.sha256(norm.encode('utf-8')).hexdigest()
m = re.search(r"C16_FLOORS_SHA256 = '([0-9a-f]{64})'", t)
oldsha = m.group(1)
assert oldsha != newsha
t = t.replace("C16_FLOORS_SHA256 = '%s'" % oldsha, "C16_FLOORS_SHA256 = '%s'" % newsha)
open(P, 'wb').write(t.encode('utf-8'))
back = open(P, 'rb').read()
assert back.count(b'\r') == cr, (back.count(b'\r'), cr)
print("check_disc %s -> %s ; sections pinned %d ; floor-table pin %s -> %s" % (
    old[:8], sha(P)[:8], len(pairs), oldsha[:8], newsha[:8]))
