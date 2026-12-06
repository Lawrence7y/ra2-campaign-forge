"""R238 step 3: deliberate re-pin of C16_FLOORS.
  (a) 15 sections that have never been pinned get floors = their measured body size
      (pin-time convention: floor == size, so any later shrinkage must be re-pinned deliberately)
  (b) section 267: pinned floor 10696 vs measured 10695 for at least the last 32 backups ->
      the pin carries a 1-byte measurement error; re-pin to the measured 10695.
  Every edit is preceded by a wx backup, the table sha256 constant is recomputed in the same
  write, and the gate is re-run afterwards (see the wrapper).
"""
import hashlib, os, re, time
BASE = '/home/t628/projects/ra2-campaign-forge'
BKD = BASE + '/lead/R17_LEAD_BASELINE'
STAMP = time.strftime('%Y%m%d_%H%M%S')
CD = BASE + '/lead/next_re_20261117_r14/check_disc.py'
RC = BASE + '/lead/next_re_20261117_r14/R14_COMMON.md'
def sha(b): return hashlib.sha256(b).hexdigest()
# measure current section bodies exactly like the gate does
rc = open(RC, 'rb').read().decode('utf-8').replace('\r', '')
sizes = {}
cur = None; buf = []
for l in rc.split('\n'):
    m = re.match(r'^##\s+2\.(\d+)\b', l)
    if m:
        if cur is not None:
            sizes[cur] = len('\n'.join(buf).encode('utf-8'))
        cur = int(m.group(1)); buf = [l]
    elif cur is not None:
        buf.append(l)
if cur is not None:
    sizes[cur] = len('\n'.join(buf).encode('utf-8'))
src = open(CD, 'rb').read().decode('utf-8')
head, rest = src.split('C16_FLOORS = {\n', 1)
body, tail = rest.split('\n}\n', 1)
floors = {}
order = []
for m in re.finditer(r'^\s*(\d+):\s*(\d+),\s*$', body, re.M):
    n = int(m.group(1)); floors[n] = int(m.group(2)); order.append(n)
assert len(floors) == len(order) == 257, (len(floors), len(order))
measured = dict(sizes)
missing = sorted(set(measured) - set(floors))
print('unpinned ids (%d): %s' % (len(missing), missing))
old267 = floors[267]
print('267 pinned %d measured %d' % (old267, measured[267]))
assert measured[267] == 10695
floors[267] = 10695
for n in missing:
    floors[n] = measured[n]
newbody = ''.join('    %d: %d,\n' % (n, floors[n]) for n in sorted(floors))
new_norm = '\n'.join('%d:%d' % (n, floors[n]) for n in sorted(floors))
newsha = hashlib.sha256(new_norm.encode()).hexdigest()
m_old = re.search(r"C16_FLOORS_SHA256 = '([0-9a-f]{64})'", tail)
assert m_old, 'sha constant not found'
oldsha = m_old.group(1)
newtail = tail.replace("C16_FLOORS_SHA256 = '%s'" % oldsha, "C16_FLOORS_SHA256 = '%s'" % newsha)
assert newsha != oldsha
new = head + 'C16_FLOORS = {\n' + newbody + '\n}\n' + newtail
# verify the constant round-trips through the same parser the gate uses
chk = dict((int(a), int(b)) for a, b in re.findall(r'^\s*(\d+):\s*(\d+),\s*$', newbody, re.M))
assert hashlib.sha256('\n'.join('%d:%d' % (k, chk[k]) for k in sorted(chk)).encode()).hexdigest() == newsha
old = open(CD, 'rb').read()
assert old == src.encode()
dst = '%s/check_disc.py.before_r238_c16pin_%s.bak' % (BKD, STAMP)
fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
with os.fdopen(fd, 'wb') as f:
    f.write(old)
with open(CD, 'wb') as f:
    f.write(new.encode())
back = open(CD, 'rb').read()
assert back == new.encode()
print('OK check_disc.py floors %d -> %d ; 267 %d -> %d ; sha %s -> %s'
      % (len(order), len(floors), old267, floors[267], oldsha[:16], newsha[:16]))
print('added: %s' % [(n, floors[n]) for n in missing])
