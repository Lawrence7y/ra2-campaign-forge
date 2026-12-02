import os, hashlib, re
BASE = 'R17_LEAD_BASELINE'
p = 'lead/next_re_20261117_r14/check_disc.py'
def sha(x): return hashlib.sha256(open(x, 'rb').read()).hexdigest()
src = open(p, 'rb').read()
old = sha(p)
assert src.count(b'\r') == 0
bak = os.path.join(BASE, 'check_disc.py.r291f_c16.bak')
with open(bak, 'xb') as f:
    f.write(src)
assert sha(bak) == old
t = src.decode('utf-8')
rc = open('lead/next_re_20261117_r14/R14_COMMON.md', encoding='utf-8', errors='replace').read()
cur = None; buf = []; sizes = []
for line in rc.split('\n'):
    m = re.match(r'^##\s+2\.(\d+)\b', line)
    if m:
        if cur is not None:
            sizes.append((cur, len('\n'.join(buf).encode('utf-8'))))
        cur = int(m.group(1)); buf = [line]
    elif cur is not None:
        buf.append(line)
if cur is not None:
    sizes.append((cur, len('\n'.join(buf).encode('utf-8'))))
size = dict(sizes)
NEW = {373: size[373] // 2, 374: size[374] // 2, 375: size[375] // 2}
print('measured', {k: size[k] for k in NEW}, '-> floors', NEW)
anchor = re.search(r'(\n    372: 607,\n)', t)
assert anchor, 'anchor 372 not found'
ins = ''.join('\n    %d: %d,\n' % (k, NEW[k]) for k in sorted(NEW))
t = t[:anchor.end()] + ins + t[anchor.end():]
i = t.find('C16_FLOORS = {'); j = t.find('\n}', i)
body = t[i + len('C16_FLOORS = {'):j]
pairs = {int(k): int(v) for k, v in re.findall(r'(\d+)\s*:\s*(\d+)', body)}
norm = '\n'.join('%d:%d' % (k, pairs[k]) for k in sorted(pairs))
newsha = hashlib.sha256(norm.encode()).hexdigest()
oldsha = re.search(r"C16_FLOORS_SHA256 = '(\w{64})'", t).group(1)
assert t.count(oldsha) == 1
t = t.replace(oldsha, newsha)
open(p, 'wb').write(t.encode('utf-8'))
back = open(p, 'rb').read()
assert back.count(b'\r') == 0
print('check_disc.py %s -> %s ; entries %d ; pin %s -> %s' % (
    old[:8], sha(p)[:8], len(pairs), oldsha[:8], newsha[:8]))
