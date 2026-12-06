"""R238 step 5: GOAL file was found truncated on disk (787 sections ending at 1327, 5770648 B)
although step 2 verified its read-back at 5810420 B / 793+ sections.  Rebuild it from the
pre-append backup + the two section texts, then verify section count and CR.
Discipline: wx backup of the current (broken) content first, assert old CR, one-shot write,
read-back, and an explicit section-count assertion.
"""
import hashlib, os, re, time
BASE = '/home/t628/projects/ra2-campaign-forge'
BKD = BASE + '/lead/R17_LEAD_BASELINE'
STAMP = time.strftime('%Y%m%d_%H%M%S')
P = BASE + '/lead/GOAL_THREE_TARGETS_20261018.md'
BAK = BKD + '/GOAL_THREE_TARGETS_20261018.md.before_r238_append_20261130_054610.bak'
def sha(b): return hashlib.sha256(b).hexdigest()
def sect_ids(b):
    return [int(m.group(1)) for m in re.finditer(rb'^##\s+\xc2\xa7(\d+)', b, re.M)]
broken = open(P, 'rb').read()
bak = open(BAK, 'rb').read()
sec = open(BASE + '/_r238_r17/goal_sec.md', 'rb').read()
gate = [x for x in open(BASE + '/_r238_r17/w4_gatenote.py', 'rb').read().decode().split('NGOAL = """')[1].split('"""')[0].split('\\n')]
NGOAL = ''.join(x + '\n' for x in gate).encode()
assert b'\r' not in sec and b'\r' not in NGOAL
print('broken %d B / %d sections (last %s)' % (len(broken), len(sect_ids(broken)), sect_ids(broken)[-1]))
print('backup %d B / %d sections (last %s)' % (len(bak), len(sect_ids(bak)), sect_ids(bak)[-1]))
assert broken.count(b'\r') == 337 and bak.count(b'\r') == 337
assert len(sect_ids(broken)) == 787 and len(sect_ids(bak)) == 793
new = bak + sec + (b'\n' if not sec.endswith(b'\n') else b'') + NGOAL
assert new.count(b'\r') == 337, new.count(b'\r')
ids = sect_ids(new)
assert ids[-1] == 1335 and len(ids) == 794, (ids[-1], len(ids))
# the ledger numbering itself skips 1328 (absent in every historical backup), so the expected tail is
assert ids[-7:] == [1329, 1330, 1331, 1332, 1333, 1334, 1335] and 1328 not in ids, ids[-8:]
dst = '%s/GOAL_THREE_TARGETS_20261018.md.before_r238_repair_%s.bak' % (BKD, STAMP)
fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
with os.fdopen(fd, 'wb') as f:
    f.write(broken)
assert sha(open(P, 'rb').read()) == sha(broken)
with open(P, 'wb') as f:
    f.write(new)
back = open(P, 'rb').read()
assert back == new, 'read-back mismatch'
print('OK restored %d B / %d sections (last %d) CR %d sha %s'
      % (len(back), len(sect_ids(back)), sect_ids(back)[-1], back.count(b'\r'), sha(back)[:16]))
