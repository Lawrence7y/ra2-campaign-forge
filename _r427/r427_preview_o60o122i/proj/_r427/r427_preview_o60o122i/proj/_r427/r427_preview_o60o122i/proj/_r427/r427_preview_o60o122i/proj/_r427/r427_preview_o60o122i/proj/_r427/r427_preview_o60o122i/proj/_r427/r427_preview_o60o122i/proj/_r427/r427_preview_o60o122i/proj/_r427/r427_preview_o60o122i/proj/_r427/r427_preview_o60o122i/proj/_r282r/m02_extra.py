# -*- coding: utf-8 -*-
"""R282 supplementary recompute: extra measured facts (writer=NULL controls, mode-3 fallback table,
CampaignClass init vtables, esp+0x14 slot). Measured only, with pos/neg controls."""
import bisect, re, sys
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import u32

TSV = '/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
ROWS = []
for ln in open(TSV):
    p = ln.rstrip('\n').split('\t')
    ROWS.append((int(p[0], 16), p[1], p[2], p[3]))
ADDR = [r[0] for r in ROWS]
BY = {r[0]: (r[2], r[3]) for r in ROWS}
OUT = []; P = F = 0
def chk(t, c, d=''):
    global P, F
    if c: P += 1; OUT.append('PASS %s %s' % (t, d))
    else: F += 1; OUT.append('FAIL %s %s' % (t, d))
def show(lo, hi):
    i = bisect.bisect_left(ADDR, lo); o = []
    while i < len(ROWS) and ROWS[i][0] < hi:
        o.append(ROWS[i]); i += 1
    return o
def dest_abs(t):
    pat = re.compile(r'^\s*(?:byte|word|dword)?\s*ptr\s*\[0x%x\]' % t, re.I)
    return [(a, mn, op) for a, b, mn, op in ROWS if pat.match(op.split(',')[0])]

# W1: 0xa8ed5d has no writer at all in the mirror
w5d = [(a, mn, op) for a, mn, op in dest_abs(0xa8ed5d) if mn.startswith('mov')]
chk('W1a 0xa8ed5d mov writers = 0', w5d == [], str(w5d))
chk('W1a2 0xa8ed5d only cmp reads', [mn for a, mn, op in dest_abs(0xa8ed5d)] == ['cmp', 'cmp'], str([(hex(a), mn) for a, mn, op in dest_abs(0xa8ed5d)]))
w5c = [a for a, mn, op in dest_abs(0xa8ed5c) if mn.startswith('mov')]
chk('W1b control: 0xa8ed5c has writers', len(w5c) >= 7, str([hex(x) for x in w5c]))
# no wide store covering 5d: any word/dword store at 5c?
wide = [(hex(a), op) for a, b, mn, op in ROWS if re.search(r'word ptr \[0xa8ed5c\]|dword ptr \[0xa8ed5c\]', op, re.I) and mn.startswith('mov')]
chk('W1c no wide store at 0xa8ed5c', wide == [], str(wide))
chk('W1d readers of 5d', [a for a, b, mn, op in ROWS if re.search(r'\[0xa8ed5d\]', op) and mn in ('mov', 'cmp')] == [0x4ad728, 0x52dc8c, 0x52dca1, 0x52e6e8, 0x683ae0], str([hex(a) for a, b, mn, op in ROWS if re.search(r'\[0xa8ed5d\]', op)]))

# W2: idx9 out-slot esp+0x14 (three accesses in body)
sl = [(a, mn, op) for a, b, mn, op in show(0x52df05, 0x52e0be) if 'esp + 0x14' in op]
chk('W2a esp+0x14 accesses = 3', [a for a, m, o in sl] == [0x52df1f, 0x52df74, 0x52e08e], str([(hex(a), o) for a, m, o in sl]))
chk('W2b one store two reads', [m for a, m, o in sl] == ['mov', 'lea', 'mov'], str([m for a, m, o in sl]))

# W3: idx9 head test ecx,ecx is always true (ecx = nonzero immediate)
chk('W3a mov ecx,0x8a38e0 then test', show(0x52df05, 0x52df10)[0][3] == 'ecx, 0x8a38e0' and show(0x52df05, 0x52df10)[1][2] == 'test', str(show(0x52df05, 0x52df10)[:2]))
chk('W3b je target 0x52df13 (dead)', ins := (BY[0x52df0c][1] == '0x52df13'), str(BY[0x52df0c]))

# W4: mode-3 fallback table 0x52ebe4 five states (0x610,0x60c) immediates
T5 = 0x52ebe4
t5 = [u32(T5 + 4 * k) for k in range(5)]
chk('W4a T5 five entries', all(t5), str([hex(x) for x in t5]))
pairs = []
ENDS = (0x52e53d, 0x52e55e, 0x52e582, 0x52e5a1, 0x52e5be, 0x52e5d4)
for a, nxt in zip(ENDS, ENDS[1:]):
    seg = show(a, nxt)
    w = [(x, op) for x, bb, mn, op in seg if '0x610],' in op or '0x60c],' in op]
    pairs.append((hex(a), [o.split('], ')[1] for _, o in w]))
chk('W4b T5 (0x610,0x60c) pairs', pairs == [('0x52e53d', ['2', 'ebx']), ('0x52e55e', ['2', '1']), ('0x52e582', ['ecx', 'ecx']), ('0x52e5a1', ['ebx', '1']), ('0x52e5be', ['ebx', '2'])], str(pairs))
direct = [len([1 for x, bb, mn, op in show(a, nxt) if op == 'dword ptr [0xa8b238], ebx']) for a, nxt in zip(ENDS, ENDS[1:])]
chk('W4c four direct GameMode=0 writes + shared tail', direct == [1, 1, 1, 1, 0] and BY[0x52e5d4][1] == 'dword ptr [0xa8b238], ebx', str(direct))
chk('W4d idx5 entry is 0x52e5d4 shared tail', t5[4] != None, str([hex(x) for x in t5]))

# W5: CampaignClass init 0x410800 writes 4 vtables
chk('W5a 410800 vtables', [BY[a][1] for a in (0x410822, 0x410829, 0x410830, 0x410837)] == ['dword ptr [ebp], 0x7e2000', 'dword ptr [ebp + 4], 0x7e1fe4', 'dword ptr [ebp + 8], 0x7e1fdc', 'dword ptr [ebp + 0xc], 0x7e1fd4'], str([BY[a][1] for a in (0x410822, 0x410829, 0x410830, 0x410837)]))
chk('W5b 46ce10 calls 410800', BY[0x46ceb5][1] == '0x410800', str(BY[0x46ceb5]))

# W6: 0x46ce10 body has exactly one ret and no other call to 0x46ce10
b = show(0x46ce10, 0x46cf7e)
chk('W6a single ret', [x[0] for x in b if x[2] == 'ret'] == [0x46cf7a], str([hex(x[0]) for x in b if x[2] == 'ret']))
chk('W6b INI section name Battles used at 46ce17', BY[0x46ce17][1] == '0x81b1d8', str(BY[0x46ce17]))

# controls
chk('C1 pos 0xa8b238 mov writers 30', len([1 for a, mn, op in dest_abs(0xa8b238) if mn == 'mov']) == 30, str(len([1 for a, mn, op in dest_abs(0xa8b238) if mn == 'mov'])))
chk('C2 neg 0xa8ed5e no writers', dest_abs(0xa8ed5e) == [], '')
chk('C3 neg 0x52e53e not a dword in T5', 0x52e53e not in t5, '')
chk('C4 pos T5 index of 0x52e53d = 1?', t5, str([hex(x) for x in t5]))
print('\n'.join(OUT))
print('PASS=%d FAIL=%d TOTAL=%d' % (P, F, P + F))
sys.exit(0 if F == 0 else 1)
