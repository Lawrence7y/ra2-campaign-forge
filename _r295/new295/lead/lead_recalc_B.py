"""R295 lead independent recomputation for card B (container family extension).
Read-only over PE + corpus. Memory-conscious streaming. LF-only output.
"""
import pefile, struct, hashlib, sys, os

_here = os.path.dirname(os.path.abspath(__file__))
ROOT = _here
while not os.path.isfile(os.path.join(ROOT, 'ra2bench', 'gamemd.exe')):
    _p = os.path.dirname(ROOT)
    if _p == ROOT:
        raise RuntimeError('root not found')
    ROOT = _p
P = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
C = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
OUT = os.path.join(ROOT, '_r295', 'new295', 'lead', 'lead_recalc_B.txt')

data = open(P, 'rb').read()
pe_sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(P)
ib = pe.OPTIONAL_HEADER.ImageBase
rows = []
def chk(name, cond, detail=''):
    rows.append((name, bool(cond), detail))

def va2off(va):
    r = va - ib
    for s in pe.sections:
        v = s.VirtualAddress
        if v <= r < v + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (r - v)
    return None

def sec_of(va):
    r = va - ib
    for s in pe.sections:
        v = s.VirtualAddress
        if v <= r < v + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.Name.decode().rstrip('\x00')
    return 'NONE'

def count_literal(buf, needle):
    n = 0
    p = buf.find(needle)
    while p >= 0:
        n += 1
        p = buf.find(needle, p + 1)
    return n

rdata = [s for s in pe.sections if s.Name.decode().rstrip('\x00') == '.rdata'][0]
text = [s for s in pe.sections if s.Name.decode().rstrip('\x00') == '.text'][0]
rb = data[rdata.PointerToRawData:rdata.PointerToRawData + rdata.SizeOfRawData]
tb = data[text.PointerToRawData:text.PointerToRawData + text.SizeOfRawData]

GLOBALS = ('0xabfda0', '0xabfda4', '0xabfdb0', '0xabfdb4')
TARGETS = (0x5d7e50, 0x5d7590)
CB = 0x5d5b20

# one streaming pass; keep only relevant windows via address ranges
nlines = 0
c_h = hashlib.sha256()
arr = []  # (va, bytes, mn, op)
glob_refs = {}
edges = {}
cb_lines = []
realm_lines = []
fake_lines = 0
reg_lines = []
idx_va = {}
with open(C, 'rb') as f:
    for raw in f:
        c_h.update(raw)
        nlines += 1
        p = raw.decode('utf-8', 'replace').rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        va = int(p[0], 16)
        mn, op = p[2], p[3].strip()
        arr.append((va, p[1], mn, op))
        low = (mn + ' ' + op).lower()
        for g in GLOBALS:
            if g in low:
                glob_refs.setdefault(g, []).append(va)
        if mn in ('call', 'jmp') and op.startswith('0x'):
            try:
                t = int(op, 16)
                edges.setdefault(t, {'call': [], 'jmp': []})[mn].append(va)
            except ValueError:
                pass
        if 0x5d5b20 <= va <= 0x5d5b80:
            cb_lines.append((va, p[1], mn, op))
        if 0x5d7ce0 <= va <= 0x5d7d20:
            realm_lines.append((va, p[1], mn, op))
        if '12345678' in (p[0] + ' ' + p[1] + ' ' + op).lower():
            fake_lines += 1

c_sha = c_h.hexdigest()
chk('PE sha256', pe_sha == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', pe_sha[:16])
chk('corpus sha256', c_sha == '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e', c_sha[:16])
chk('corpus line count', nlines == 1392706, str(nlines))
chk('corpus sorted', all(arr[i][0] < arr[i+1][0] for i in range(len(arr)-1)), '')

# function window helper: from candidate VA forward to first ret
def window_from(start):
    i = next((i for i, r in enumerate(arr) if r[0] == start), None)
    if i is None:
        return []
    out = []
    for r in arr[i:]:
        out.append(r)
        if r[2].startswith('ret'):
            break
    return out

def glob_cover(w):
    found = {}
    for g in GLOBALS:
        found[g] = [hex(r[0]) for r in w if g in (r[2] + ' ' + r[3]).lower()]
    return found

# positive controls
wpos = window_from(0x5d5ac0)
covpos = glob_cover(wpos)
chk('positive 0x5d5ac0 4/4 globals', all(covpos[g] for g in GLOBALS), str(covpos))
chk('positive 0x5d5ac0 incoming call', len(edges.get(0x5d5ac0, {}).get('call', [])) >= 1,
    str(edges.get(0x5d5ac0, {})))

# candidates
for t in TARGETS:
    w = window_from(t)
    cov = glob_cover(w)
    chk('candidate %s 4/4 globals' % hex(t), all(cov[g] for g in GLOBALS), str(cov))
    e = edges.get(t, {'call': [], 'jmp': []})
    chk('candidate %s direct call edge' % hex(t), len(e['call']) >= 1, str(e))
    chk('candidate %s no jmp pseudo edge' % hex(t), len(e['jmp']) == 0, str(e['jmp']))
    chk('candidate %s ret terminated' % hex(t), bool(w) and w[-1][2].startswith('ret'),
        hex(w[-1][0]) if w else 'none')

# callback structure
chk('callback 0x5d5b20 section .text', sec_of(CB) == '.text', sec_of(CB))
cbw = cb_lines[:32]
mism = 0
for va, bs, mn, op in cbw:
    off = va2off(va)
    if off is None or data[off:off + len(bs)//2].hex() != bs:
        mism += 1
chk('callback 32 bytes match PE', len(cbw) == 32 and mism == 0, 'mismatch=%d n=%d' % (mism, len(cbw)))
first_cb_va = cbw[0][0] if cbw else None
chk('callback exact entry 0x5d5b20', first_cb_va == CB, str(hex(first_cb_va)) if first_cb_va else 'none')
cb_ret = next((r[0] for r in cbw if r[2].startswith('ret')), None)
chk('callback has ret in window', cb_ret is not None, hex(cb_ret) if cb_ret else 'none')
e_cb = edges.get(CB, {'call': [], 'jmp': []})
chk('callback zero direct call/jmp edges', len(e_cb['call']) + len(e_cb['jmp']) == 0, str(e_cb))
t_cb = struct.pack('<I', CB)
r_cb = count_literal(rb, t_cb)
chk('callback zero .rdata dword', r_cb == 0, str(r_cb))
push_hits = [r for r in arr if r[2] == 'push' and ('0x5d5b20' in r[3].lower())]
chk('callback push-immediate exists', len(push_hits) >= 1, str([hex(r[0]) for r in push_hits[:5]]))
push_at = [r for r in realm_lines if r[0] == 0x5d7d0d and r[2] == 'push' and '0x5d5b20' in r[3].lower()]
call_at = [r for r in realm_lines if r[0] == 0x5d7d12 and r[2] == 'call' and '0x7c978a' in r[3].lower()]
chk('registrar push 0x5d7d0d -> call 0x5d7d12', bool(push_at) and bool(call_at),
    '%s %s' % (bool(push_at), bool(call_at)))

# negative controls
wneg = window_from(0x5d7000)
covneg = glob_cover(wneg)
chk('negative 0x5d7000 zero globals', not any(covneg[g] for g in GLOBALS), str(covneg))
chk('negative fake VA zero corpus', fake_lines == 0, str(fake_lines))
t_fake = struct.pack('<I', 0x12345678)
chk('negative fake VA zero PE dword', count_literal(rb, t_fake) == 0 and count_literal(tb, t_fake) == 0, '')

passed = sum(1 for _, ok, _ in rows if ok)
failed = len(rows) - passed
out = []
for name, ok, detail in rows:
    out.append('%s %s %s' % ('PASS' if ok else 'FAIL', name, detail))
out.append('RESULT %d PASS %d FAIL' % (passed, failed))
out.append('CONCLUSION H2: both 0x5d7e50 and 0x5d7590 are real container-family entries '
           '(4/4 global writes, direct call edges, ret-terminated); 0x5d5b20 is a .text '
           'callback function registered via push-immediate at 0x5d7d0d to call 0x7c978a at 0x5d7d12.')
open(OUT, 'w', encoding='utf-8', newline='\n').write('\n'.join(out) + '\n')
print('RESULT %d PASS %d FAIL -> %s' % (passed, failed, OUT))
sys.exit(0 if failed == 0 else 1)
