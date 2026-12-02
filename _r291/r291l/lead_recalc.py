#!/usr/bin/env python3
# R291L lead recalc: independent recomputation of all card claims.
# One-shot. Consumes insn.tsv, PE bytes, symbols.json. No capstone detail on whole text.
import os, json, hashlib, bisect
from collections import defaultdict, Counter
ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
TSV = os.path.join(ROOT, '_r281_lead/insn.tsv')
JS  = os.path.join(ROOT, 'out/reverse/symbols.json')
BASE = 0x400000
EXPECTED_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
checks = []
def chk(name, cond, detail=''):
    checks.append((name, bool(cond), detail))
    return cond

raw = open(EXE, 'rb').read()
sha = hashlib.sha256(raw).hexdigest()
chk('exe_sha256', sha == EXPECTED_SHA, sha)
rows = []
for line in open(TSV, encoding='utf-8', errors='replace'):
    p = line.rstrip('\n').split('\t')
    if len(p) >= 4:
        try: rows.append((int(p[0], 16), p[1], p[2], p[3]))
        except ValueError: pass
addrs = [r[0] for r in rows]
chk('insn_rows', len(rows) == 1392706, str(len(rows)))
chk('insn_sorted', all(addrs[i] < addrs[i+1] for i in range(len(addrs)-1)))
d = json.load(open(JS, encoding='utf-8'))
classes = d['classes']
vt2cls = defaultdict(list)
for cn, c in classes.items():
    try:
        vv = c['vtable_va']
        va = int(vv, 16) if isinstance(vv, str) else int(vv)
    except (KeyError, ValueError, TypeError): continue
    vt2cls[va].append(cn)
func_va = defaultdict(list)
for cn, c in classes.items():
    for v in c.get('vfuncs', []):
        try: func_va[int(v, 16)].append((cn, v))
        except ValueError: pass

# ---- A: 13 refs to 0x5d5d20 ----
refs = []
for a, b, m, o in rows:
    if a == 0x5d5d20: continue
    if o.strip() == '0x5d5d20' and m in ('jmp', 'call'):
        refs.append((a, m))
refs.sort()
chk('ref_count_13', len(refs) == 13, str(len(refs)))
chk('jmp_6_call_7', sum(1 for _, m in refs if m == 'jmp') == 6 and sum(1 for _, m in refs if m == 'call') == 7,
    str(Counter(m for _, m in refs)))
EXPECTED_REFS = [0x5c0e16,0x5c0fe9,0x5c179a,0x5c5d26,0x5c5e49,0x5c6196,0x5c61a9,0x5c9426,0x5c9449,0x5ca676,0x5cabd9,0x5cb3e6,0x5cb549]
chk('ref_addresses_exact', [a for a, _ in refs] == EXPECTED_REFS)

# preceding vtable install within 16 bytes, scanning row-wise backwards
def prev_install(a):
    i = bisect.bisect_left(addrs, a)
    for j in range(i-1, -1, -1):
        aa, bb, mm, oo = rows[j]
        if a - aa > 16: break
        if mm == 'mov' and 'dword ptr [' in oo and '], 0x' in oo:
            try: imm = int(oo.rsplit(', 0x', 1)[1], 16)
            except ValueError: continue
            if imm == BASE: continue
            return aa, imm, oo
    return None
inst = {}
for a, m in refs:
    inst[a] = prev_install(a)
chk('install_12_of_13', sum(1 for v in inst.values() if v is not None) == 12,
    str([hex(a) for a, v in inst.items() if v is None]))
family = {}
for a, m in refs:
    v = inst[a]
    family[a] = vt2cls.get(v[1], []) if v else []
chk('install_maps_to_class_12', sum(1 for a, _ in refs if len(family[a]) >= 1) == 12,
    str({hex(a): family[a] for a, _ in refs if not family[a]}))
# form classification: jmp stub vs scalar dtor (call then test [esp+8],1 then delete)
def form_of(a):
    i = bisect.bisect_left(addrs, a)
    win = rows[i:i+12]
    is_call = a in [x[0] for x in win if x[2] == 'call']
    has_test = any('test' in x[2] and 'esp + 8' in x[3] for x in win)
    has_del = any(x[3].strip() == '0x7c8b3d' for x in win)
    if has_test and has_del: return 'scalar_dtor'
    if is_call: return 'call_other'
    return 'jmp_stub'
forms = {a: form_of(a) for a, _ in refs}
chk('scalar_dtor_6', sum(1 for v in forms.values() if v == 'scalar_dtor') == 6, str(Counter(forms.values())))
chk('jmp_stub_6', sum(1 for v in forms.values() if v == 'jmp_stub') == 6, str(Counter(forms.values())))
chk('call_other_1', sum(1 for v in forms.values() if v == 'call_other') == 1, str(Counter(forms.values())))

# ---- B: 0x5c93e0 four channels ----
T = 0x5c93e0
op_text = [a for a, b, m, o in rows if hex(T)[2:] in o.lower()]
chk('b_optext_zero', len(op_text) == 0, str(op_text))
# E8/E9 rel32 decode across all sections
import pefile
pe = pefile.PE(EXE, fast_load=True)
sections = []
for s in pe.sections:
    nm = s.Name.rstrip(b'\x00').decode('latin-1')
    sections.append((nm, s.VirtualAddress, s.PointerToRawData, s.SizeOfRawData))
e8_hits = []
for nm, va, off, size in sections:
    for i in range(size - 5):
        if raw[off+i] in (0xe8, 0xe9):
            rel = int.from_bytes(raw[off+i+1:off+i+5], 'little', signed=True)
            tgt = BASE + va + i + 5 + rel
            if tgt == T: e8_hits.append((BASE + va + i, nm))
chk('b_e8e9_zero', len(e8_hits) == 0, str(e8_hits[:10]))
needle = T.to_bytes(4, 'little')
dw_hits = []
pos = 0
while True:
    pos = raw.find(needle, pos)
    if pos < 0: break
    dw_hits.append(pos); pos += 1
chk('b_dword_zero', len(dw_hits) == 0, str(dw_hits[:10]))
vf_hits = func_va.get(T, [])
chk('b_vfunc_zero', len(vf_hits) == 0, str(vf_hits[:10]))
# sensitivity control
chk('sens_0x5c9440_slot', len(func_va.get(0x5c9440, [])) >= 1, str(func_va.get(0x5c9440, [])))
# constructor body
i0 = bisect.bisect_left(addrs, T)
body = []
for a, b, m, o in rows[i0:]:
    body.append((a, b, m, o))
    if m == 'ret' and o.strip().startswith('0x18'): break
chk('body_ends_ret18', body[-1][0] == 0x5c9411 and body[-1][2] == 'ret', str(body[-1]))
calls_in_body = [x[0] for x in body if x[2] == 'call']
chk('body_one_call', calls_in_body == [0x5c9403], str(calls_in_body))
chk('body_install_vtable', any(x[0] == 0x5c9408 and '0x7ee5f4' in x[3] for x in body))
# wrong offsets
for off in (1, -1):
    W = T + off
    w_op = sum(1 for a, b, m, o in rows if hex(W)[2:] in o.lower())
    w_dw = raw.count(W.to_bytes(4, 'little'))
    chk('b_wrong_%s' % ('plus1' if off == 1 else 'minus1'), w_op == 0 and w_dw == 0, 'op=%d dw=%d' % (w_op, w_dw))
# A wrong offsets
for W in (0x5c0e17, 0x5c0fea, 0x5c944a):
    c = sum(1 for a, b, m, o in rows if a == W and '0x5d5d20' in o)
    chk('a_wrong_%x' % W, c == 0, str(c))
# no backticks/CR in card and evidence files
for p in ['lead/next_re_20261117_r14/_cards/R291L-CARD-A-hy4.md',
          'lead/next_re_20261117_r14/_cards/R291L-CARD-B-hy4.md',
          'lead/next_re_20261117_r14/_cards/R291L-AUDIT-deepseek.md']:
    b = open(os.path.join(ROOT, p), 'rb').read()
    chk('clean_' + os.path.basename(p), b'\x60' not in b and b'\r' not in b)


# 13th site 0x5c179a: vector-class element destructor loop, identify all vtable installs in +-80 rows
j13 = bisect.bisect_left(addrs, 0x5c179a)
near_installs = []
for aa, bb, mm, oo in rows[max(0, j13-80):j13+4]:
    if mm == 'mov' and '], 0x' in oo:
        try: imm = int(oo.rsplit(', 0x', 1)[1], 16)
        except ValueError: continue
        if imm in vt2cls: near_installs.append((aa, imm, vt2cls[imm][:2]))
chk('site179a_vector_loop', any(v[1] in (0x7e4db8, 0x7ee390) for v in near_installs),
    str([(hex(a), hex(v), c) for a, v, c in near_installs]))
chk('site179a_has_two_vector_installs', len(set(v for _, v, _ in near_installs)) >= 2,
    str(sorted(set(hex(v) for _, v, _ in near_installs))))

print('=== R291L LEAD RECALC ===')
print('exe_sha256', sha)
print('insn_rows', len(rows), 'classes', len(classes), 'vfunc_entries', sum(len(c.get('vfuncs', [])) for c in classes.values()))
print('refs', len(refs), Counter(m for _, m in refs))
for a, m in refs:
    v = inst[a]
    print('REF', hex(a), m, 'install', hex(v[0]) + ':' + hex(v[1]) if v else 'NONE',
          'family', ','.join(family[a][:4]), 'form', forms[a])
print('family tally', Counter((tuple(v) if v else ('NONE',)) for v in family.values()))
print('site179a near installs', [(hex(a), hex(v), c) for a, v, c in near_installs])
print('0x5c93e0 channels optext=%d e8e9=%d dword=%d vfunc=%d' % (len(op_text), len(e8_hits), len(dw_hits), len(vf_hits)))
print('constructor body', len(body), 'insns, calls', [hex(x) for x in calls_in_body], 'end', hex(body[-1][0]))
print('=== CHECKS ===')
for name, ok, detail in checks:
    print(('PASS' if ok else 'FAIL'), name, detail)
print('SUMMARY PASS=%d FAIL=%d TOTAL=%d' % (sum(1 for _, ok, _ in checks if ok), sum(1 for _, ok, _ in checks if not ok), len(checks)))
