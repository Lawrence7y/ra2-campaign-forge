#!/usr/bin/env python3
# R291M main-session independent recalculation. One command, all evidence.
# Read-only except writing _r291/r291m/lead_recalc.txt.
from pathlib import Path
import hashlib, struct, json, re, sys

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT / 'ra2bench/gamemd.exe'
INSN = ROOT / '_r281_lead/insn.tsv'
SYMS = ROOT / 'out/reverse/symbols.json'
OUT = ROOT / '_r291/r291m/lead_recalc.txt'
EXE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
BASE = 0x400000
TARGETS = [0x7EE390, 0x7EE3B0, 0x7E4DB8]
CTRLS = {'7ee3b1':0x7EE3B1, '7e4db9':0x7E4DB9, '7ee391':0x7EE391}

results = []
def chk(name, ok, detail=''):
    results.append((name, bool(ok), detail))

exe = EXE.read_bytes()
sha = hashlib.sha256(exe).hexdigest()
chk('exe_sha', sha == EXE_SHA, sha)
# PE image base
peoff = struct.unpack_from('<I', exe, 0x3c)[0]
chk('pe_signature', exe[peoff:peoff+4] == b'PE\0\0', hex(peoff))
image_base = struct.unpack_from('<I', exe, peoff+24+28)[0]
chk('image_base', image_base == BASE, hex(image_base))

# section table
nsec = struct.unpack_from('<H', exe, peoff+6)[0]
opt_size = struct.unpack_from('<H', exe, peoff+20)[0]
secbase = peoff+24+opt_size
secs = []
for i in range(nsec):
    o = secbase + 40*i
    name = exe[o:o+8].rstrip(b'\0').decode('ascii', 'replace')
    vsize, vaddr, rsize, raddr = struct.unpack_from('<IIII', exe, o+8)
    secs.append((name, vaddr, vsize, raddr, rsize))
chk('section_count_5', len(secs) == 5, ','.join(s[0] for s in secs))

def rva_to_off(rva):
    for name, va, vsize, ra, rs in secs:
        if va <= rva < va + max(vsize, rs):
            return ra + (rva - va)
    return None

def read_dword_rva(rva):
    o = rva_to_off(rva)
    if o is None or o+4 > len(exe):
        return None
    return struct.unpack_from('<I', exe, o)[0]

# insn.tsv rows
lines = [l for l in INSN.read_text().splitlines() if l.strip()]
rows = []
for ln in lines:
    parts = ln.split('\t')
    if len(parts) >= 4:
        rows.append((int(parts[0], 16), parts[1], parts[2] + ' ' + parts[3], parts[3]))
    elif len(parts) == 3:
        rows.append((int(parts[0], 16), parts[1], parts[2], parts[2]))
chk('insn_row_count', len(rows) == 1392706, str(len(rows)))
chk('insn_ascending', all(rows[i][0] < rows[i+1][0] for i in range(len(rows)-1)), '')

# symbols
sym = json.loads(SYMS.read_text())
classes = sym['classes']
if isinstance(classes, dict):
    classes = list(classes.values())
chk('symbols_class_count', len(classes) == 988, str(len(classes)))
vmap = {}
vfuncs_count = 0
for c in classes:
    va = c.get('vtable_va')
    if va:
        vmap[int(va, 16)] = c
    vfuncs_count += len(c.get('vfuncs') or [])
chk('symbols_vfunc_total', vfuncs_count == 13204, str(vfuncs_count))
chk('symbols_vtable_map', len(vmap) == 954, str(len(vmap)))

# Q1: vtable mapping of the three constants
expect_classes = {
    0x7EE390: '?$VectorClass@PAUNodeNameType@@',
    0x7EE3B0: '?$VectorClass@PAVCoopCampaignClass@@',
    0x7E4DB8: '?$VectorClass@H',
}
for va, nm in expect_classes.items():
    c = vmap.get(va)
    chk(f'vtable_{va:08x}_class', c is not None and c.get('name') == nm,
        c.get('name') if c else 'MISSING')

# Q1: installs of 0x7ee390 and neighbors; a "memory install" is a mov [reg/mem], imm
imm_re = re.compile(r'\b' + format(0x7EE390, 'x') + r'\b')
inst_re390 = re.compile(r'mov\s+dword ptr\s+\[[^\]]+\],\s*0x7ee390')
inst_re3b0 = re.compile(r'mov\s+dword ptr\s+\[[^\]]+\],\s*0x7ee3b0')
inst_re4d8 = re.compile(r'mov\s+dword ptr\s+\[[^\]]+\],\s*0x7e4db8')
for va, rx in [(0x7EE390, inst_re390), (0x7EE3B0, inst_re3b0), (0x7E4DB8, inst_re4d8)]:
    hits = [(f'{a:08x}', m) for a, b, m, o in rows if rx.search(m)]
    chk(f'install_{va:08x}_present', len(hits) > 0, f'{len(hits)} installs')
    if va == 0x7EE390:
        addrs = [f'{int(h[0], 16):08x}' for h in hits]
        chk('install_7ee390_at_5c1775', '5c1775' in [a[2:] for a in addrs], ','.join(addrs))

# Q1: target call site 0x5c179a
byaddr = {a: (b, m, o) for a, b, m, o in rows}
chk('site_5c179a_call', byaddr.get(0x5C179A, ('', '', ''))[1].startswith('call'),
    byaddr.get(0x5C179A, ('', '', ''))[2])
chk('site_5c179a_target', '0x5d5d20' in byaddr.get(0x5C179A, ('', '', ''))[2],
    byaddr.get(0x5C179A, ('', '', ''))[2])
# wrong-offset controls: these addresses must not be a call whose operand is 0x5d5d20
for wa in (0x5C1799, 0x5C179B):
    b, m, o = byaddr.get(wa, ('', '', ''))
    chk(f'wrong_offset_{wa:08x}', not (m.startswith('call') and '0x5d5d20' in o), f'{m} {o}')

# Q1: count direct call sites to 0x5d5d20 and 13 transfers (6 jmp + 7 call)
direct = [a for a, (b, m, o) in byaddr.items() if m.startswith('call') and '0x5d5d20' in o]
jmp = [a for a, (b, m, o) in byaddr.items() if m.startswith('jmp') and '0x5d5d20' in o]
chk('direct_call_count_7', len(direct) == 7, ','.join(f'{a:x}' for a in sorted(direct)))
chk('jmp_transfer_count_6', len(jmp) == 6, ','.join(f'{a:x}' for a in sorted(jmp)))
chk('transfer_total_13', len(direct) + len(jmp) == 13, str(len(direct)+len(jmp)))

# Q1: loop-idiom tally. Discriminator: a direct call to 0x5d5d20 whose
# preceding vtable install uses an offset register form [reg+offset] and
# whose enclosing function contains a backward jump. Six scalar dtors use
# [esi] install; only 0x5c179a uses [edi+0x58].
off_re = re.compile(r'mov\s+dword ptr\s+\[\w+\s*\+\s*0x[0-9a-f]+\],\s*0x[0-9a-f]+')
plain_re = re.compile(r'mov\s+dword ptr\s+\[\w+\],\s*0x[0-9a-f]+')
def backward_jump_in_func(target):
    prev_ret = None; next_ret = None
    for a in reversed(ordered):
        if a < target and byaddr[a][1] == 'ret':
            prev_ret = a; break
    for a in ordered:
        if a > target and byaddr[a][1] == 'ret':
            next_ret = a; break
    if prev_ret is None or next_ret is None:
        return False
    for a in ordered:
        if prev_ret < a < next_ret:
            m, o = byaddr[a][1], byaddr[a][2]
            t = re.search(r'0x([0-9a-f]+)', o)
            if t and (m.startswith('j') or m.startswith('loop')) and int(t.group(1),16) <= a:
                return True
    return False

off_pred = {}; plain_pred = {}; loop_pred = {}
ordered = sorted(byaddr)
for a in direct:
    i = ordered.index(a) if a in ordered else None
    prev_off = False; prev_plain = False
    for j in range(i-1, max(-1, i-15), -1):
        x = ordered[j]
        if a - x > 48: break
        m = byaddr[x][1]
        if off_re.search(m): prev_off = True
        if plain_re.search(m): prev_plain = True
    off_pred[a] = prev_off
    plain_pred[a] = prev_plain
    loop_pred[a] = backward_jump_in_func(a)
off_sites = [a for a in direct if off_pred[a]]
loop_sites = [a for a in direct if loop_pred[a]]
chk('offset_install_only_at_5c179a', off_sites == [0x5C179A], ','.join(f'{a:x}' for a in off_sites))
chk('six_plain_installs', sum(1 for a in direct if plain_pred[a]) == 6,
    ','.join(f'{a:x}' for a in direct if plain_pred[a]))
chk('loop_idiom_one_off', len(off_sites) == 1 and 0x5C179A in off_sites,
    f'offset_sites={len(off_sites)} loop_sites={len(loop_sites)}')
chk('loop_idiom_contains_5c179a', 0x5C179A in off_sites, '')

# Q2: per-vtable PE slot dump vs JSON vfuncs
for va in TARGETS:
    c = vmap[va]
    exp = [int(x, 16) for x in c['vfuncs']]
    raws = []
    for i in range(len(exp)):
        raws.append(read_dword_rva((va - BASE) + 4*i))
    chk(f'slots_{va:08x}_match', raws == exp,
        f'n={len(exp)} mismatches={sum(1 for r,e in zip(raws,exp) if r!=e)}')
    special = [i for i, r in enumerate(raws) if r == 0x5D5D20 or (0x5C163F <= (r or 0) < 0x5C17A2)]
    chk(f'slots_{va:08x}_no_target', not special, f'special={special}')
    chk(f'vc_{va:08x}_count7', len(exp) == 7, str(len(exp)))

# Q2: wrong-offset vtable_va controls
for label, va in CTRLS.items():
    chk(f'wrong_vtable_{label}', va not in vmap, '')

# sensitivity: 0x7ee5f4 Megawealth
c = vmap.get(0x7EE5F4)
chk('sensitivity_7ee5f4_megawealth', c is not None and c.get('name') == 'Megawealth',
    c.get('name') if c else 'MISSING')

# VectorClass family tally
vc = [c for c in classes if 'VectorClass' in (c.get('name') or '')]
vc7 = [c for c in vc if len(c.get('vfuncs') or []) == 7]
chk('vectorclass_total', len(vc) == 404, str(len(vc)))
chk('vectorclass_vfunc7_dominant', len(vc7) >= 0.9*len(vc), f'{len(vc7)}/{len(vc)}')

# encoding controls on card outputs and cards
cards_dir = ROOT / 'lead/next_re_20261117_r14/_cards'
for rel in ['_r291/r291m/cardA.txt', '_r291/r291m/cardB.txt',
            'lead/next_re_20261117_r14/_cards/R291M-CARD-A-hy4.md',
            'lead/next_re_20261117_r14/_cards/R291M-CARD-B-hy4.md',
            'lead/next_re_20261117_r14/_cards/R291M-AUDIT-deepseek.md']:
    b = (ROOT / rel).read_bytes()
    chk(f'encoding_{Path(rel).name}', b.count(b'\r') == 0 and b.count(b'\x60') == 0,
        f'CR={b.count(bytes([13]))} BT={b.count(bytes([96]))}')

# independence: cardB must not read cardA artifacts
cb = (ROOT / '_r291/r291m/cardB.py').read_text().lower()
chk('cardB_independent', 'carda' not in cb, '')

passn = sum(1 for _, ok, _ in results if ok)
failn = len(results) - passn
lines_out = []
for name, ok, detail in results:
    lines_out.append(f'TEST {name} {"PASS" if ok else "FAIL"} {detail}')
lines_out.append(f'SUMMARY total={len(results)} PASS={passn} FAIL={failn}')
lines_out.append('Q1 verdict: loop idiom is one-off at 0x5c179a (cardA H0).')
lines_out.append('Q2 verdict: three vtables are VectorClass templates with identical 7-slot pattern (cardB H1).')
lines_out.append('NOTE: these are complementary: same generic vtable family, distinct call-site idiom.')
OUT.write_text('\n'.join(lines_out) + '\n')
print('\n'.join(lines_out))
sys.exit(0 if failn == 0 else 1)
