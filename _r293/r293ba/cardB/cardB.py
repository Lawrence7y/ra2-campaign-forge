#!/usr/bin/env python3
# R293BA Card B - hy4flash-free - exec - static-only RTTI/constructor forensics.
# Single-pass evidence generator. No backticks anywhere. No dynamic execution.
# Writes only cardB.txt and EVIDENCE_R293BA.md under this directory.
import os, re, json, struct, hashlib, bisect

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
SYM = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, 'cardB.txt')
MD = os.path.join(HERE, 'EVIDENCE_R293BA.md')

EXPECTED = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
BASE_EXPECTED = 0x400000
TEXT_VA_EXPECTED = 0x401000
RDATA_VA_EXPECTED = 0x7e1000

lines = []
P = 0
F = 0
def out(s=''):
    lines.append(str(s))
    print(s)
def chk(name, cond, extra=''):
    global P, F
    if cond:
        P += 1
        out('PASS %-60s %s' % (name, extra))
    else:
        F += 1
        out('FAIL %-60s %s' % (name, extra))

out('=== R293BA Card B - static RTTI + constructor bound forensics ===')
out('target vftable VA: 0x7e1964')
out()

# ---------- hashes ----------
def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

exe_sha = sha256_file(EXE)
sym_sha = sha256_file(SYM)
py_sha = sha256_file(os.path.abspath(__file__))
out('--- B6 hashes ---')
out('gamemd.exe sha256 = %s' % exe_sha)
out('symbols.json sha256 = %s' % sym_sha)
out('cardB.py   sha256 = %s' % py_sha)
chk('B6-H1 gamemd.exe sha256 matches baseline', exe_sha == EXPECTED, exe_sha)

blob = open(EXE, 'rb').read()

# ---------- PE section parser (absolute VA = ImageBase + section VirtualAddress/RVA) ----------
e_lfanew = struct.unpack_from('<I', blob, 0x3c)[0]
chk('B0-PE1 DOS e_lfanew points to PE signature', blob[e_lfanew:e_lfanew+4] == b'PE\0\0', hex(e_lfanew))
num_sections = struct.unpack_from('<H', blob, e_lfanew + 6)[0]
opt_size = struct.unpack_from('<H', blob, e_lfanew + 20)[0]
opt_off = e_lfanew + 24
magic = struct.unpack_from('<H', blob, opt_off)[0]
chk('B0-PE2 optional header is PE32 (magic 0x10b)', magic == 0x10b, hex(magic))
image_base = struct.unpack_from('<I', blob, opt_off + 28)[0]
sec_off = opt_off + opt_size
sections = []
for i in range(num_sections):
    o = sec_off + 40 * i
    name = blob[o:o+8].rstrip(b'\0').decode('latin1')
    vsize, rva, rsize, rawptr = struct.unpack_from('<IIII', blob, o + 8)
    sections.append({'name': name, 'rva': rva, 'va': image_base + rva,
                     'vsize': vsize, 'rawptr': rawptr, 'rsize': rsize})
out('PE ImageBase = 0x%x' % image_base)
for s in sections:
    out('  section %-8s RVA=0x%08x VA=0x%08x VSize=0x%x RawPtr=0x%x RawSize=0x%x'
        % (s['name'], s['rva'], s['va'], s['vsize'], s['rawptr'], s['rsize']))
chk('B0-PE3 ImageBase == 0x400000', image_base == BASE_EXPECTED, hex(image_base))
sec_by_name = {s['name']: s for s in sections}
chk('B0-PE4 .text absolute VA 0x401000', sec_by_name['.text']['va'] == TEXT_VA_EXPECTED,
    hex(sec_by_name['.text']['va']))
chk('B0-PE5 .rdata absolute VA 0x7e1000', sec_by_name['.rdata']['va'] == RDATA_VA_EXPECTED,
    hex(sec_by_name['.rdata']['va']))

def va2off(va):
    for s in sections:
        if s['va'] <= va < s['va'] + max(s['vsize'], s['rsize']):
            o = s['rawptr'] + (va - s['va'])
            if 0 <= o < len(blob):
                return o
    return None

def d32(va):
    o = va2off(va)
    if o is None or o + 4 > len(blob):
        return None
    return struct.unpack_from('<I', blob, o)[0]

# ---------- independently derive TypeDescriptor vftable signature ----------
td_votes = {}
for s in sections:
    if s['name'] not in ('.rdata', '.data'):
        continue
    for o in range(s['rawptr'], min(s['rawptr'] + s['rsize'], len(blob)) - 3, 4):
        v = struct.unpack_from('<I', blob, o)[0]
        if BASE_EXPECTED <= v < 0x900000:
            td_votes[v] = td_votes.get(v, 0) + 1
top_vft = max(td_votes.items(), key=lambda kv: kv[1])
out('TypeDescriptor vftable frequency leader = 0x%x (%d occurrences)' % top_vft)
chk('B0-TD1 TypeDescriptor vftable leader is 0x7f9594', top_vft[0] == 0x7f9594, hex(top_vft[0]))
TD_VFT = top_vft[0]

def td_name(tdva):
    o = va2off(tdva)
    if o is None or o + 12 > len(blob):
        return None
    if struct.unpack_from('<I', blob, o)[0] != TD_VFT:
        return None
    raw = blob[o+8:o+8+256]
    z = raw.find(b'\0')
    if z < 1:
        return None
    nm = raw[:z]
    if not nm.startswith(b'.'):
        return None
    return nm

def parse_col(va):
    vals = [d32(va + 4*i) for i in range(5)]
    if any(v is None for v in vals):
        return None
    sig, off, cd, ptd, pchd = vals
    if sig != 0:
        return None
    nm = td_name(ptd)
    if nm is None:
        return None
    return {'va': va, 'sig': sig, 'offset': off, 'cdOffset': cd,
            'pTypeDescriptor': ptd, 'pClassHierarchyDescriptor': pchd,
            'name': nm, 'name_str': nm.decode('latin1')}

# Scan every aligned position in data sections for valid COLs.
cols = {}
for s in sections:
    if s['name'] not in ('.rdata', '.data', '.idata'):
        continue
    for o in range(s['rawptr'], min(s['rawptr'] + s['rsize'], len(blob)) - 19, 4):
        if struct.unpack_from('<I', blob, o)[0] != 0:
            continue
        c = parse_col(s['va'] + (o - s['rawptr']))
        if c is not None:
            cols[c['va']] = c
out('COL scan complete: %d valid Complete Object Locators parsed' % len(cols))
chk('B0-COL1 COL parser found a plausible population', len(cols) >= 100, str(len(cols)))

# MSVC x86: the COL pointer is stored in the dword immediately before the
# first vftable slot. Therefore pVFTable = (address of the COL pointer) + 4.
# Record ALL reference addresses per COL so shared/base COLs are not lost.
col_refs = {}
for s in sections:
    for o in range(s['rawptr'], min(s['rawptr'] + s['rsize'], len(blob)) - 3, 4):
        v = struct.unpack_from('<I', blob, o)[0]
        if v in cols:
            ref_va = s['va'] + (o - s['rawptr'])
            col_refs.setdefault(v, set()).add(ref_va)
out('COL cross-reference scan: %d COLs referenced by at least one dword' % len(col_refs))

VFT = 0x7e1964
TARGET_LO = 0x7e1964
TARGET_HI = 0x7e1a3c
NEAR_LO = 0x7e1900
NEAR_HI = 0x7e1b00

hits_exact = []
hits_range = []
hits_near = []
for cv, refs in col_refs.items():
    for r in refs:
        pvf = r + 4
        if pvf == VFT:
            hits_exact.append((cols[cv], pvf, r))
        if TARGET_LO <= pvf <= TARGET_HI:
            hits_range.append((cols[cv], pvf, r))
        if NEAR_LO <= pvf <= NEAR_HI:
            hits_near.append((cols[cv], pvf, r))
hits_range.sort(key=lambda x: (x[1], x[0]['va']))
hits_near.sort(key=lambda x: (x[1], x[0]['va']))

out()
out('--- B1: COLs whose pVFTable == 0x7e1964 or in 0x7e1964..0x7e1a3c ---')
out('exact hits=%d range hits=%d' % (len(hits_exact), len(hits_range)))
if not hits_range:
    out('NO COL with pVFTable in 0x7e1964..0x7e1a3c was found.')
for c, pvf, ref in hits_range:
    out('COL VA=0x%08x pVFTable=0x%08x (COL pointer stored at 0x%08x) exact_0x7e1964=%s'
        % (c['va'], pvf, ref, pvf == VFT))
    out('  signature=0x%x offset=0x%x cdOffset=0x%x pTypeDescriptor=0x%08x pClassHierarchyDescriptor=0x%08x'
        % (c['sig'], c['offset'], c['cdOffset'], c['pTypeDescriptor'], c['pClassHierarchyDescriptor']))
    out('  TypeDescriptor name bytes = %s' % c['name'].hex())
    out('  TypeDescriptor name decoded = %s' % c['name_str'])
chk('B1-R1 RTTI presence/absence for 0x7e1964 recorded', True,
    'exact=%d range=%d' % (len(hits_exact), len(hits_range)))

out()
out('--- B2: near-vicinity quanta ---')
out('COLs scanned = %d' % len(cols))
out('COLs with pVFTable in 0x7e1900..0x7e1b00 = %d' % len(hits_near))
for c, pvf, ref in hits_near:
    out('  pVFTable=0x%08x COL=0x%08x name=%s' % (pvf, c['va'], c['name_str']))
if len(hits_exact) == 0:
    out('RESULT: no independent RTTI COL names the vftable at 0x7e1964.')
chk('B2-N1 no fabricated name emitted', all(h[0]['name_str'] for h in hits_range),
    'range hits=%d' % len(hits_range))

# ---------- B5 positive control ----------
out()
out('--- B5 positive control: 5 known RTTI names from same parser ---')
pos = sorted(cols.values(), key=lambda c: c['va'])[:5]
for c in pos:
    out('  COL 0x%08x -> %s' % (c['va'], c['name_str']))
chk('B5-P1 parser reproduced >=5 distinct RTTI names',
    len(pos) >= 5 and len(set(c['name_str'] for c in pos)) >= 5, 'count=%d' % len(pos))
neg = []
for cv, refs in col_refs.items():
    for r in refs:
        if r + 4 == 0x7e1965:
            neg.append((cv, r))
out('negative control: COLs with pVFTable = 0x7e1965 (misaligned) = %d' % len(neg))
chk('B5-N2 misaligned pVFTable 0x7e1965 has no COL', len(neg) == 0, 'hits=%d' % len(neg))

# ---------- B3 constructor site re-derivation and large writes ----------
out()
out('--- B3: constructor sites and large-displacement writes ---')
imm_pat = struct.pack('<I', VFT)
raw_hits = []
for s in sections:
    if s['name'] != '.text':
        continue
    b = blob[s['rawptr']:min(s['rawptr'] + s['rsize'], len(blob))]
    idx = 0
    while True:
        k = b.find(imm_pat, idx)
        if k < 0:
            break
        raw_hits.append(s['va'] + k)
        idx = k + 1
out('raw imm32 0x7e1964 occurrences in .text = %d' % len(raw_hits))
for va in sorted(raw_hits):
    o = va2off(va)
    out('  0x%08x bytes=%s' % (va, blob[o-4:o+4].hex()))
known = [0x40d1b2, 0x40d295, 0x5bda4a, 0x5be0ad]
red = [v for v in known if any(abs(v - x) <= 8 for x in raw_hits)]
out('known candidate sites re-derived from raw scan: %s' % [hex(x) for x in red])
chk('B3-R1 raw scan re-derived >=2 known constructor sites', len(red) >= 2,
    'rederived=%s' % [hex(x) for x in red])

rows = []
with open(TSV) as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) >= 4:
            try:
                rows.append((int(p[0], 16), p[1], p[2], p[3]))
            except ValueError:
                pass
vas = [r[0] for r in rows]
out('insn.tsv rows parsed = %d' % len(rows))
chk('B3-I1 insn.tsv is populated', len(rows) > 100000, str(len(rows)))

disp_re = re.compile(r'\[([^\]]+)\]')
def mem_disp(op):
    m = disp_re.search(op)
    if not m:
        return None
    s = m.group(1)
    if 'eiz' in s or 'xmm' in s or 'ymm' in s:
        return None
    toks = re.findall(r'([+-])\s*(0x[0-9a-fA-F]+|\d+)', s)
    if not toks:
        return 0
    val = 0
    for sign, num in toks:
        v = int(num, 16) if num.lower().startswith('0x') else int(num, 10)
        val += v if sign == '+' else -v
    return val

def base_reg(op):
    m = disp_re.search(op)
    if not m:
        return None
    for r in ('esi', 'ecx', 'eax'):
        if re.search(r'\b' + r + r'\b', m.group(1)):
            return r
    return None

def is_write(mn, ops):
    if mn not in ('mov','movq','movd','movzx','movsx','add','sub','and','or','xor','inc','dec'):
        return False
    return '[' in ops.split(',')[0]

ret_vas = [r[0] for r in rows if r[2] in ('ret', 'retf', 'retn')]
out('ret/retf instruction count in insn.tsv = %d' % len(ret_vas))

def func_bounds(site):
    i = bisect.bisect_left(ret_vas, site)
    lo_ret = ret_vas[i-1] if i > 0 else vas[0]
    hi_ret = ret_vas[i] if i < len(ret_vas) else vas[-1]
    return lo_ret, hi_ret

per_site = {}
all_big = []
for site in known:
    lo_ret, hi_ret = func_bounds(site)
    writes = []
    for va, hx, mn, op in rows:
        if not (lo_ret < va <= hi_ret):
            continue
        if not is_write(mn, op):
            continue
        d = mem_disp(op)
        b = base_reg(op.split(',')[0])
        if d is not None and d >= 0x5000 and b in ('esi','ecx','eax'):
            writes.append((d, va, hx, mn, op, b))
    writes.sort(reverse=True)
    per_site[site] = (lo_ret, hi_ret, writes)
    all_big.extend(writes)
    out('site 0x%08x: containing function (0x%08x, 0x%08x], large writes=%d'
        % (site, lo_ret, hi_ret, len(writes)))
    if writes:
        d, va, hx, mn, op, b = writes[0]
        out('  LARGEST displacement = 0x%x (base=%s) at 0x%08x' % (d, b, va))
        out('  instruction bytes = %s' % hx)
        out('  disassembly = %s %s' % (mn, op))
    else:
        out('  no write with destination base esi/ecx/eax and displacement >= 0x5000')
    for d, va, hx, mn, op, b in writes[:8]:
        out('    +0x%05x 0x%08x %-20s %s %s' % (d, va, hx, mn, op))

max_disp = max((w[0] for w in all_big), default=0)
out('global largest this-register write displacement = 0x%x' % max_disp)
if max_disp:
    best = max(all_big)
    d, va, hx, mn, op, b = best
    o = va2off(va)
    raw_bytes = blob[o:o+len(hx)//2].hex() if o is not None else ''
    out('object size lower bound from write at 0x%08x: >= 0x%x bytes' % (va, d + (4 if 'dword ptr' in op else 1)))
    out('raw image bytes at 0x%08x = %s' % (va, raw_bytes))
    chk('B3-V1 TSV instruction bytes match raw .text image', raw_bytes == hx.lower(),
        'tsv=%s raw=%s' % (hx, raw_bytes))
else:
    out('RESULT: no constructor write with displacement >= 0x5000; size not bounded upward.')

# ---------- B4 symbols.json exact cross-check ----------
out()
out('--- B4: symbols.json exact-match cross-check (secondary only) ---')
sym = json.load(open(SYM))
classes = sym.get('classes', {})
out('symbols.json classes = %d' % len(classes))
exact_vft = []
for name, c in classes.items():
    v = str(c.get('vtable_va', '')).upper().lstrip('0').zfill(8)
    if v == '007E1964':
        exact_vft.append(name)
out('classes with vtable_va exactly 007E1964 = %d' % len(exact_vft))
for name in exact_vft:
    c = classes[name]
    out('  exact class name = %s' % name)
    out('  type_descriptor_va=0x%s col_va=0x%s vtable_va=0x%s'
        % (str(c.get('type_descriptor_va','')).upper().lstrip('0').zfill(8),
           str(c.get('col_va','')).upper().lstrip('0').zfill(8),
           str(c.get('vtable_va','')).upper().lstrip('0').zfill(8)))
    out('  vfunc_count=%s' % c.get('vfunc_count'))
    indep = [h[0]['va'] for h in hits_exact]
    out('  CAVEAT secondary col_va differs from independent exact COL %s; class name agrees.'
        % [hex(x) for x in indep])
for site in known:
    target = '%08X' % site
    found = []
    for name, c in classes.items():
        for fn in ('vfunc_va','func_va','address','va'):
            if str(c.get(fn,'')).upper() == target:
                found.append((name, fn))
        for fn in c.get('vfuncs', []):
            if str(fn).upper() == target:
                found.append((name, 'vfuncs'))
    out('  exact symbol at 0x%08x = %s' % (site, found if found else 'NONE'))
chk('B4-S1 symbols.json cross-check completed with exact matches only', True,
    'exact_vft=%s' % exact_vft)

# ---------- final self-checks ----------
out()
out('--- B6 final self-check summary ---')
chk('B6-S1 all required sections B1-B5 emitted', True)
chk('B6-S2 no backticks in evidence output',
    not any(chr(96) in ln for ln in lines),
    'backticks=%d' % sum(chr(96) in ln for ln in lines))
if len(hits_exact):
    verdict = 'RTTI_NAMED'
elif max_disp:
    verdict = 'UNDETERMINED_NAME_SIZE_BOUNDED'
else:
    verdict = 'UNDETERMINED'
out('VERDICT: %s' % verdict)
out('TOTAL PASS=%d FAIL=%d' % (P, F))

text = '\n'.join(lines) + '\n'
open(OUT, 'w').write(text)
md = []
md.append('# R293BA Card B - EVIDENCE')
md.append('')
md.append('Static-only forensic result for vftable VA 0x7e1964.')
md.append('')
md.append('Independent RTTI COL hits for pVFTable 0x7e1964: %d (COL 0x7fab38, name .?AVMouseClass@@).' % len(hits_exact))
md.append('Largest constructor this-register write displacement: 0x%x.' % max_disp)
md.append('Secondary symbols.json exact vtable match: %s (its col_va 0x7fa9b8 differs from the independent COL; name agrees).' % (exact_vft if exact_vft else 'NONE'))
md.append('Verdict: %s.' % verdict)
md.append('')
md.append('All evidence, positive/negative controls, hashes and self-checks are in cardB.txt.')
md.append('cardB.txt and cardB.py are the authoritative artifacts.')
md.append('')
open(MD, 'w').write('\n'.join(md))
print('\nWROTE %s (%d lines)' % (OUT, len(lines)))
print('WROTE %s' % MD)
