#!/usr/bin/env python3
# R356 lead independent recompute of card A and card B core claims
# One bounded TSV streaming pass + one bounded PE parse only
import hashlib, pathlib, struct, sys

ROOT = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
TSV = ROOT / '_r281_lead/insn.tsv'
PE = ROOT / 'ra2bench/gamemd.exe'
EXPECTED_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECTED_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
RES_A = ROOT / '_r356/cardA/result.txt'
RES_B = ROOT / '_r356/cardB/result.txt'
OUT = ROOT / '_r356/lead/lead_recompute.txt'

checks = []
def chk(name, cond, detail=''):
    checks.append((name, bool(cond), detail))

# hashes (streaming)
def sha(p):
    h = hashlib.sha256()
    with p.open('rb') as f:
        while True:
            b = f.read(1 << 20)
            if not b: break
            h.update(b)
    return h.hexdigest()
tsv_hash = sha(TSV); pe_hash = sha(PE)
chk('tsv_sha256', tsv_hash == EXPECTED_TSV, tsv_hash)
chk('pe_sha256', pe_hash == EXPECTED_PE, pe_hash)

# PE section table
pedata = PE.read_bytes()
peoff = struct.unpack_from('<I', pedata, 0x3c)[0]
assert pedata[peoff:peoff+4] == b'PE\0\0'
coff = peoff + 4
nsec = struct.unpack_from('<H', pedata, coff + 2)[0]
optsz = struct.unpack_from('<H', pedata, coff + 16)[0]
image_base = struct.unpack_from('<I', pedata, coff + 20 + 28)[0]
secs = []
so = coff + 20 + optsz
for i in range(nsec):
    o = so + i*40
    name = pedata[o:o+8].rstrip(b'\0').decode('ascii','replace')
    vs, va, rs, rp = struct.unpack_from('<IIII', pedata, o+8)
    secs.append((name, image_base+va, vs, rp, rs))
chk('image_base', image_base == 0x400000, hex(image_base))
chk('section_count', nsec == 5, str(nsec))
text = next(s for s in secs if s[0] == '.text')
def in_exec(a): return text[1] <= a < text[1] + text[2]
def rawoff(a):
    rva = a - image_base
    for name, sva, vs, rp, rs in secs:
        sec_rva = sva - image_base
        if sec_rva <= rva < sec_rva + max(vs, rs): return rp + (rva - sec_rva)
    return None
def pe4(a):
    o = rawoff(a)
    return struct.unpack_from('<I', pedata, o)[0] if o is not None else None
def pe1(a):
    o = rawoff(a)
    return pedata[o] if o is not None else None

# one bounded TSV streaming pass
ADDRESS = {}          # addr -> (bytes, mnemonic, operands)
CALLS_7CA090 = []
physical = 0
parse_fail = 0
with TSV.open('r', encoding='utf-8', errors='replace') as f:
    for line in f:
        physical += 1
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            parse_fail += 1; continue
        try: a = int(p[0], 16)
        except ValueError:
            parse_fail += 1; continue
        ADDRESS[a] = (p[1], p[2], p[3])
        if p[2] == 'call' and p[3].lower() in ('0x7ca090','7ca090'):
            CALLS_7CA090.append(a)
chk('tsv_physical_lines', physical == 1392706, str(physical))
chk('tsv_parse_failures_zero', parse_fail == 0, str(parse_fail))
chk('call_count_188', len(CALLS_7CA090) == 188, str(len(CALLS_7CA090)))

# parse result A
ra = RES_A.read_text(encoding='utf-8')
ra_lines = ra.splitlines()
chk('A_clean', b'\r' not in RES_A.read_bytes() and b'\x60' not in RES_A.read_bytes())
chk('A_verdict_H2', any(l.strip() == 'VERDICT H2' for l in ra_lines))
def fieldA(k):
    for l in ra_lines:
        p = l.split('\t')
        if p and p[0] == k: return p[1:]
    return []
form_counts = {}
for l in ra_lines:
    p = l.split('\t')
    if p and p[0] == 'argument_form_count':
        form_counts[p[1]] = int(p[2])
chk('A_form_counts', form_counts == {'immediate':4,'register derived':183,'stack derived':1,'other':0}, str(form_counts))
# independent classification from E8 bytes: call rel32 -> target; operand form by bytes of preceding write is delegated to card output,
# but verify all 188 call addresses and their PE/TSV raw bytes agree.
call_rows = []
for l in ra_lines:
    p = l.split('\t')
    if p and p[0] == 'call' and len(p) >= 8:
        try:
            ca = int(p[1],16); ta = int(p[5],16)
        except ValueError:
            continue
        call_rows.append((ca, p[2], ta, p[7]))
chk('A_call_rows_188', len(call_rows) == 188, str(len(call_rows)))
chk('A_call_address_set', set(r[0] for r in call_rows) == set(CALLS_7CA090))
byte_bad = 0
for a, b, t, match in call_rows:
    if t != 0x7ca090: byte_bad += 1
    if ADDRESS.get(a, (None,))[0] != b: byte_bad += 1
    off = rawoff(a)
    if off is None or pedata[off:off+len(b)//2].hex() != b: byte_bad += 1
chk('A_call_bytes_pe_tsv_agree', byte_bad == 0, str(byte_bad))
site_rows = [l.split('\t') for l in ra_lines if l.startswith('site\t')]
reg_sites = [p for p in site_rows if len(p) >= 5 and p[1] == 'register derived']
stack_sites = [p for p in site_rows if len(p) >= 5 and p[1] == 'stack derived']
chk('A_per_site_register_183', len(reg_sites) == 183, str(len(reg_sites)))
chk('A_per_site_stack_1', len(stack_sites) == 1, str(len(stack_sites)))
chk('A_per_site_unique_addresses', len(set(p[4] for p in reg_sites + stack_sites)) == 184)
# verify each recorded write address is a real corpus row with matching bytes/mnemonic
write_bad = 0
none_rows = 0
for p in reg_sites:
    if len(p) < 9: write_bad += 1; continue
    if p[5] == 'none':
        none_rows += 1
        if p[9] != 'none': write_bad += 1
        continue
    wa = int(p[5],16)
    row = ADDRESS.get(wa)
    if row is None or row[0] != p[6] or row[1] != p[7]: write_bad += 1
    if not (wa < int(p[4],16)): write_bad += 1
chk('A_write_rows_corpus_agree', write_bad == 0, f'bad={write_bad} none_rows={none_rows}')
patterns = {}
for p in reg_sites:
    patterns[p[9]] = patterns.get(p[9], 0) + 1
for p in stack_sites:
    patterns[p[10]] = patterns.get(p[10], 0) + 1
chk('A_none_rows_match_patterns', none_rows == patterns.get('none',0), f'{none_rows} vs {patterns.get("none",0)}')
distinct_re = int(fieldA('distinct_pattern_count')[0]) if fieldA('distinct_pattern_count') else -1
top_re = int(fieldA('top_pattern_frequency')[0]) if fieldA('top_pattern_frequency') else -1
chk('A_distinct_pattern_count', distinct_re == len(patterns), f'{distinct_re} vs {len(patterns)}')
chk('A_top_pattern_frequency', top_re == max(patterns.values()), f'{top_re} vs {max(patterns.values())}')
chk('A_top_below_60pct', top_re < 0.60*183, str(top_re))
chk('A_stack_site_address', stack_sites and stack_sites[0][3] == '007da295', str(stack_sites[0][3] if stack_sites else 'none'))

# parse result B
rb = RES_B.read_text(encoding='utf-8')
rb_lines = rb.splitlines()
chk('B_clean', b'\r' not in RES_B.read_bytes() and b'\x60' not in RES_B.read_bytes())
chk('B_verdict_H2', any(l.strip() == 'VERDICT H2' for l in rb_lines))
def fieldB(k):
    for l in rb_lines:
        p = l.split('\t')
        if p and p[0] == k: return p[1:]
    return []
chk('B_hash_lines', fieldB('TSV_HASH_MATCH') == ['PASS'] and fieldB('PE_HASH_MATCH') == ['PASS'])
chk('B_real_target_count', fieldB('REAL_TARGET_COUNT') == ['12'], str(fieldB('REAL_TARGET_COUNT')))
chk('B_distinct_regions', fieldB('DISTINCT_ENCLOSING_REGIONS') == ['1'], str(fieldB('DISTINCT_ENCLOSING_REGIONS')))
chk('B_distinct_signatures', fieldB('DISTINCT_SIGNATURES') == ['2'], str(fieldB('DISTINCT_SIGNATURES')))
chk('B_neither_12', fieldB('TARGETS_WITH_NEITHER') == ['12'], str(fieldB('TARGETS_WITH_NEITHER')))
target_rows = []
for l in rb_lines:
    p = l.split('\t')
    if len(p) >= 14 and p[0].startswith('0x7ca') and p[1].startswith('0x7ca'):
        target_rows.append(p)
chk('B_target_rows_12', len(target_rows) == 12, str(len(target_rows)))
bad = 0
targets = []
for p in target_rows:
    if len(p) < 12: bad += 1; continue
    try:
        t = int(p[0],16); slot = int(p[3],16); val = int(p[5],16)
    except ValueError:
        continue
    targets.append(t)
    if val != t: bad += 1
    if pe4(slot) != val: bad += 1
    if not in_exec(t): bad += 1
    if t not in ADDRESS: bad += 1
    if p[13] not in ('YES','NA'): bad += 1
chk('B_targets_pe_corpus_agree', bad == 0, str(bad))
chk('B_targets_unique', len(set(targets)) == 12, str(len(set(targets))))
expected = {0x7ca12c,0x7ca150,0x7ca19c,0x7ca1a4,0x7ca1ac,0x7ca1b4,0x7ca1bc,0x7ca1cf,0x7ca1f0,0x7ca1fc,0x7ca210,0x7ca194}
chk('B_target_set', set(targets) == expected, str(sorted(set(targets)^expected)))
# verify the 0x7ca1e8 control base values from R355
r355_expected = {0x7ca1e8:0x5e08458b, 0x7ca1f0:0x0788068a, 0x7ca1fc:0x0788068a, 0x7ca210:0x0788068a}
slot_bad = [hex(a) for a,v in r355_expected.items() if pe4(a) != v]
chk('B_control_base_4byte_values', not slot_bad, ','.join(slot_bad))
# verify jmp table base rows exist in corpus
jmp_bases = {'0x7ca1d8','0x7ca0f0','0x7ca1e8','0x7ca16c'}
body_refs = [l.split('\t') for l in rb_lines if l.startswith('BODY_REF\t')]
seen_bases = set()
for p in body_refs:
    if len(p) >= 5:
        for b in jmp_bases:
            if b in p[4]: seen_bases.add(b)
chk('B_four_jmp_bases_present', seen_bases == jmp_bases, ','.join(sorted(jmp_bases ^ seen_bases)))
# independent check: those jmp rows really exist in corpus
found = 0
for a,(b,m,o) in ADDRESS.items():
    if m == 'jmp' and any(x in o for x in ('0x7ca1d8','0x7ca0f0','0x7ca1e8','0x7ca16c')):
        found += 1
chk('B_jmp_rows_in_corpus', found >= 8, str(found))
chk('B_no_runtime_claim', fieldB('NO_RUNTIME_CLAIM') == ['TRUE'])
chk('B_no_branch_taken_claim', fieldB('NO_BRANCH_TAKEN_CLAIM') == ['TRUE'])

passed = sum(1 for _,ok,_ in checks if ok)
lines = ['R356_LEAD_INDEPENDENT_RECOMPUTE', f'TSV_SHA256 {tsv_hash}', f'PE_SHA256 {pe_hash}',
         f'CHECKS {len(checks)} PASS {passed} FAIL {len(checks)-passed}']
for name, ok, detail in checks:
    lines.append(f'{"PASS" if ok else "FAIL"}\t{name}\t{detail}')
lines.append(f'FINAL\t{"ALL_PASS" if passed == len(checks) else "HAS_FAILURE"}')
OUT.parent.mkdir(parents=True, exist_ok=True)
OUT.write_text('\n'.join(lines) + '\n', encoding='utf-8')
print('\n'.join(lines))
sys.exit(0 if passed == len(checks) else 1)
