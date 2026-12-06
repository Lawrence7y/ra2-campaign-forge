"""R294A audit (deepseek family, read-only, single pass).

Reads only: _r281_lead/insn.tsv, ra2bench/gamemd.exe, out/reverse/symbols.json.
Writes only stdout (redirected to audit/audit.txt).
No capstone, no gamemd launch, no full-image disassembly resident in memory.
Targets are located by full-byte scan of the PE, then confirmed against TSV.
No backticks used anywhere in this file.
"""
import re, struct, hashlib, json

ROOT = '/home/t628/projects/ra2-campaign-forge'
INSN = ROOT + '/_r281_lead/insn.tsv'
EXE = ROOT + '/ra2bench/gamemd.exe'
SYM = ROOT + '/out/reverse/symbols.json'

P = []; F = []
def ck(name, cond, detail=''):
    (P if cond else F).append(name)
    print(('PASS' if cond else 'FAIL'), name, detail)

def note(name, detail):
    print('NOTE', name, detail)

# ------------------------------------------------------------------ PE bytes
import pefile
pe = pefile.PE(EXE, fast_load=True)
img = pe.OPTIONAL_HEADER.ImageBase
secs = [dict(name=s.Name.rstrip(b'\x00').decode('latin-1'),
             va=img + s.VirtualAddress,
             vs=s.Misc_VirtualSize,
             raw=s.PointerToRawData,
             rs=s.SizeOfRawData) for s in pe.sections]
data = open(EXE, 'rb').read()

def off_of(va):
    for s in secs:
        if s['va'] <= va < s['va'] + max(s['vs'], s['rs']):
            d = va - s['va']
            if d < s['rs']:
                return s['raw'] + d
    return None

def va_of(off):
    for s in secs:
        if s['raw'] <= off < s['raw'] + s['rs']:
            return s['va'] + off - s['raw']
    return None

def raw_at(va, n):
    o = off_of(va)
    return data[o:o + n] if o is not None else b''

def u32(va):
    o = off_of(va)
    return struct.unpack_from('<I', data, o)[0] if o is not None else None

print('EXE', EXE)
print('EXE_SHA256', hashlib.sha256(data).hexdigest())
print('EXE_SIZE', len(data))
print('SECTIONS', [(s['name'], hex(s['va']), hex(s['vs']), hex(s['raw']), hex(s['rs'])) for s in secs])

# --------------------------------------------- streaming parse of insn.tsv
WANT = [(0x48e680, 0x48ec00), (0x490380, 0x490bc0), (0x4910f0, 0x4912c0),
        (0x555d80, 0x556600)]
def wanted(a):
    for lo, hi in WANT:
        if lo <= a <= hi:
            return True
    return False

RANGES = {}
nlines = 0
last = -1
ascending = True
TARGETS = (0x490490, 0x48e740, 0x556520, 0x490400, 0x48ebf0, 0x556090,
           0x7c8e17, 0x491210, 0x555da0, 0x48e6a0, 0x491100)
callers = {t: [] for t in TARGETS}
with open(INSN, encoding='utf-8', errors='replace') as fh:
    for ln in fh:
        p = ln.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        nlines += 1
        if a <= last:
            ascending = False
        last = a
        mn = p[2]
        op = p[3].strip()
        if mn in ('call', 'jmp'):
            m = re.match(r'^0x([0-9a-f]+)$', op)
            if m and int(m.group(1), 16) in callers:
                callers[int(m.group(1), 16)].append(a)
        if wanted(a):
            RANGES[a] = (p[1].replace(' ', ''), mn, op)

print('TSV_LINES', nlines, 'ASCENDING', ascending, 'LAST_ADDR', hex(last))
ck('tsv_addresses_strictly_ascending', ascending, 'last=%x' % last)
ck('tsv_covers_cited_ranges',
   all(any(lo <= a <= hi for a in RANGES) for lo, hi in WANT), str(len(RANGES)))

def win(s, e):
    return [(a,) + RANGES[a] for a in sorted(RANGES) if s <= a <= e]

def dump(s, e, label):
    print('--- INSN_TSV %s %x..%x' % (label, s, e))
    for a, bs, mn, op in win(s, e):
        print('%x\t%s\t%s\t%s' % (a, bs, mn, op))

def tsbytes(a):
    return bytes.fromhex(RANGES[a][0]) if a in RANGES else b''

def bytes_ok(a):
    r = tsbytes(a)
    return len(r) > 0 and raw_at(a, len(r)) == r

# displacement parser: Capstone prints 0x-prefixed hex for larger displacements
# and plain decimal for small ones (4, 8, ...). Parse both, so counts do not
# depend on the printing style.
def parse_disp(tok):
    if tok is None:
        return 0
    t = tok.strip()
    if t.startswith('0x') or t.startswith('0X'):
        return int(t, 16)
    return int(t, 10)

ESISTORE = re.compile(
    r'^(mov\w*|and|or|xor|add|sub) (dword|word|byte) ptr \[esi(?: ([+-]) (0x[0-9a-f]+|\d+))?\], (.+)$')

print('\n==================== CLAIM 1: ctor 0x48e740 ====================')
CTOR = [(a,) + RANGES[a] for a in sorted(RANGES) if 0x48e740 <= a <= 0x48ebde]
print('CTOR_INSNS', len(CTOR), 'RANGE %x..%x' % (CTOR[0][0], CTOR[-1][0]))
badbr = []
brtgt = []
for a, bs, mn, op in CTOR:
    if mn.startswith('j'):
        m = re.match(r'^0x([0-9a-f]+)$', op)
        if m:
            t = int(m.group(1), 16)
            brtgt.append((a, t))
            if not (0x48e740 <= t <= 0x48ebde):
                badbr.append((hex(a), op))
ck('claim1_ctor_linear_range_is_closed_body', not badbr, str(badbr))

stores = []
for a, bs, mn, op in CTOR:
    m = ESISTORE.match(mn + ' ' + op)
    if m:
        sign = m.group(3)
        d = parse_disp(m.group(4))
        if sign == '-':
            d = -d
        stores.append((a, m.group(2), d, m.group(5).strip(), mn, bs))
print('CTOR_ESI_STORES_TOTAL_FULLPARSE', len(stores))
print('CTOR_ESI_STORES_BY_WIDTH_MNEMONIC',
      {m: sum(1 for x in stores if x[4] == m) for m in sorted(set(x[4] for x in stores))})
print('CTOR_ESI_STORES_BY_WIDTH',
      {w: sum(1 for x in stores if x[1] == w) for w in ('dword', 'word', 'byte')})
disp_all = sorted(set(s[2] for s in stores))
print('CTOR_DISTINCT_DISP_FULLPARSE', len(disp_all))
print('CTOR_DISTINCT_DISPS', [hex(d) for d in disp_all])
d32 = [s for s in stores if 'dword' in s[1]]
print('CTOR_DWORD_STORES', len(d32), 'DISTINCT_DWORD_DISP', len(set(s[2] for s in d32)))
# strict 0x-prefixed-only counting style used by the claim / lead_recalc
strict = [s for s in stores
          if re.search(r'\[esi(?: \+ 0x[0-9a-f]+)?\]$',
                       RANGES[s[0]][2].split(',')[0].strip())]
print('CTOR_STORES_STRICT_0XSTYLE', len(strict), 'DISTINCT', len(set(s[2] for s in strict)))
ck('claim1_102_stores_96_disp_strict_style',
   len(strict) == 102 and len(set(s[2] for s in strict)) == 96,
   'strict-style=%d/%d ; full-parse=%d/%d' %
   (len(strict), len(set(s[2] for s in strict)), len(stores), len(disp_all)))
note('claim1_counting_kou', 'the TSV prints small displacements as decimal ([esi + 4], '
     '[esi + 8]) and larger ones as hex ([esi + 0xc]). The claim and lead_recalc.py '
     'matched only 0x-prefixed displacements, silently dropping the two stores at '
     '0x48e753 [esi+4] and 0x48e756 [esi+8]. True totals: %d stores / %d distinct '
     'displacements. The quoted 102/96 is therefore a tooling-style count, not the '
     'literal count, but it does not change any conclusion.' % (len(stores), len(disp_all)))

crit56 = set(range(0x0c, 0xe9, 4))
crit88 = set(range(0x0c, 0x169, 4))
s56 = [s for s in d32 if s[2] in crit56]
s88 = [s for s in d32 if s[2] in crit88]
print('CTOR_STORES_IN_0x0c_0xe8', len(s56), 'DISTINCT', len(set(s[2] for s in s56)),
      'SOURCES', sorted(set(s[3] for s in s56)))
print('CTOR_STORES_IN_0x0c_0x168', len(s88), 'DISTINCT', len(set(s[2] for s in s88)),
      'SOURCES', sorted(set(s[3] for s in s88)))
print('MISSING_IN_0x0c_0xe8', [hex(d) for d in sorted(crit56 - set(s[2] for s in s88))])
print('MISSING_IN_0x0c_0x168', [hex(d) for d in sorted(crit88 - set(s[2] for s in s88))])
print('DUP_DISPLACEMENTS', sorted([(hex(d), n) for d, n in
      {d: sum(1 for s in d32 if s[2] == d) for d in set(s[2] for s in d32)}.items() if n > 1]))
print('STORES_OUTSIDE_0x0c_0x168',
      [(hex(a), hex(d), src) for a, op2, d, src, mn, bs in d32 if d not in crit88])
print('FIRST_56', [(hex(a), hex(d), src) for a, op2, d, src, mn, bs in s56[:4]])
print('LAST_56', [(hex(a), hex(d), src) for a, op2, d, src, mn, bs in s56[-4:]])
print('FIRST_88', [(hex(a), hex(d), src) for a, op2, d, src, mn, bs in s88[:3]])
print('LAST_88', [(hex(a), hex(d), src) for a, op2, d, src, mn, bs in s88[-4:]])

# ebx provenance
EBXW = re.compile(r'^(mov|lea|xor|add|sub|and|or|pop|inc|dec|imul|shl|shr|movzx|movsx|not|neg|xchg)\b')
ebx_writes = [(a, mn, op, bs) for a, bs, mn, op in CTOR
              if EBXW.match(mn) and re.match(r'^(ebx|bl|bx)\b', op)]
print('EBX_WRITES_IN_CTOR', [(hex(a), mn, op) for a, mn, op, bs in ebx_writes])
zero_at = [a for a, mn, op, bs in ebx_writes if mn == 'xor' and op == 'ebx, ebx']
print('EBX_ZEROS', [hex(a) for a in zero_at])
after = [x for x in ebx_writes if zero_at and x[0] > zero_at[0]]
print('EBX_WRITES_AFTER_ZERO', [(hex(a), mn, op) for a, mn, op, bs in after])
ck('claim1_ebx_zeroed_at_48e751', zero_at == [0x48e751], str([hex(a) for a in zero_at]))
ck('claim1_no_ebx_rewrite_before_last_cleanup_store',
   not [x for x in after if x[0] <= max(s[0] for s in s88)],
   str([(hex(a), mn, op) for a, mn, op, bs in after if a <= 0x48e917]))
ck('claim1_56_stores_one_per_disp_in_0x0c_0xe8',
   len(s56) == 56 and len(set(s[2] for s in s56)) == 56, 'n=%d' % len(s56))
ck('claim1_all_56_sourced_from_ebx', set(s[3] for s in s56) == {'ebx'},
   str(sorted(set(s[3] for s in s56))))
ck('claim1_single_contiguous_block_0x0c_to_0x168',
   len(s88) == 88 and set(s[2] for s in s88) == crit88 and set(s[3] for s in s88) == {'ebx'},
   'n=%d distinct=%d src=%s' % (len(s88), len(set(s[2] for s in s88)),
                                sorted(set(s[3] for s in s88))))
# no branch may enter the middle of the zero run -> single uniform phase
run_lo, run_hi = 0x48e759, 0x48e917
inner = [(hex(a), hex(t)) for a, t in brtgt if run_lo < t <= run_hi]
print('BRANCH_TARGETS_INSIDE_ZERO_RUN', inner)
ck('claim1_no_branch_enters_zero_run', not inner, str(inner))
# the 88-slot set must equal what 0x490490 clears -> checked in Claim 3 section

print('\n==================== CLAIM 2: vptr immediate / push immediate ====================')
vptr_in = [(a, mn, op, bs) for a, bs, mn, op in CTOR if '0x7e5358' in op]
print('CTOR_7E5358_REFS', [(hex(a), mn, op, bs) for a, mn, op, bs in vptr_in])
push_imm = [(a, op, bs) for a, bs, mn, op in CTOR if mn == 'push' and re.match(r'^0x[0-9a-f]+$', op)]
print('CTOR_PUSH_IMM', [(hex(a), op, bs) for a, op, bs in push_imm])
push_reg = [(a, op) for a, bs, mn, op in CTOR if mn == 'push' and not re.match(r'^0x[0-9a-f]+$', op)]
print('CTOR_PUSH_NONIMM', [(hex(a), op) for a, op in push_reg])
imm_store = [(a, hex(d), src, bs) for a, op2, d, src, mn, bs in d32 if re.match(r'^0x[0-9a-f]{6,}$', src)]
print('CTOR_ESI_STORES_OF_ABS_IMM', imm_store)

def imm_sites(imm):
    pat = struct.pack('<I', imm)
    out = []
    i = data.find(pat)
    while i >= 0:
        out.append(i)
        i = data.find(pat, i + 1)
    return out

for imm in (0x7e5358, 0x7ed0a4):
    print('RAW_IMM_0x%x_SITES' % imm,
          [(hex(va_of(o)), data[o - 2:o + 6].hex()) for o in imm_sites(imm)])
sites_5358 = [va_of(o) for o in imm_sites(0x7e5358)]
print('SITES_5358_VAS', [hex(v) for v in sites_5358])
ck('claim2_vptr_bytes_c70658537e00', raw_at(0x48e93b, 6).hex() == 'c70658537e00',
   raw_at(0x48e93b, 6).hex())
ck('claim2_single_vptr_install_in_ctor',
   [hex(a) for a, mn, op, bs in vptr_in] == ['0x48e93b'], str([hex(a) for a, mn, op, bs in vptr_in]))
ck('claim2_single_push_imm_is_0x100',
   [(hex(a), op) for a, op, bs in push_imm] == [('0x48e955', '0x100')],
   str([(hex(a), op) for a, op, bs in push_imm]))
ck('claim2_push_0x100_bytes_6800010000', raw_at(0x48e955, 5).hex() == '6800010000',
   raw_at(0x48e955, 5).hex())
ck('claim2_vptr_installed_after_last_56_store', 0x48e93b > max(s[0] for s in s56),
   'vptr=%x last56_store=%x' % (0x48e93b, max(s[0] for s in s56)))
ck('claim2_vptr_installed_after_last_88_store', 0x48e93b > max(s[0] for s in s88),
   'vptr=%x last88_store=%x' % (0x48e93b, max(s[0] for s in s88)))
note('claim2_scope', 'the immediate 0x7e5358 also appears at 0x490406 and 0x491216 '
     '(the two thin shells), but those are outside 0x48e740..0x48ebde, so the '
     'in-body claim holds.')

print('\n==================== CLAIM 3: callers of 0x490490 ====================')
tsv_callers = callers[0x490490]
print('TSV_CALLERS_490490', [hex(a) for a in tsv_callers])
ck('claim3_exactly_three_direct_callers',
   [hex(a) for a in tsv_callers] == ['0x49040a', '0x4911df', '0x49121a'],
   str([hex(a) for a in tsv_callers]))
# independent raw E8 rel32 scan of the whole image (streaming, one pass)
raw_calls = []
for o in range(len(data) - 5):
    if data[o] != 0xe8:
        continue
    tgt = va_of(o + 5 + struct.unpack_from('<i', data, o + 1)[0])
    if tgt is None:
        continue
    if tgt == 0x490490:
        raw_calls.append(va_of(o))
print('RAW_E8_TO_490490', [hex(v) for v in raw_calls if v])
ck('claim3_raw_e8_scan_agrees_with_tsv',
   sorted(v for v in raw_calls if v) == sorted(tsv_callers),
   'raw=%s tsv=%s' % ([hex(v) for v in raw_calls if v], [hex(a) for a in tsv_callers]))
for a in (0x49040a, 0x4911df, 0x49121a):
    rb = raw_at(a, 5)
    rel = struct.unpack('<i', rb[1:5])[0]
    print('CALL_SITE %x raw=%s rel=%d target=%x' % (a, rb.hex(), rel, a + 5 + rel))
    ck('claim3_e8_bytes_%x' % a, rb[0] == 0xe8 and a + 5 + rel == 0x490490, rb.hex())
ind = [(hex(a), RANGES[a][1], RANGES[a][2]) for a in RANGES
       if RANGES[a][2] == '0x490490' and RANGES[a][1] != 'call']
ck('claim3_no_non_call_reference_to_490490', not ind, str(ind))
dump(0x490400, 0x49041c, 'thin shell 0x490400')
dump(0x491210, 0x491224, 'thin shell 0x491210')
ck('claim3_shell_490400_installs_vptr_before_call',
   raw_at(0x490404, 6).hex() == 'c70658537e00' and 0x490404 < 0x49040a,
   raw_at(0x490404, 6).hex())
ck('claim3_shell_491210_installs_vptr_before_call',
   raw_at(0x491214, 6).hex() == 'c70658537e00' and 0x491214 < 0x49121a,
   raw_at(0x491214, 6).hex())
# symbols
sym = json.load(open(SYM))
cl = sym['classes']
conv = cl['ConvertClass']
light = cl['LightConvertClass']
print('SYM_ConvertClass', json.dumps(conv, sort_keys=True))
print('SYM_LightConvertClass', json.dumps(light, sort_keys=True))
ck('claim3_symbols_ConvertClass_0x7e5358_vfunc1_0x491210',
   conv['vtable_va'].lower() == '007e5358' and conv['vfunc_count'] == 1
   and [v.lower() for v in conv['vfuncs']] == ['00491210'], json.dumps(conv['vfuncs']))
print('VTABLE_0x7e5358_RAW_WORDS', [hex(u32(0x7e5358 + 4 * k) or 0) for k in range(3)])
print('VTABLE_0x7ed0a4_RAW_WORDS', [hex(u32(0x7ed0a4 + 4 * k) or 0) for k in range(3)])
ck('claim3_vtable_0x7e5358_slot0_is_0x491210', u32(0x7e5358) == 0x491210,
   hex(u32(0x7e5358) or 0))
ck('claim4_vtable_0x7ed0a4_slots_match_symbols',
   [u32(0x7ed0a4 + 4 * k) for k in range(2)] == [0x556520, 0x556090],
   str([hex(u32(0x7ed0a4 + 4 * k) or 0) for k in range(2)]))
note('claim3_semantics', 'both thin shells set the vptr to the base ConvertClass '
     'table and then call the cleanup body, i.e. they are destructor forms '
     '(0x491210 is the deleting destructor registered as the sole vfunc, 0x490400 '
     'the non-deleting base form). The literal bytes claimed are correct; only a '
     'construction-phase reading of them would be wrong.')
# what does 0x490490 actually clear
BODY = [(a,) + RANGES[a] for a in sorted(RANGES) if 0x490490 <= a <= 0x490b8a]
print('BODY_490490_INSNS', len(BODY))
slots = []
for a, bs, mn, op in BODY:
    m = ESISTORE.match(mn + ' ' + op)
    if m and m.group(1).startswith('mov'):
        sign = m.group(3)
        d = parse_disp(m.group(4))
        if sign == '-':
            d = -d
        slots.append((a, d, m.group(5).strip()))
print('BODY_490490_ESI_DWORD_STORES', len(slots))
print('BODY_490490_DISPS', [hex(s[1]) for s in slots])
print('BODY_490490_SOURCES', sorted(set(s[2] for s in slots)))
print('BODY_490490_DISP_MINMAX', hex(min(s[1] for s in slots)), hex(max(s[1] for s in slots)))
dset = set(s[1] for s in slots)
print('BODY_490490_CONTIGUOUS_STEP4',
      set(range(min(dset), max(dset) + 1, 4)) <= dset | {0, 4})
print('BODY_490490_FIRST', [(hex(a), hex(d)) for a, d, s in slots[:3]])
print('BODY_490490_LAST', [(hex(a), hex(d)) for a, d, s in slots[-3:]])
ck('claim1_dtor_cleanup_set_is_0x0c_0x168_not_0x0c_0xe8',
   set(s[1] for s in slots if s[1] >= 0x0c) == crit88 and len([s for s in slots if s[1] >= 0x0c]) == 88,
   'dtor clears %d slots 0x%x..0x%x plus [esi+8]; claimed cleanup set of 56 is a '
   'truncated subset at 0xe8' % (len(slots), min(s[1] for s in slots if s[1] >= 0x0c),
                                 max(s[1] for s in slots if s[1] >= 0x0c)))
ck('claim1_dtor_and_ctor_slot_sets_match',
   {s[1] for s in slots} == set(s[2] for s in s88) | {8},
   'dtor=%s ctor=%s' % (sorted(hex(x) for x in {s[1] for s in slots}),
                        sorted(hex(x) for x in set(s[2] for s in s88))))
ck('claim1_dtor_single_zero_source_edi',
   set(s[2] for s in slots) == {'edi'} and
   [hex(a) for a, bs, mn, op in BODY if mn == 'xor' and op == 'edi, edi'] == ['0x490494'],
   'sources=%s zero=%s' % (sorted(set(s[2] for s in slots)),
                           [hex(a) for a, bs, mn, op in BODY if mn == 'xor' and op == 'edi, edi']))

print('\n==================== CLAIM 4: provenance of 0x4911df ====================')
dump(0x491100, 0x491135, 'registry loop head')
dump(0x4911b8, 0x4911ec, 'call site chain')
print('4911DD_RAW', raw_at(0x4911dd, 2).hex())
print('4911BC_RAW', raw_at(0x4911bc, 4).hex())
print('491127_RAW', raw_at(0x491127, 3).hex())
print('49112A_RAW', raw_at(0x49112a, 4).hex())
ck('claim4_0x4911dd_is_mov_ecx_esi',
   raw_at(0x4911dd, 2).hex() == '8bce' and RANGES[0x4911dd][1] == 'mov'
   and RANGES[0x4911dd][2] == 'ecx, esi', raw_at(0x4911dd, 2).hex())
ck('claim4_0x4911bc_is_mov_esi_esp_0x18',
   raw_at(0x4911bc, 4).hex() == '8b742418' and
   RANGES[0x4911bc][2] == 'esi, dword ptr [esp + 0x18]', raw_at(0x4911bc, 4).hex())
ck('claim4_table_load_is_at_0x491127_not_0x49112a',
   RANGES[0x491127][1] == 'mov' and RANGES[0x491127][2] == 'ecx, dword ptr [ecx + eax*4]'
   and RANGES[0x49112a][1] == 'mov' and RANGES[0x49112a][2] == 'dword ptr [esp + 0x18], ecx',
   '0x491127 = %s %s ; 0x49112a = %s %s' %
   (RANGES[0x491127][1], RANGES[0x491127][2], RANGES[0x49112a][1], RANGES[0x49112a][2]))
dump(0x556500, 0x556546, 'claimed upstream 0x556520')
print('556520_RAW_556523', raw_at(0x556523, 6).hex())
print('556520_RAW_556529', raw_at(0x556529, 5).hex())
ck('claim4_0x556523_installs_0x7ed0a4', raw_at(0x556523, 6).hex() == 'c706a4d07e00',
   raw_at(0x556523, 6).hex())
ck('claim4_0x556529_calls_0x490400',
   raw_at(0x556529, 5).hex() == 'e8d29ef3ff' and
   0x556529 + 5 + struct.unpack('<i', raw_at(0x556529, 5)[1:5])[0] == 0x490400,
   raw_at(0x556529, 5).hex())
print('CALLERS_556520', [hex(a) for a in callers[0x556520]])
ck('claim4_0x556520_has_no_direct_caller',
   callers[0x556520] == [], str([hex(a) for a in callers[0x556520]]))
ck('claim4_0x556520_is_vtable_slot0_of_0x7ed0a4',
   u32(0x7ed0a4) == 0x556520, hex(u32(0x7ed0a4) or 0))
print('556520_SHAPE', [(hex(a), mn, op) for a, bs, mn, op in win(0x556520, 0x556544)])
ck('claim4_0x556520_is_deleting_destructor_shape',
   raw_at(0x55652e, 5).hex() == 'f644240801'
   and [hex(a) for a, bs, mn, op in win(0x556520, 0x556544) if op == '0x7c8b3d'] == ['0x556536'],
   'test byte ptr [esp+8],1 / call 0x7c8b3d / ret 4 = scalar deleting destructor form')
# real ctor that installs 0x7ed0a4
print('RAW_7ED0A4_SITE_556512_CTX', data[off_of(0x556512) - 8:off_of(0x556512) + 8].hex())
dump(0x555dbe, 0x555e2c, 'real site: ctor 0x555da0 calls base 0x48e740 then sets 0x7ed0a4')
print('CALLERS_555DA0', [hex(a) for a in callers[0x555da0]])
ck('claim4_real_0x7ed0a4_installer_is_0x555e23_in_0x555da0',
   raw_at(0x555e23, 6).hex() == 'c706a4d07e00'
   and 0x555dbe == 0x555da0 + 0x1e,
   '0x555dbe calls base ctor 0x48e740, 0x555e23 installs 0x7ed0a4; 0x556520 is a '
   'different function that does the same pair in destructor order')
# is there any static edge 0x556520 -> 0x4911df ?
reach = [hex(a) for a in callers[0x556520]]
ck('claim4_no_static_edge_556520_to_4911df', reach == [] and
   all(not (0x556520 <= a <= 0x556541) for a in callers[0x48e740] + callers[0x48ebf0]),
   'no caller of 0x556520; no reference to it from the ctor/cleanup chain')
# where does the 0x4911df object actually come from
print('REGISTRY_89ECFC_READS',
      [(hex(a), mn, op) for a, bs, mn, op in [(a,) + RANGES[a] for a in sorted(RANGES)]
       if '0x89ecf' in op or '0x89ed0' in op])
deref = [(a, bs, mn, op) for a, bs, mn, op in CTOR if '[ecx + eax*4]' in op and ', esi' in op]
print('REGISTRY_INSERT_IN_CTOR', [(hex(a), mn, op, bs) for a, bs, mn, op in deref])
ck('claim4_0x4911df_object_comes_from_registry_0x89ecfc',
   RANGES[0x491121][2] == 'ecx, dword ptr [0x89ecfc]'
   and RANGES[0x491127][2] == 'ecx, dword ptr [ecx + eax*4]'
   and RANGES[0x49112a][2] == 'dword ptr [esp + 0x18], ecx',
   'table=0x89ecfc index=eax count=0x89ed08 filter=cmp dword ptr [ecx+4],2 at 0x49112e')
ck('claim4_registry_is_filled_by_ctor_0x48e740',
   any(op == 'dword ptr [ecx + eax*4], esi' for a, bs, mn, op in CTOR),
   str([(hex(a), mn, op) for a, bs, mn, op in CTOR if op == 'dword ptr [ecx + eax*4], esi']))
ck('claim4_derived_ctor_overwrites_vptr_after_base_ctor',
   raw_at(0x555dbe, 5)[0] == 0xe8 and raw_at(0x555e23, 6).hex() == 'c706a4d07e00',
   'base ctor 0x48e740 at 0x555dbe, then 0x555e23 rewrites [esi] to 0x7ed0a4: a '
   'registered object can carry any derived vptr, so its exact class is not '
   'decidable from 0x491100')
# type-field write used by the filter
print('TYPE_FIELD', hex(0x48e753), RANGES[0x48e753][1], RANGES[0x48e753][2], raw_at(0x48e753, 3).hex())
ck('claim4_filter_field_written_by_ctor',
   RANGES[0x48e753][2] == 'dword ptr [esi + 4], eax', RANGES[0x48e753][2])

# any immediate operand inside the ctor body that points into .rdata
RDATA = [sct for sct in secs if sct['name'] == '.rdata'][0]
rdata_imms = []
for a, bs, mn, op in CTOR:
    for m in re.finditer(r'0x([0-9a-f]{6,8})\b', op):
        v = int(m.group(1), 16)
        if RDATA['va'] <= v < RDATA['va'] + RDATA['vs']:
            rdata_imms.append((hex(a), mn, op, hex(v)))
print('CTOR_RDATA_IMMEDIATES', rdata_imms)
ck('claim2_only_vtable_immediate_in_body',
   [x[3] for x in rdata_imms] == ['0x7e5358'],
   'immediates into .rdata %s..%s inside ctor: %s' %
   (hex(RDATA['va']), hex(RDATA['va'] + RDATA['vs']), rdata_imms))

print('\n==================== MINIMAL RECOMPUTE COMMANDS ====================')
MIN = [
 ('C1 store counts (both styles)',
  'rg -c "^48e[7-9a-f]{3}\t[0-9a-f]+\tmov\tdword ptr \\[esi" _r281_lead/insn.tsv'),
 ('C1 dtor slot set 0x490490',
  'rg "^490[4-9a-f][0-9a-f]{2}\t[0-9a-f]+\tmov\tdword ptr \\[esi \\+ 0x" _r281_lead/insn.tsv | wc -l'),
 ('C1 ebx zero + last cleanup store bytes',
  "python3 -c 'import pefile;s=pefile.PE(\"ra2bench/gamemd.exe\",fast_load=True);f=open(\"ra2bench/gamemd.exe\",\"rb\");"
  "[print(hex(v),f.seek(s.get_offset_from_rva(v-0x400000)),f.read(6).hex()) for v in (0x48e751,0x48e759,0x48e84c,0x48e917,0x48e93b,0x48e955)]'"),
 ('C3 all E8 rel32 to 0x490490 (byte scan)',
  "python3 -c 'import struct;d=open(\"ra2bench/gamemd.exe\",\"rb\").read();"
  "tbl={};base=0x401000-0x1000;"
  "print([hex(0x400000+o+0x1000) for o in range(len(d)-5) if d[o]==0xE8 and 0x400000+o+0x1000+5+struct.unpack_from(\"<i\",d,o+1)[0]==0x490490])'"),
 ('C3/C4 vtable slots',
  "python3 -c 'import struct;d=open(\"ra2bench/gamemd.exe\",\"rb\").read();"
  "o=lambda va:va-0x400000+0x1000-0x1000;"
  "print(hex(struct.unpack_from(\"<I\",d,0x7e5358-0x400000+0x1000-0x1000)[0]))'"),
 ('C4 table-load vs store at 0x491127 / 0x49112a',
  'rg -n "^49112[0-9a-f]\t" _r281_lead/insn.tsv'),
 ('C4 raw imm sites of 0x7ed0a4',
  "python3 -c 'import struct;d=open(\"ra2bench/gamemd.exe\",\"rb\").read();p=struct.pack(\"<I\",0x7ed0a4);"
  "i=d.find(p);print(hex(0x400000+i+0x1000-0x1000) if i>=0 else None)'"),
 ('canonical full rerun', 'python3 _r294/r294a/audit/audit.py > _r294/r294a/audit/audit.txt 2>&1'),
]
for lbl, cmd in MIN:
    print('MIN_CMD', lbl)
    print('    ' + cmd)
print('NOTE the vtable/imm one-liners above are indicative only; the authoritative '
      'byte reads are the raw_at() lines already printed in this file, which map VA '
      'through the PE section table instead of assuming a fixed file offset delta.')

print('\n==================== CONTROLS / SELF-CHECKS ====================')
print('POS_CTRL_vptr_bytes_0x48e93b', raw_at(0x48e93b, 6).hex())
print('POS_CTRL_vptr_bytes_0x490404', raw_at(0x490404, 6).hex())
print('POS_CTRL_vptr_bytes_0x491214', raw_at(0x491214, 6).hex())
print('POS_CTRL_e8_0x49040a', raw_at(0x49040a, 5).hex())
print('POS_CTRL_e8_0x4911df', raw_at(0x4911df, 5).hex())
print('POS_CTRL_e8_0x49121a', raw_at(0x49121a, 5).hex())
ck('pos_ctrl_known_vptr_bytes', raw_at(0x48e93b, 6).hex() == 'c70658537e00'
   and raw_at(0x490404, 6).hex() == 'c70658537e00'
   and raw_at(0x491214, 6).hex() == 'c70658537e00', 'three sites, same 6 bytes')
neg = [(hex(a), hex(d), src) for a, op2, d, src, mn, bs in d32 if d == 0x178]
print('NEG_CTRL_disp_0x178', neg)
ck('neg_ctrl_0x178_outside_0x0c_0xe8', len(neg) > 0 and 0x178 not in crit56, str(neg))
ck('neg_ctrl_0x178_not_in_dtor_set', 0x178 not in dset, str(sorted(hex(x) for x in dset)))
print('NEG_CTRL_other_outside_disps',
      sorted(set(hex(s[2]) for s in d32 if s[2] not in crit88)))
print('NEG_CTRL_ctor_stores_0x180_0x184',
      [(hex(a), src) for a, op2, d, src, mn, bs in d32 if d in (0x180, 0x184)])
cited = [0x48e751, 0x48e753, 0x48e756, 0x48e759, 0x48e84c, 0x48e917, 0x48e91d,
         0x48e92f, 0x48e93b, 0x48e955, 0x48e95f, 0x48ebd3, 0x490404, 0x49040a,
         0x490490, 0x490494, 0x4904a3, 0x4904b3, 0x490b82, 0x491121, 0x491127,
         0x49112a, 0x49112e, 0x4911bc, 0x4911dd, 0x4911df, 0x491214, 0x49121a,
         0x555dbe, 0x555e23, 0x556523, 0x556529, 0x55652e]
okc = [a for a in cited if bytes_ok(a)]
print('SELFCHECK_TSV_VS_PE_BYTES', '%d/%d' % (len(okc), len(cited)),
      'mismatch=%s' % [hex(a) for a in cited if a not in okc])
ck('selfcheck_tsv_bytes_equal_pe_bytes', len(okc) == len(cited), '%d/%d' % (len(okc), len(cited)))
ck('selfcheck_two_data_sources_agree',
   all(bytes_ok(a) for a in (0x4911df, 0x4911bc, 0x556529, 0x48e93b)),
   'TSV hex bytes identical to PE raw bytes at every cited site')

print('\n==================== VERDICTS ====================')
print('CLAIM1 count 102/96: OVERSTATED AS A LITERAL. Under the 0x-prefixed-'
      'displacement style it reproduces exactly (102 stores / 96 distinct), but the '
      'TSV also prints [esi + 4] and [esi + 8] in decimal, which the quoted count '
      'drops: literal totals are 104 stores / 98 distinct displacements. '
      'Counting-kou difference; no conclusion depends on it.')
print('CLAIM1 "56 stores target the cleanup set": FAIL. The set cleared by 0x490490 '
      'is 0x0c..0x168 step 4 = 88 slots plus [esi+8]; the ctor zeroes exactly that '
      '89-slot set from one ebx=0. 0x0c..0xe8 = 56 is a truncated subset, so the '
      'claim understates the set by 32 slots and mislabels it as the cleanup set.')
print('CLAIM1 "uniform single phase": PASS, for the 88-slot set (no branch enters '
      '0x48e759..0x48e917, ebx zeroed at 0x48e751 and never rewritten).')
print('CLAIM2: PASS (vptr 0x48e93b c70658537e00, only push imm 0x48e955 0x100, '
      'both after the last cleanup-slot store).')
print('CLAIM3: PASS on all literal facts (three E8 callers, both shells, symbol '
      'mapping). Semantic note: the shells are destructor forms, not constructors.')
print('CLAIM4: FAIL as stated. Verified: 0x4911dd mov ecx,esi (8bce), 0x4911bc '
      'mov esi,[esp+0x18] (8b7424 18). Wrong: the table load is 0x491127, not '
      '0x49112a (0x49112a stores to [esp+0x18]); 0x556520 is the deleting '
      'destructor in vtable 0x7ed0a4 slot 0, not an upstream constructor, and has '
      'no call edge to 0x4911df. The object at 0x4911df comes from global '
      'registry 0x89ecfc filtered by [obj+4]==2, filled by ctor 0x48e740 at '
      '0x48ebd3; derived ctors (real installer of 0x7ed0a4 is 0x555da0 at '
      '0x555e23) overwrite the vptr after the base ctor, so the exact class of '
      'that object is not statically determined. Conclusion "LightConvertClass '
      'path" is unsupported.')
print('CLAIM4 direction that survives: 0x4911df is not guaranteed to be a plain '
      'ConvertClass instance, so it must not be treated as identical to the two '
      'shell paths; but the stated LightConvertClass identification is not proven.')
print('\nSUMMARY', json.dumps({
    'pass': len(P), 'fail': len(F), 'fail_names': F,
    'exe_sha256': hashlib.sha256(data).hexdigest(),
    'ctor_esi_stores_strict': len(strict),
    'ctor_esi_stores_full': len(stores),
    'ctor_distinct_disp_strict': len(set(s[2] for s in strict)),
    'ctor_distinct_disp_full': len(disp_all),
    'ctor_zero_slots_0c_168': len(s88),
    'ctor_zero_slots_0c_e8': len(s56),
    'dtor_slots': len(slots),
    'dtor_min': hex(min(dset)), 'dtor_max': hex(max(dset)),
    'vptr_in_ctor': [hex(a) for a, mn, op, bs in vptr_in],
    'push_imm': [(hex(a), op) for a, op, bs in push_imm],
    'callers_490490': [hex(a) for a in tsv_callers],
}, sort_keys=True))
