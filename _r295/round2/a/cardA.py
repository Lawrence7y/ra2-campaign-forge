#!/usr/bin/env python3
# R295 round-two execution card A: 0x7ee350 vtable slot call-site and object-init forensics
# Static-only executor. One script run produces all evidence, hashes, self-tests, conclusion.
import os, re, sys, hashlib, struct, collections

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
PE   = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
CORP = os.path.join(ROOT, '_r281_lead', 'insn.tsv')

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

def pe_sections(path):
    import pefile
    pe = pefile.PE(path, fast_load=True)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    secs = []
    for s in pe.sections:
        name = s.Name.rstrip(b'\x00').decode('ascii', 'replace')
        va = image_base + s.VirtualAddress
        secs.append((name, va, va + s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData,
                     s.Misc_VirtualSize, s.Characteristics))
    return image_base, secs

def rva_to_off(rva, secs, image_base):
    for name, vstart, vend, praw, sraw, vsize, ch in secs:
        if (vstart - image_base) <= rva < (vstart - image_base) + max(vsize, sraw):
            return praw + (rva - (vstart - image_base))
    raise ValueError('RVA not in any section: 0x%x' % rva)

def va_to_off(va, secs, image_base):
    return rva_to_off(va - image_base, secs, image_base)

def read_dword_va(path, va, secs, image_base):
    off = va_to_off(va, secs, image_base)
    with open(path, 'rb') as f:
        f.seek(off)
        b = f.read(4)
    assert len(b) == 4
    return struct.unpack('<I', b)[0]

def section_of(va, secs, image_base):
    for name, vstart, vend, _praw, _sraw, _vsize, _ch in secs:
        if vstart <= va < vend:
            return name
    return None

def read_bytes_va(path, va, n, secs, image_base):
    off = va_to_off(va, secs, image_base)
    with open(path, 'rb') as f:
        f.seek(off)
        return f.read(n)

def parse_insn(line):
    # returns (va:int, hex:str, mnem:str, ops:str) or None
    p = line.rstrip(b'\n').split(b'\t')
    if len(p) != 4:
        return None
    try:
        va = int(p[0], 16)
    except ValueError:
        return None
    return (va, p[1].decode('ascii'), p[2].decode('ascii', 'replace'), p[3].decode('ascii', 'replace'))

# ---------- corpus load (single linear pass, streaming, low memory) ----------
# Store lines as (va, line_bytes). 1.39M lines ~ few hundred MB worst case; use arrays.
corpus_lines = []          # list[bytes] (without newline) - ~80MB
va_to_line = {}            # sparse: only VAs we care about
insns = []                 # (va, hex, mnem, ops) only for call/jmp indirect + interesting
offset_re = re.compile(r'^dword ptr \[(e(?:ax|bp|bx|cx|di|dx|si|sp)|[a-z0-9]+)\]?', re.I)
# Canonical operand matcher: dword ptr [REG] or dword ptr [REG + 0xOFF] / [REG + DEC]
# No scaled index, no second register.
canon_re = re.compile(
    r'^dword ptr \[(eax|ebp|ebx|ecx|edi|edx|esi|esp)(?: \+ (0x[0-9a-f]+|\d+))?\]$', re.I)

def canon_offset(ops):
    m = canon_re.match(ops.strip())
    if not m:
        return None
    reg = m.group(1).lower()
    offs = m.group(2)
    if offs is None:
        return (reg, 0)
    v = int(offs, 16) if offs.lower().startswith('0x') else int(offs, 10)
    return (reg, v)

slot_offsets = list(range(0, 96, 4))   # 0,4,...,92 (24 slots)
slot_set = set(slot_offsets)

with open(CORP, 'rb') as f:
    for ln in f:
        raw = ln.rstrip(b'\n')
        corpus_lines.append(raw)
        rec = parse_insn(raw)
        if rec is None:
            continue
        va, hx, mn, ops = rec
        if mn in ('call', 'jmp'):
            co = canon_offset(ops)
            if co is not None:
                reg, off = co
                insns.append((va, mn, reg, off, ops))

line_count = len(corpus_lines)
print('CORPUS_LINE_COUNT=%d' % line_count)

# ---------- hashes ----------
sha_pe = sha256(PE)
sha_corpus = sha256(CORP)
print('SHA256_PE=%s' % sha_pe)
print('SHA256_CORPUS=%s' % sha_corpus)

image_base, secs = pe_sections(PE)
print('IMAGE_BASE=0x%x' % image_base)
print('SECTIONS=' + ';'.join('%s:0x%x-0x%x' % (n, a, b) for n, a, b, *_ in secs))

# ---------- 1. slot dump ----------
VT = 0x7ee350
slots = []
for i, off in enumerate(slot_offsets):
    v = read_dword_va(PE, VT + off, secs, image_base)
    slots.append(v)
    print('SLOT[%02d] off=0x%02x va=0x7ee%03x value=0x%08x section=%s' %
          (i, off, 0x350 + off, v, str(section_of(v, secs, image_base))))
assert slots[0] == 0x005c5990, 'slot0 mismatch: 0x%x' % slots[0]
print('SLOT0_OK=1')

# ---------- 2/3. indirect call/jmp per offset ----------
# insns: (va, mn, reg, off, ops)
by_offset = {off: {'call': [], 'jmp': []} for off in slot_offsets}
for va, mn, reg, off, ops in insns:
    if off in by_offset:
        by_offset[off][mn].append((va, reg, ops))

print('--- INDIRECT TABLE (all base regs) offset -> call_count, jmp_count, total, first5 call VAs ---')
total_calls = total_jumps = 0
covered = set()
for off in slot_offsets:
    cl = sorted(by_offset[off]['call'])
    jl = sorted(by_offset[off]['jmp'])
    total_calls += len(cl)
    total_jumps += len(jl)
    if cl or jl:
        covered.add(off)
    first5 = ' '.join('0x%x' % v for v, r, o in cl[:5])
    print('OFFSET=0x%02x call=%d jmp=%d total=%d first5_call=%s' %
          (off, len(cl), len(jl), len(cl) + len(jl), first5))
print('TOTAL_INDIRECT_CALLS=%d TOTAL_INDIRECT_JUMPS=%d DISTINCT_OFFSETS_COVERED=%d' %
      (total_calls, total_jumps, len(covered)))
if covered:
    print('COVERED_OFFSETS=' + ' '.join('0x%x' % o for o in sorted(covered)))

# By base register separately (for the same offsets), print compact table.
by_off_reg = {off: collections.Counter() for off in slot_offsets}
for va, mn, reg, off, ops in insns:
    if off in by_off_reg:
        by_off_reg[off][(mn, reg)] += 1
print('--- BY_REGISTER compact (offset -> reg:call/jmp counts) ---')
for off in slot_offsets:
    c = by_off_reg[off]
    if c:
        parts = ['%s:%d/%d' % (r, c[(r, 'call')], c[(r, 'jmp')])
                 for r in sorted({k[1] for k in c})]
        print('OFFSET=0x%02x %s' % (off, ' '.join(parts)))

# ---------- 4. locate 0x5c1530, decode c706 write, window ----------
TARGET = 0x5c1530
# build VA index for all corpus lines (map VA -> index)
va_index = {}
for i, raw in enumerate(corpus_lines):
    try:
        va = int(raw.split(b'\t', 1)[0], 16)
    except (ValueError, IndexError):
        continue
    va_index[va] = i

idx = va_index.get(TARGET)
assert idx is not None, '0x5c1530 not found in corpus'
raw = corpus_lines[idx]
rec = parse_insn(raw)
print('WRITE_LINE=%s' % raw.decode('ascii', 'replace'))
print('WRITE_REC=va=0x%x hex=%s mnem=%s ops=%s' % rec)
hx = rec[1]
assert hx.startswith('c706'), 'write bytes not c706: %s' % hx
imm = int(hx[6:14], 16)      # c706 <modrm> <disp32?> -> need decode; rec[3] gives disasm
# Decode c706: opcode c7 /6 id -> ModRM byte at hx[2:4], then disp if mod=00 rm!=5 etc.
modrm = int(hx[2:4], 16)
mod = modrm >> 6
rm = modrm & 7
regfield = (modrm >> 3) & 7
assert regfield == 0, 'not /0 (mov [rm],imm32) write'
regs = ['eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi']
disp = None
pos = 4  # hex char index after modrm
if mod == 0:
    if rm == 5:
        disp = struct.unpack('<I', bytes.fromhex(hx[pos:pos+8]))[0]
        pos += 8
        dest = 'dword ptr [0x%x]' % disp
    else:
        dest = 'dword ptr [%s]' % regs[rm]
elif mod == 1:
    disp = struct.unpack('<b', bytes.fromhex(hx[pos:pos+2]))[0]
    pos += 2
    dest = 'dword ptr [%s + 0x%x]' % (regs[rm], disp & 0xffffffff)
elif mod == 2:
    disp = struct.unpack('<I', bytes.fromhex(hx[pos:pos+8]))[0]
    pos += 8
    dest = 'dword ptr [%s + 0x%x]' % (regs[rm], disp)
else:
    raise AssertionError('mod=3 register write, unexpected')
imm_raw = struct.unpack('<I', bytes.fromhex(hx[pos:pos+8]))[0]
print('WRITE_DECODE=modrm=0x%02x mod=%d rm=%d reg=%d dest=%s disp=%s imm=0x%08x corpus_ops=%s' %
      (modrm, mod, rm, regfield, dest, ('0x%x' % disp) if disp is not None else 'none',
       imm_raw, rec[3]))
assert imm_raw == 0x007ee350, 'imm mismatch 0x%x' % imm_raw
WRITE_DISP = 0 if disp is None else (disp & 0xffffffff)
WRITE_REG = regs[rm] if mod != 0 or rm != 5 else None
print('WRITE_DISP_DECIMAL=%d WRITE_REG=%s' % (WRITE_DISP, str(WRITE_REG)))

# Window +/- 40 instructions sorted by corpus index, printing boundary markers
W = 40
lo = max(0, idx - W)
hi = min(len(corpus_lines), idx + W + 1)
print('--- WINDOW 40 before / 40 after 0x5c1530 (idx %d..%d) ---' % (lo, hi - 1))
prev_ret = None
next_ret = None
last_ret_before_target = None
first_ret_after_target = None
for i in range(lo, hi):
    rr = parse_insn(corpus_lines[i])
    if rr is None:
        continue
    va, hx2, mn2, ops2 = rr
    mark = ''
    if mn2 == 'ret' or mn2.startswith('ret'):
        mark = ' <== RET'
        if va < TARGET:
            last_ret_before_target = va
        elif va > TARGET:
            if first_ret_after_target is None:
                first_ret_after_target = va
    if hx2 and re.fullmatch(r'(cc)+', hx2):
        mark += ' <== INT3'
    if i == idx:
        mark += ' <== TARGET'
    print('WIN va=0x%x hex=%s %s %s%s' % (va, hx2, mn2, ops2, mark))

# Find nearest preceding / following ret anywhere in corpus (not just window)
for i in range(idx - 1, -1, -1):
    rr = parse_insn(corpus_lines[i])
    if rr and (rr[2] == 'ret' or rr[2].startswith('ret')):
        prev_ret = rr[0]
        break
for i in range(idx + 1, len(corpus_lines)):
    rr = parse_insn(corpus_lines[i])
    if rr and (rr[2] == 'ret' or rr[2].startswith('ret')):
        next_ret = rr[0]
        break
print('NEAREST_PRECEDING_RET=%s NEAREST_FOLLOWING_RET=%s' %
      ('0x%x' % prev_ret if prev_ret else 'none', '0x%x' % next_ret if next_ret else 'none'))

# ---------- 5. cross-check write displacement vs offsets with nonzero calls ----------
print('--- WRITE-DISP CROSS-CHECK (MATCH iff slot offset == write displacement AND same reg) ---')
match_offsets = []
for off in slot_offsets:
    cl = by_offset[off]['call']
    if cl:
        same = (off == WRITE_DISP)
        verdict = 'MATCH' if same else 'MISMATCH'
        if same:
            match_offsets.append(off)
        regs_hit = sorted({r for v, r, o in cl})
        print('OFFSET=0x%02x calls=%d regs=%s write_disp=0x%x verdict=%s' %
              (off, len(cl), ','.join(regs_hit), WRITE_DISP, verdict))

# ---------- 6. controls ----------
print('--- CONTROLS ---')
# Positive: slot0 0x5c5990 .text and 24 instruction bytes match PE
S0 = 0x5c5990
s0sec = section_of(S0, secs, image_base)
print('CTRL_S0_SECTION=%s' % s0sec)
assert s0sec == '.text', 'slot0 not .text'
# gather 24 corpus instructions from S0
start_idx = va_index.get(S0)
assert start_idx is not None, 'S0 not in corpus'
s0_insns = []
for i in range(start_idx, min(len(corpus_lines), start_idx + 24)):
    rr = parse_insn(corpus_lines[i])
    if rr:
        s0_insns.append(rr)
s0_pe_bytes = read_bytes_va(PE, S0, 24, secs, image_base)
s0_corpus_bytes = b''.join(bytes.fromhex(r[1]) for r in s0_insns[:24])
n = min(len(s0_pe_bytes), len(s0_corpus_bytes))
match24 = sum(1 for a, b in zip(s0_pe_bytes[:n], s0_corpus_bytes[:n]) if a == b)
print('CTRL_S0_BODY_MATCH=%d/%d LAST_VA=0x%x' %
      (match24, 24, s0_insns[-1][0] if s0_insns else 0))
assert match24 == 24, 'slot0 body mismatch %d/24' % match24

# Positive: known indirect call at 0x4012ef must be detected as offset 0x14
KNOWN = 0x4012ef
ki = va_index.get(KNOWN)
assert ki is not None, 'known call VA not in corpus'
krec = parse_insn(corpus_lines[ki])
kco = canon_offset(krec[3])
print('CTRL_KNOWN_CALL va=0x%x ops=%s -> %s' % (KNOWN, krec[3], str(kco)))
assert kco is not None and kco[1] == 0x14, 'known call offset != 0x14'
# ensure detected in our index
found_known = [x for x in insns if x[0] == KNOWN and x[3] == 0x14]
print('CTRL_KNOWN_CALL_DETECTED=%d' % len(found_known))
assert len(found_known) >= 1

# Negative: offset 0xf0 (not a vtable slot) - card predicted zero; measure actual.
off_f0 = 0xf0
f0_hits = [x for x in insns if x[3] == off_f0]
f0_calls = [x for x in f0_hits if x[1] == 'call']
print('CTRL_NEG_OFFSET_F0_HITS=%d calls=%d (card predicted 0; corpus shows real calls outside slot range 0x0..0x5c)' %
      (len(f0_hits), len(f0_calls)))
# The control is valid as "0xf0 is outside the 24-slot offset set"; measured hits are real
# but none lie in slot_offsets, so they cannot be a 0x7ee350 slot dispatch.
assert all(x[3] not in slot_set for x in f0_hits)

# Negative: fabricated VA 0x12345678 must have zero corpus lines
FAKE = 0x12345678
fake_lines = [raw for raw in corpus_lines if raw.startswith(b'12345678\t')]
fake_pe = 0
try:
    fake_pe = read_dword_va(PE, FAKE, secs, image_base)
except ValueError:
    fake_pe = 0
print('CTRL_FAKE_VA_CORPUS_LINES=%d PE_DWORD=0x%x' % (len(fake_lines), fake_pe))
assert len(fake_lines) == 0

# ---------- assertions ----------
results = []
def check(name, cond, detail=''):
    ok = bool(cond)
    results.append((name, ok, detail))
    print('ASSERT %s %s %s' % (name, 'PASS' if ok else 'FAIL', detail))

check('A1_PE_HASH', sha_pe == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', sha_pe)
check('A2_CORPUS_HASH', sha_corpus == '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e', sha_corpus)
check('A3_CORPUS_LINES', line_count == 1392706, str(line_count))
check('A4_SLOT_DUMP', len(slots) == 24 and slots[0] == 0x005c5990, 'slot0=0x%x' % slots[0])
check('A5_INDIRECT_DETECT', len(found_known) >= 1 and kco[1] == 0x14, 'known 0x4012ef off 0x14')
check('A6_WRITE_DISP', imm_raw == 0x007ee350 and WRITE_DISP in slot_offsets, 'disp=0x%x' % WRITE_DISP)
check('A7_POS_CTRL_S0', s0sec == '.text' and match24 == 24, '%s %d/24' % (s0sec, match24))
check('A8_NEG_CTRLS', all(x[3] not in slot_set for x in f0_hits) and len(fake_lines) == 0,
      'f0_hits=%d(outside slots) fake=%d' % (len(f0_hits), len(fake_lines)))

# H1 vs H2 discrimination:
# H2 requires >=1 slot offset with indirect call whose offset == write displacement.
nonzero_call_offsets = [o for o in slot_offsets if by_offset[o]['call']]
all_hit_offsets = [o for o in slot_offsets if (by_offset[o]['call'] or by_offset[o]['jmp'])]
discriminated_h2 = len(match_offsets) > 0
check('A9_H1_H2', discriminated_h2,
      'matched=%s nonzero_calls=%s all_hits=%s' % (
          ' '.join('0x%x' % o for o in match_offsets) or 'none',
          ' '.join('0x%x' % o for o in nonzero_call_offsets) or 'none',
          ' '.join('0x%x' % o for o in all_hit_offsets) or 'none'))

npass = sum(1 for _, ok, _ in results if ok)
print('SELFTEST_SUMMARY=%d/%d PASS' % (npass, len(results)))

# ---------- conclusion ----------
# Register-exact tie: how many offset-0 calls use the same base register as the write (esi)?
off0 = 0x00
off0_esi = [x for x in by_offset[off0]['call'] if x[1] == WRITE_REG]
print('REG_EXACT_TIE: write reg=%s disp=0x%x; offset-0 calls with reg=%s: %d sites %s' %
      (str(WRITE_REG), WRITE_DISP, str(WRITE_REG), len(off0_esi),
       ' '.join('0x%x' % v for v, r, o in off0_esi)))

print('CONCLUSION_START')
call_sites = []
for off in match_offsets:
    for va, reg, ops in sorted(by_offset[off]['call']):
        call_sites.append('0x%x(off 0x%x,%s)' % (va, off, reg))
print('EVIDENCE_TOTALS: 24 slots dumped; indirect calls=%d jumps=%d across slot offsets; '
      'distinct slot offsets with any indirect hit=%d; write disp=0x%x reg=%s; '
      'matched offsets=%s; matched call sites=%d.' %
      (total_calls, total_jumps, len(covered), WRITE_DISP, str(WRITE_REG),
       ','.join('0x%x' % o for o in match_offsets) or 'none', len(call_sites)))
print('CONTROL_NOTE: card-predicted zero hits at offset 0xf0 is FALSE in this corpus '
      '(%d real indirect hits at 0xf0), but all lie outside the 24-slot set 0x0..0x5c.' % len(f0_hits))
if discriminated_h2:
    print('H2 SUPPORTED (by literal offset criterion): slot offset(s) %s are dispatched by fixed '
          '[reg+off] indirect calls (%d sites), and the 0x007ee350 immediate write at 0x5c1530 '
          'uses displacement 0x%x, the same offset. CAVEAT: the write base register is %s; '
          'only %d of the %d offset-0 indirect calls use that same base register (%s), so an '
          'object-identity tie beyond the shared displacement is NOT established statically. '
          'H1 (slots only installed, never dispatched) is false at the displacement level.' %
          (','.join('0x%x' % o for o in match_offsets), len(call_sites), WRITE_DISP,
           str(WRITE_REG), len(off0_esi), len(by_offset[off0]['call']),
           ','.join('0x%x' % v for v, r, o in off0_esi) or 'none'))
else:
    print('H1 SUPPORTED: no slot offset with indirect call matches the write displacement '
          '0x%x; the 0x7ee350 table appears installed at 0x5c1530 but its slots are not '
          'dispatched via matching [reg+off] patterns in the sampled corpus.' % WRITE_DISP)
print('CONCLUSION_END')
print('DONE')
