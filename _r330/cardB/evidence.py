import hashlib
import os
import re
import struct
from collections import deque, defaultdict

BASE = '/home/t628/projects/ra2-campaign-forge'
TSV = BASE + '/_r281_lead/insn.tsv'
PE = BASE + '/ra2bench/gamemd.exe'
OUT = BASE + '/_r330/cardB/result.txt'

EXPECTED_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECTED_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECTED_ROWS = 1392706

BAND_LO = 0x7d4800
BAND_HI = 0x7d5a70
SCAN_LO = 0x7d4700
SCAN_HI = 0x7d4a00

TARGETS = [0x7d488d, 0x7d48a0, 0x7d48de, 0x7d48e4, 0x7d48ed, 0x7d48f0]
FAKES = [0x7d488e, 0x7d48a1, 0x7d48df, 0x7d48f1]
PE_ANCHORS = [0x7d488d, 0x7d48a0, 0x7d48de, 0x7d48f0]

STORE_MNEMONICS = {'mov', 'movq', 'movd', 'movaps', 'movups', 'movsd', 'movss', 'xchg'}
DEF_MNEMONICS = {
    'mov', 'lea', 'pop', 'xor', 'xchg', 'movzx', 'movsx', 'movsxd',
    'inc', 'dec', 'add', 'sub', 'and', 'or', 'not', 'neg', 'imul',
    'shl', 'shr', 'sar', 'rol', 'ror', 'adc', 'sbb'
}
RMW_MNEMONICS = {
    'add', 'sub', 'and', 'or', 'xor', 'inc', 'dec', 'not', 'neg',
    'imul', 'shl', 'shr', 'sar', 'rol', 'ror', 'adc', 'sbb'
}

MEM50_RE = re.compile(
    r'\[\s*([a-z][a-z0-9]*)\s*\+\s*0x50\s*\]|\[\s*0x50\s*\+\s*([a-z][a-z0-9]*)\s*\]',
    re.I
)
REG_WORD_RE = re.compile(r'(?<![a-z0-9_])esi(?![a-z0-9_])', re.I)
DIRECT_RE = re.compile(r'^\s*(0x[0-9a-fA-F]+)')


def mem50_base(operand):
    m = MEM50_RE.search(operand)
    if not m:
        return None
    return (m.group(1) or m.group(2)).lower()


def fmt_row(row):
    addr, b, m, o = row
    return 'addr=' + hx(addr) + ' bytes=' + b + ' mnemonic=' + m + ' operands=' + (o if o else '<empty>')


def hx(value):
    if value is None:
        return 'none'
    return '0x' + format(value, '08x')


def pe_map(pe_bytes, va):
    e_lfanew = struct.unpack_from('<I', pe_bytes, 0x3c)[0]
    if pe_bytes[e_lfanew:e_lfanew + 4] != b'PE\0\0':
        return None, None, None
    coff = e_lfanew + 4
    num_sections = struct.unpack_from('<H', pe_bytes, coff + 2)[0]
    opt_size = struct.unpack_from('<H', pe_bytes, coff + 16)[0]
    opt = coff + 20
    image_base = struct.unpack_from('<I', pe_bytes, opt + 28)[0]
    rva = va - image_base
    sec_off = opt + opt_size
    for i in range(num_sections):
        s = sec_off + 40 * i
        name = pe_bytes[s:s + 8].rstrip(b'\0').decode('ascii', 'replace')
        vsize, vaddr, rawsize, rawptr = struct.unpack_from('<IIII', pe_bytes, s + 8)
        if vaddr <= rva < vaddr + max(vsize, rawsize):
            delta = rva - vaddr
            return rawptr + delta, name, image_base
    return None, None, image_base


htsv = hashlib.sha256()
total_lines = 0
parse_failures = 0
ring = deque(maxlen=6)
target_counts = defaultdict(int)
fake_counts = defaultdict(int)
target_ctx = {}
pending = {}
band_rows = []
field50_rows = []
call_candidates = []

with open(TSV, 'rb') as fh:
    for raw in fh:
        total_lines += 1
        htsv.update(raw)
        line = raw.decode('utf-8', 'replace')
        if line.endswith('\n'):
            line = line[:-1]
        if line.endswith('\r'):
            line = line[:-1]
        parts = line.split('\t')
        if len(parts) < 4:
            parse_failures += 1
            continue
        addr_s, b, m, o = parts[0], parts[1], parts[2], '\t'.join(parts[3:])
        try:
            addr = int(addr_s, 16)
        except ValueError:
            parse_failures += 1
            continue
        row = (addr, b, m, o)

        if pending:
            for t in list(pending.keys()):
                fl, rem = pending[t]
                fl.append(row)
                if rem <= 1:
                    del pending[t]
                else:
                    pending[t] = [fl, rem - 1]

        if addr in TARGETS:
            target_counts[addr] += 1
            target_ctx[addr] = {'prev': list(ring), 'cur': row, 'follow': []}
            pending[addr] = [target_ctx[addr]['follow'], 6]
        if addr in FAKES:
            fake_counts[addr] += 1

        ring.append(row)

        if BAND_LO <= addr <= BAND_HI:
            band_rows.append(row)
            base = mem50_base(o)
            if base is not None:
                op0 = o.split(',', 1)[0]
                style = 'destination_operand' if mem50_base(op0) is not None else 'source_operand'
                is_store = style == 'destination_operand' and m.lower() in STORE_MNEMONICS
                field50_rows.append((row, base, style, is_store))

        ml = m.lower()
        if ml in ('call', 'jmp'):
            dm = DIRECT_RE.match(o)
            if dm:
                try:
                    tgt = int(dm.group(1), 16)
                except ValueError:
                    tgt = None
                if tgt is not None and SCAN_LO <= tgt <= SCAN_HI:
                    call_candidates.append((row, tgt))

with open(PE, 'rb') as fh:
    pe_bytes = fh.read()

tsv_hash = htsv.hexdigest()
pe_hash = hashlib.sha256(pe_bytes).hexdigest()

band_rows.sort(key=lambda r: r[0])
rets = [r[0] for r in band_rows if r[2].lower() in ('ret', 'retn')]


def owner_for(addr):
    prev = max([r for r in rets if r < addr], default=None)
    nxt = min([r for r in rets if r >= addr], default=None)
    return prev, nxt


owner_a0 = owner_for(0x7d48a0)
owner_de = owner_for(0x7d48de)
lo, hi = owner_a0
owner_rows = [
    r for r in band_rows
    if (lo is None or r[0] > lo) and (hi is None or r[0] <= hi)
]

esi_rows = []
for r in owner_rows:
    if REG_WORD_RE.search(r[3]):
        ops = [x.strip() for x in r[3].split(',')]
        op0 = ops[0] if ops else ''
        ml = r[2].lower()
        first_is_esi = re.fullmatch(r'esi', op0, re.I) is not None
        if first_is_esi and ml in DEF_MNEMONICS:
            role = 'def+use' if ml in RMW_MNEMONICS else 'def'
        else:
            role = 'use'
        esi_rows.append((r, role))

eax_defs = []
for r in owner_rows:
    if r[0] >= 0x7d48a0:
        continue
    ops = [x.strip() for x in r[3].split(',')]
    if ops and re.fullmatch(r'eax', ops[0], re.I) and r[2].lower() in DEF_MNEMONICS:
        eax_defs.append(r)

final_calls = []
for row, tgt in call_candidates:
    if lo is not None and hi is not None and lo < tgt <= hi:
        final_calls.append((row, tgt))
final_calls.sort(key=lambda x: (x[1], x[0][0]))

L = []
L.append('CARD_B_RESULT')
L.append('requested_turns=80')
L.append('actual_harness_turns=unavailable')
L.append('tsv_path=%s' % TSV)
L.append('pe_path=%s' % PE)
L.append('tsv_sha256=%s expected=%s match=%s' % (
    tsv_hash, EXPECTED_TSV, tsv_hash == EXPECTED_TSV
))
L.append('pe_sha256=%s expected=%s match=%s' % (
    pe_hash, EXPECTED_PE, pe_hash == EXPECTED_PE
))
L.append('physical_lines=%d expected=%d match=%s' % (
    total_lines, EXPECTED_ROWS, total_lines == EXPECTED_ROWS
))
L.append('parse_failures=%d' % parse_failures)
L.append('band_lo=0x%08x band_hi=0x%08x band_rows=%d ret_rows=%d' % (
    BAND_LO, BAND_HI, len(band_rows), len(rets)
))

L.append('SECTION=EXACT_ROW_CONTEXTS')
for t in TARGETS:
    L.append('EXACT target=' + hx(t) + ' occurrences=' + str(target_counts[t]))
    ctx = target_ctx.get(t)
    if ctx is None:
        L.append('  context=absent')
        continue
    L.append('  preceding_count=%d' % len(ctx['prev']))
    for r in ctx['prev']:
        L.append('    P ' + fmt_row(r))
    L.append('  current:')
    L.append('    C ' + fmt_row(ctx['cur']))
    L.append('  following_count=%d' % len(ctx['follow']))
    for r in ctx['follow']:
        L.append('    F ' + fmt_row(r))

L.append('SECTION=STRICT_RET_BOUNDED_OWNERS')
L.append('OWNER target=' + hx(0x7d48a0) + ' prev_ret=' + hx(owner_a0[0]) + ' next_ret=' + hx(owner_a0[1]))
L.append('OWNER target=' + hx(0x7d48de) + ' prev_ret=' + hx(owner_de[0]) + ' next_ret=' + hx(owner_de[1]))
L.append('OWNER_SAME=%s' % (owner_a0 == owner_de))
L.append('OWNER_ROWS count=%d range=%s..%s' % (
    len(owner_rows), hx(owner_rows[0][0] if owner_rows else None),
    hx(owner_rows[-1][0] if owner_rows else None)
))

L.append('SECTION=ESI_DEFINITIONS_AND_USES_IN_OWNER')
L.append('ESI_ROWS count=%d' % len(esi_rows))
for r, role in esi_rows:
    L.append('  role=%s %s' % (role, fmt_row(r)))

L.append('SECTION=EAX_DEFINITIONS_BEFORE_STORE')
L.append('EAX_DEFS_BEFORE_' + hx(0x7d48a0) + ' count=' + str(len(eax_defs)))
for r in eax_defs:
    L.append('  ' + fmt_row(r))

L.append('SECTION=FIELD_0x50_ACCESS_CENSUS_BAND')
store_count = sum(1 for x in field50_rows if x[3])
L.append('FIELD50_ACCESS count=%d store_count=%d' % (len(field50_rows), store_count))
field50_rows.sort(key=lambda x: x[0][0])
for row, base, style, is_store in field50_rows:
    rlo, rhi = owner_for(row[0])
    L.append('  addr=' + hx(row[0]) + ' base=' + base + ' style=' + style + ' is_store=' + str(is_store) + ' owner=' + hx(rlo) + '..' + hx(rhi) + ' bytes=' + row[1] + ' mnemonic=' + row[2] + ' operands=' + (row[3] if row[3] else '<empty>'))

L.append('SECTION=DIRECT_CALL_JMP_INTO_OWNER')
L.append('DIRECT_CALL_JMP count=%d owner=%s..%s' % (len(final_calls), hx(lo), hx(hi)))
for row, tgt in final_calls:
    L.append('  src=' + hx(row[0]) + ' target=' + hx(tgt) + ' bytes=' + row[1] + ' mnemonic=' + row[2] + ' operands=' + (row[3] if row[3] else '<empty>'))

L.append('SECTION=PE_RAW_ANCHORS')
image_base_report = None
for va in PE_ANCHORS:
    off, sec, image_base = pe_map(pe_bytes, va)
    image_base_report = image_base
    if off is None:
        L.append('PE_ANCHOR va=' + hx(va) + ' mapped=no')
        continue
    rva = va - image_base
    avail = off + 32 <= len(pe_bytes)
    raw32 = pe_bytes[off:off + 32].hex() if avail else ''
    dword0 = struct.unpack_from('<I', pe_bytes, off)[0] if avail else None
    L.append('PE_ANCHOR va=' + hx(va) + ' section=' + sec + ' rva=' + hx(rva) + ' file_offset=' + hx(off) + ' raw32=' + raw32 + ' dword0=' + hx(dword0) + ' bytes_available=' + str(avail))
L.append('PE_IMAGE_BASE=%s' % hx(image_base_report))

L.append('SECTION=FAKE_ADDRESS_NEGATIVE_CONTROLS')
for f in FAKES:
    L.append('FAKE addr=' + hx(f) + ' occurrences=' + str(fake_counts[f]) + ' absent=' + str(fake_counts[f] == 0))

body = '\n'.join(L) + '\n'
assert '\r' not in body
assert chr(96) not in body

targets_unique = all(target_counts[t] == 1 for t in TARGETS)
fakes_absent = all(fake_counts[f] == 0 for f in FAKES)
hashes_match = tsv_hash == EXPECTED_TSV and pe_hash == EXPECTED_PE
row_match = total_lines == EXPECTED_ROWS

L.append('SECTION=CONTROLS')
L.append('CONTROL hashes_match=%s row_count_match=%s targets_unique=%s fakes_absent=%s parse_failures=%d result_cr=0 result_backticks=0' % (
    hashes_match, row_match, targets_unique, fakes_absent, parse_failures
))
L.append('CONTROL_ALL=%s' % (
    hashes_match and row_match and targets_unique and fakes_absent and parse_failures == 0
))

final_text = '\n'.join(L) + '\n'
assert '\r' not in final_text
assert chr(96) not in final_text

with open(OUT, 'w', encoding='utf-8', newline='\n') as fh:
    fh.write(final_text)

print('wrote %s lines=%d bytes=%d' % (
    OUT, len(final_text.splitlines()), len(final_text.encode('utf-8'))
))
print('hashes_match=%s row_match=%s targets_unique=%s fakes_absent=%s' % (
    hashes_match, row_match, targets_unique, fakes_absent
))
print('owner_a0=%s..%s owner_de=%s..%s esi_rows=%d eax_defs=%d field50=%d stores=%d calls=%d' % (
    hx(owner_a0[0]), hx(owner_a0[1]), hx(owner_de[0]), hx(owner_de[1]),
    len(esi_rows), len(eax_defs), len(field50_rows), store_count, len(final_calls)
))
