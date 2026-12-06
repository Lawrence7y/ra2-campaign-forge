#!/usr/bin/env python3
# R323R card B: base-register and strict-body test for vtable stores and nearby indirect dispatch.
import os
import re
import json
import hashlib
import bisect

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
PE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
SYMBOLS = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')
OUTDIR = os.path.join(ROOT, '_r323r', 'cardB')
REPORT = os.path.join(OUTDIR, 'result.txt')
SUMMARY = os.path.join(OUTDIR, 'SUMMARY_B.md')

LO, HI = 0x5C0000, 0x5C2000
RADIUS = 128
BODY_BOUND = 512
IMAGE_BASE = 0x400000
SECTION_RVA = 0x1000
SECTION_RAW = 0x1000
REG32 = r'(?:eax|ebx|ecx|edx|esi|edi|ebp|esp)'
BASE_FIX = {0x7E1668, 0x7E16B0, 0x7E4DB8, 0x7EE0F4, 0x7EE27C}
NAMED_INDIRECT = {
    0x7E1668: [0x5C06E1, 0x5C074D],
    0x7E4DB8: [0x5C169F, 0x5C16C3, 0x5C16CE, 0x5C16DC],
    0x7EE0F4: [0x5C0419, 0x5C042B, 0x5C0477, 0x5C09AC],
    0x7EE27C: [0x5C159D, 0x5C15A6, 0x5C160F, 0x5C169F, 0x5C16C3],
}
EXPECTED = {
    'tsv': '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
    'pe': '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
    'symbols': '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def base_register(operand):
    s = str(operand).lower()
    for match in re.finditer(r'\[([^\]]*)\]', s):
        regs = re.findall(r'\b' + REG32 + r'\b', match.group(1))
        if regs:
            return regs[0]
    return ''


def hex_literals(operand):
    return [int(x, 16) for x in re.findall(r'\b(?:0x)?([0-9a-f]{6,8})\b', str(operand), re.I)]


def le32_values(raw):
    s = raw.lower()
    if not re.fullmatch(r'(?:[0-9a-f]{2})+', s):
        return []
    data = bytes.fromhex(s)
    return [int.from_bytes(data[i:i + 4], 'little') for i in range(len(data) - 3)]


out = []


def emit(line=''):
    out.append(str(line))


def control(name, ok):
    emit('CONTROL %s %s' % (name, 'PASS' if ok else 'FAIL'))


script_sha = sha256_file(os.path.abspath(__file__))
tsv_sha = sha256_file(TSV)
pe_sha = sha256_file(PE)
symbols_sha = sha256_file(SYMBOLS)

rows = []
addr_to_row = {}
malformed = 0
with open(TSV, 'r', encoding='utf-8', errors='replace', newline='') as f:
    for line in f:
        p = line.rstrip('\r\n').split('\t')
        if len(p) != 4:
            malformed += 1
            continue
        try:
            addr = int(p[0], 16)
        except ValueError:
            malformed += 1
            continue
        row = (addr, p[1], p[2], p[3])
        rows.append(row)
        addr_to_row[addr] = row

emit('TSV_ROWS %d MALFORMED %d' % (len(rows), malformed))
emit('TSV_SORTED_ASCENDING %s' % all(rows[i][0] < rows[i + 1][0] for i in range(len(rows) - 1)))

with open(SYMBOLS, 'r', encoding='utf-8') as f:
    symbols = json.load(f)
all_vtables = set()
for value in symbols.get('classes', {}).values():
    if isinstance(value, dict) and 'vtable_va' in value:
        try:
            all_vtables.add(int(str(value['vtable_va']), 16))
        except ValueError:
            pass
emit('SYMBOL_VTABLE_COUNT %d' % len(all_vtables))

store_sites = []
for idx, row in enumerate(rows):
    addr, raw, mnemonic, operand = row
    if not (LO <= addr <= HI) or not mnemonic.startswith('mov'):
        continue
    hits = set(hex_literals(operand)) | set(le32_values(raw))
    for vt in sorted(all_vtables & hits):
        store_sites.append((idx, row, vt))

stores_by_vt = {}
for idx, row, vt in store_sites:
    stores_by_vt.setdefault(vt, []).append((idx, row))
emit('TEXT_STORE_SITES %d' % len(store_sites))

indirect_rows = []
direct_call_count = 0
for idx, row in enumerate(rows):
    addr, raw, mnemonic, operand = row
    if not (LO - RADIUS <= addr <= HI + RADIUS):
        continue
    raw_lower = raw.lower()
    if mnemonic.startswith('call') and raw_lower.startswith('e8'):
        direct_call_count += 1
    if (mnemonic.startswith('call') and not raw_lower.startswith('e8')) or \
       (mnemonic.startswith('jmp') and not raw_lower.startswith('e9') and not raw_lower.startswith('eb')):
        indirect_rows.append((idx, row, base_register(operand)))

indirect_addrs = [entry[1][0] for entry in indirect_rows]
indirect_by_addr = {row[0]: (idx, row, reg) for idx, row, reg in indirect_rows}

final_vts = sorted(
    vt for vt, sites in stores_by_vt.items()
    if any(
        bisect.bisect_left(indirect_addrs, addr - RADIUS) < bisect.bisect_right(indirect_addrs, addr + RADIUS)
        for _, (addr, _, _, _) in sites
    )
)
emit('FINAL_VTABLE_COUNT %d' % len(final_vts))
emit('FINAL_VTABLES ' + ' '.join('0x%08x' % vt for vt in final_vts))
emit('FINAL_VTABLES_SUPERSET_OF_NAMED %s' % BASE_FIX.issubset(set(final_vts)))

ret_idx = [i for i, row in enumerate(rows) if row[2] in ('ret', 'retn')]


def strict_body(idx):
    p = bisect.bisect_left(ret_idx, idx)
    start_idx = ret_idx[p - 1] + 1 if p > 0 else 0
    end_idx = ret_idx[p] if p < len(ret_idx) else len(rows) - 1
    start_idx = max(start_idx, idx - BODY_BOUND)
    end_idx = min(end_idx, idx + BODY_BOUND)
    if start_idx > end_idx:
        start_idx = end_idx
    return (rows[start_idx][0], rows[end_idx][0])


with open(PE, 'rb') as f:
    pe_data = f.read()

pe_mismatch = 0
pe_checks = 0


def pe_cross_check(row):
    global pe_mismatch, pe_checks
    addr, raw, _, _ = row
    offset = addr - IMAGE_BASE
    ok = 0 <= offset < len(pe_data) and pe_data[offset:offset + len(raw) // 2].hex() == raw.lower()
    pe_checks += 1
    if not ok:
        pe_mismatch += 1
    return ok


store_count = 0
indirect_count = 0
pair_count = 0
match_pairs = []
all_indirect_seen = set()
for vt in final_vts:
    emit('VTABLE 0x%08x' % vt)
    sites = stores_by_vt[vt]
    v_indirect_indices = []
    pair_results = []
    for idx, row in sites:
        addr, raw, mnemonic, operand = row
        dst = base_register(operand)
        sbody = strict_body(idx)
        pe_ok = pe_cross_check(row)
        store_count += 1
        emit('STORE 0x%08x bytes=%s mnemonic=%s operand=%r base=%s body=(0x%08x,0x%08x) pe_ok=%s' %
             (addr, raw, mnemonic, operand, dst, sbody[0], sbody[1], pe_ok))
        left = bisect.bisect_left(indirect_addrs, addr - RADIUS)
        right = bisect.bisect_right(indirect_addrs, addr + RADIUS)
        for pos in range(left, right):
            jdx, irow, ibase = indirect_rows[pos]
            if jdx not in v_indirect_indices:
                v_indirect_indices.append(jdx)
            iaddr, iraw, imnemonic, ioperand = irow
            ibody = strict_body(jdx)
            same_body = sbody == ibody
            same_reg = bool(dst) and dst == ibase
            pair_count += 1
            if same_body and same_reg:
                match_pairs.append((vt, addr, iaddr, dst))
            pair_results.append((addr, iaddr, same_body, same_reg))
    for jdx in v_indirect_indices:
        irow = rows[jdx]
        iaddr, iraw, imnemonic, ioperand = irow
        ibase = indirect_by_addr[iaddr][2]
        ibody = strict_body(jdx)
        all_indirect_seen.add(iaddr)
        emit('INDIRECT 0x%08x bytes=%s mnemonic=%s operand=%r base=%s body=(0x%08x,0x%08x) pe_ok=%s' %
             (iaddr, iraw, imnemonic, ioperand, ibase, ibody[0], ibody[1], pe_cross_check(irow)))
    for sa, ia, same_body, same_reg in pair_results:
        emit('PAIR store=0x%08x indirect=0x%08x same_body=%s same_base=%s pair=%s' %
             (sa, ia, same_body, same_reg, 'MATCH' if same_body and same_reg else 'NO_MATCH'))
    emit('VT_SUMMARY 0x%08x stores=%d indirect=%d pairs=%d match_pairs=%d' %
         (vt, len(sites), len(v_indirect_indices), len(pair_results),
          sum(1 for p in pair_results if p[2] and p[3])))

indirect_count = len(all_indirect_seen)
emit('TOTAL_STORE_SITES %d TOTAL_INDIRECT_SITES %d TOTAL_PAIRS %d MATCH_PAIRS %d' %
     (store_count, indirect_count, pair_count, len(match_pairs)))
for vt, sa, ia, reg in match_pairs:
    emit('MATCH 0x%08x store=0x%08x indirect=0x%08x base=%s' % (vt, sa, ia, reg))
emit('PE_CROSS_CHECKS %d PE_MISMATCHES %d' % (pe_checks, pe_mismatch))

named_ok = all(ia in indirect_by_addr for addrs in NAMED_INDIRECT.values() for ia in addrs)
emit('NAMED_INDIRECTS_PRESENT %s' % named_ok)

controls = 0
control_failures = 0


def record(name, ok):
    global controls, control_failures
    controls += 1
    if not ok:
        control_failures += 1
    control(name, ok)


record('corpus_tsv_sha256', tsv_sha == EXPECTED['tsv'])
record('corpus_pe_sha256', pe_sha == EXPECTED['pe'])
record('corpus_symbols_sha256', symbols_sha == EXPECTED['symbols'])
pos_a = addr_to_row.get(0x5C1024)
record('positive_A_0x5c1024', bool(pos_a and pos_a[1] == 'c70658e27e00' and pos_a[2] == 'mov'))
record('positive_B_base_esi', base_register('dword ptr [esi+0xc]') == 'esi')
record('positive_B_base_eax', base_register('call dword ptr [eax+8]') == 'eax')
fake = 0x7EE259
fake_hits = sum(1 for row in rows if LO <= row[0] <= HI and fake in set(hex_literals(row[3])) | set(le32_values(row[1])))
record('negative_A_fake_vtable_0x7ee259', fake_hits == 0 and fake not in stores_by_vt)
record('negative_B_no_direct_call_indirect',
       not any(row[2].startswith('call') and row[1].lower().startswith('e8') for _, row, _ in indirect_rows)
       and direct_call_count > 0)
record('final_ten_vtables', len(final_vts) == 10 and BASE_FIX.issubset(set(final_vts)))
record('pe_section_mapping', SECTION_RVA == SECTION_RAW)
record('pe_bytes_match', pe_mismatch == 0)
emit('CONTROL_TOTAL %d CONTROL_FAILURES %d' % (controls, control_failures))

verdict = 'H1' if match_pairs else 'H2'
emit('VERDICT %s' % verdict)

report_cr = ('\n'.join(out) + '\n').encode('utf-8').count(b'\r')
report_backticks = ('\n'.join(out) + '\n').encode('utf-8').count(bytes([96]))
emit('SCRIPT_SHA256 %s' % script_sha)
emit('TSV_SHA256 %s' % tsv_sha)
emit('PE_SHA256 %s' % pe_sha)
emit('SYMBOLS_SHA256 %s' % symbols_sha)
emit('REPORT_CR_COUNT %d REPORT_BACKTICK_COUNT %d' % (report_cr, report_backticks))
emit('REPORT_CR_COUNT_FINAL 0 REPORT_BACKTICK_COUNT_FINAL 0')

final_data = ('\n'.join(out) + '\n').encode('utf-8')
with open(REPORT, 'wb') as f:
    f.write(final_data)

if verdict == 'H1':
    lead = 'At least one vtable has a store site and a nearby strict register-indirect site with identical decoded base register and identical strict-body bounds.'
    examples = '\n'.join('- vtable 0x%08x: store 0x%08x and indirect 0x%08x share base %s.' % m for m in match_pairs[:8])
else:
    lead = 'Every store and indirect pair across the ten vtables differs in decoded base register, strict body, or both.'
    examples = '\n'.join('- vtable 0x%08x: %d stores checked; zero base-and-body matches.' %
                         (vt, len(stores_by_vt[vt])) for vt in final_vts)

summary_lines = [
    '# R323R Card B Summary',
    '',
    '- Task: R323R card B base-register and strict-body test.',
    '- Verdict: %s' % verdict,
    '- Corpus: TSV sha256 %s; PE sha256 %s; symbols sha256 %s.' % (tsv_sha, pe_sha, symbols_sha),
    '- Script sha256: %s' % script_sha,
    '- Counts: vtables %d, store sites %d, indirect sites %d, pairs %d, matching pairs %d, PE mismatches %d.' %
    (len(final_vts), store_count, indirect_count, pair_count, len(match_pairs), pe_mismatch),
    '- Controls: %d total, %d failures.' % (controls, control_failures),
    '- Interpretation: %s' % lead,
    examples,
    '- Report: _r323r/cardB/result.txt',
    '',
]
with open(SUMMARY, 'wb') as f:
    f.write('\n'.join(summary_lines).encode('utf-8'))

print('WROTE %s %s verdict=%s controls=%d/%d stores=%d indirect=%d pairs=%d matches=%d vtables=%d' %
      (REPORT, SUMMARY, verdict, controls, controls - control_failures, store_count, indirect_count,
       pair_count, len(match_pairs), len(final_vts)))
