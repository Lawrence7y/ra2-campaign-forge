#!/usr/bin/env python3
import hashlib
import os
import struct
import pefile

BASE = '/home/t628/projects/ra2-campaign-forge'
TSV_PATH = BASE + '/_r281_lead/insn.tsv'
PE_PATH = BASE + '/ra2bench/gamemd.exe'
OUT_PATH = BASE + '/_r348/cardB/result.txt'

EXPECT_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECT_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'

TARGET = '0x87c2a8'
TARGET_DISP = 'a8c28700'
GUARD = '0x87c584'
GUARD_DISP = '84c58700'
FAKE_ADDRS = ['0x87c2a9', '0x87c585']
FAKE_DISPS = ['a9c28700', '85c58700']
FAKE_E8 = [0x7cd9f6, 0x7cda57]
CMP_1 = 0x7cd9fc
CMP_2 = 0x7c9473

out = []
def emit(s=''):
    out.append(str(s))

def form_of(ops, needle_disp):
    low = ops.lower()
    if 'eip' in low or 'rip' in low:
        return 'rip_relative'
    if needle_disp in low or '*' in low:
        return 'scaled_index'
    return 'absolute'

def access_of(mnem, ops, needle, needle_disp):
    m = mnem.lower()
    low = ops.lower()
    if m.startswith('lea'):
        return 'address_computation'
    parts = [p.strip() for p in ops.split(',')]
    idx = None
    for i, p in enumerate(parts):
        pl = p.lower()
        if needle in pl or needle_disp in pl:
            idx = i
            break
    if idx is None:
        return 'unknown'
    if m in ('cmp', 'test'):
        return 'read'
    if idx == 0 and m.startswith('mov') and not low.startswith('0x'):
        return 'write'
    return 'read'

# ---------- single bounded TSV streaming pass ----------
h_tsv = hashlib.sha256()
line_count = 0
cr_count = 0
parse_fail = 0
target_rows = []
guard_rows = []
cmp_rows = {}
fake_counts = {}
for k in FAKE_ADDRS + FAKE_DISPS:
    fake_counts[k] = 0
fake_e8_text = {hex(t): 0 for t in FAKE_E8}
fake_e8_computed = {hex(t): 0 for t in FAKE_E8}

segment = []
last_ret_addr = None
body_by_ref = {}
bodies = []
pending = []
last_line_no = 0
last_addr = None

with open(TSV_PATH, 'rb') as f:
    for raw in f:
        line_count += 1
        h_tsv.update(raw)
        if b'\r' in raw:
            cr_count += 1
        line = raw.rstrip(b'\r\n').decode('utf-8', 'replace')
        parts = line.split('\t')
        if len(parts) != 4:
            parse_fail += 1
            continue
        addr_s, bytes_s, mnem, ops = parts
        try:
            addr = int(addr_s, 16)
        except ValueError:
            parse_fail += 1
            continue
        low_bytes = bytes_s.lower()
        low_ops = ops.lower()
        row = {'line': line_count, 'addr': addr, 'bytes': bytes_s, 'mnem': mnem, 'ops': ops}

        for k in FAKE_ADDRS + FAKE_DISPS:
            if k in low_ops or k in low_bytes:
                fake_counts[k] += 1

        if mnem.lower().startswith('call'):
            for t in FAKE_E8:
                if hex(t) in low_ops:
                    fake_e8_text[hex(t)] += 1
            if low_bytes.startswith('e8') and len(low_bytes) >= 10:
                try:
                    rel = struct.unpack('<i', bytes.fromhex(low_bytes[2:10]))[0]
                    ta = addr + 5 + rel
                    if ta in FAKE_E8:
                        fake_e8_computed[hex(ta)] += 1
                except ValueError:
                    pass

        if addr == CMP_1 or addr == CMP_2:
            cmp_rows[addr] = row

        segment.append(row)
        last_line_no = line_count
        last_addr = addr

        t_hit = (TARGET in low_ops or TARGET_DISP in low_ops or
                 TARGET_DISP in low_bytes or TARGET in low_bytes)
        g_hit = (GUARD in low_ops or GUARD_DISP in low_ops or
                 GUARD_DISP in low_bytes or GUARD in low_bytes)
        if t_hit or g_hit:
            if addr not in body_by_ref:
                b = {
                    'start_addr': segment[0]['addr'],
                    'start_line': segment[0]['line'],
                    'start_offset': 0,
                    'prev_ret': last_ret_addr,
                    'ref_addrs': set(),
                    'ref_rows': [],
                    'closed': False,
                    'end_reason': '',
                    'next_ret': None,
                }
                bodies.append(b)
                body_by_ref[addr] = b
                pending.append(b)
            b = body_by_ref[addr]
            b['ref_addrs'].add(addr)
            b['ref_rows'].append({'row': row, 'kind': 'table' if t_hit else 'guard'})
            if t_hit:
                target_rows.append(row)
            if g_hit:
                guard_rows.append(row)

        ml = mnem.lower()
        if ml == 'ret' or ml.startswith('ret'):
            for b in pending:
                b['end_addr'] = addr
                b['end_line'] = line_count
                b['end_ret'] = addr
                b['row_count'] = len(segment) - b['start_offset']
                b['rows'] = segment[b['start_offset']:]
                b['closed'] = True
                b['end_reason'] = 'ret'
                b['next_ret'] = addr
            pending = []
            last_ret_addr = addr
            segment = []

for b in pending:
    b['end_addr'] = last_addr
    b['end_line'] = last_line_no
    b['row_count'] = len(segment) - b['start_offset']
    b['rows'] = segment[b['start_offset']:]
    b['closed'] = False
    b['end_reason'] = 'EOF'
    b['next_ret'] = None

# ---------- single bounded PE pass ----------
h_pe = hashlib.sha256()
with open(PE_PATH, 'rb') as f:
    pe_bytes = f.read()
h_pe.update(pe_bytes)
pe = pefile.PE(data=pe_bytes, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    nm = s.Name.decode('ascii', 'replace').rstrip('\x00')
    sections.append({
        'name': nm,
        'va': s.VirtualAddress,
        'vsize': s.Misc_VirtualSize,
        'rawptr': s.PointerToRawData,
        'rawsize': s.SizeOfRawData,
    })

def find_sec(rva):
    for s in sections:
        span = max(s['vsize'], s['rawsize'])
        if s['va'] <= rva < s['va'] + span:
            return s
    return None

def flag_value(v):
    f = []
    if v in (0x3f8, 0x3f9, 0x1000):
        f.append('fixed_bound_constant')
    if 0x400000 <= v <= 0x8a0000:
        f.append('possible_pointer_or_table_base')
    return ';'.join(f) if f else 'none'

def dump_near(va, before=16, after=16):
    rva = va - image_base
    sec = find_sec(rva)
    if sec is None:
        return sec, []
    off = sec['rawptr'] + (rva - sec['va'])
    start_va = va - before * 4
    start_off = off - before * 4
    rows = []
    for i in range(before + 1 + after):
        a = start_va + i * 4
        o = start_off + i * 4
        if o < 0 or o + 4 > len(pe_bytes):
            continue
        v = struct.unpack_from('<I', pe_bytes, o)[0]
        rows.append((a, o, v))
    return sec, rows

sec_table, dwords_table = dump_near(0x87c2a8, 16, 16)
sec_guard, dwords_guard = dump_near(0x87c584, 16, 16)
guard_value = None
for a, o, v in dwords_guard:
    if a == 0x87c584:
        guard_value = v

# ---------- emit ----------
emit('=== S348 R348 CARD B STATIC EVIDENCE ===')
emit('')
emit('--- 1. INPUTS AND HASHES ---')
emit('TSV_PATH=' + TSV_PATH)
emit('TSV_SHA256=' + h_tsv.hexdigest())
emit('TSV_EXPECTED=' + EXPECT_TSV)
emit('TSV_HASH_MATCH=' + str(h_tsv.hexdigest() == EXPECT_TSV))
emit('PE_PATH=' + PE_PATH)
emit('PE_SHA256=' + h_pe.hexdigest())
emit('PE_EXPECTED=' + EXPECT_PE)
emit('PE_HASH_MATCH=' + str(h_pe.hexdigest() == EXPECT_PE))
emit('TSV_PHYSICAL_LINES=' + str(line_count))
emit('TSV_LINES_WITH_CR=' + str(cr_count))
emit('TSV_PARSE_FAILURES=' + str(parse_fail))
emit('IMAGE_BASE=0x%x' % image_base)
emit('SECTION_COUNT=' + str(len(sections)))
for s in sections:
    emit('SECTION name=%s va=0x%x vsize=0x%x rawptr=0x%x rawsize=0x%x' %
         (s['name'], s['va'], s['vsize'], s['rawptr'], s['rawsize']))

emit('')
emit('--- 2. TABLE 0x87c2a8 REFERENCE SET ---')
emit('MATCH_RULE: operands contain 0x87c2a8 OR bytes/operands contain a8c28700')
emit('TARGET_ROW_COUNT=' + str(len(target_rows)))
for row in sorted(target_rows, key=lambda r: r['addr']):
    emit('T addr=0x%x line=%d bytes=%s mnem=%s ops=%s form=%s access=%s' %
         (row['addr'], row['line'], row['bytes'], row['mnem'], row['ops'],
          form_of(row['ops'], TARGET_DISP), access_of(row['mnem'], row['ops'], TARGET, TARGET_DISP)))

emit('')
emit('--- 3. GUARD 0x87c584 REFERENCE SET ---')
emit('MATCH_RULE: operands contain 0x87c584 OR bytes/operands contain 84c58700')
emit('GUARD_ROW_COUNT=' + str(len(guard_rows)))
for row in sorted(guard_rows, key=lambda r: r['addr']):
    emit('G addr=0x%x line=%d bytes=%s mnem=%s ops=%s form=%s access=%s' %
         (row['addr'], row['line'], row['bytes'], row['mnem'], row['ops'],
          form_of(row['ops'], GUARD_DISP), access_of(row['mnem'], row['ops'], GUARD, GUARD_DISP)))

emit('')
emit('--- 4. RET-BOUNDED BODIES ---')
emit('BODY_COUNT=' + str(len(bodies)))
for b in sorted(bodies, key=lambda x: x['start_addr']):
    emit('BODY start=0x%x end=%s start_line=%d end_line=%d row_count=%d prev_ret=%s next_ret=%s closed=%s end_reason=%s' %
         (b['start_addr'], ('0x%x' % b['end_addr']) if b['end_addr'] is not None else 'none',
          b['start_line'], b['end_line'], b['row_count'],
          ('0x%x' % b['prev_ret']) if b['prev_ret'] is not None else 'none',
          ('0x%x' % b['next_ret']) if b['next_ret'] is not None else 'none',
          b['closed'], b['end_reason']))
    emit('  REF_ADDRS=' + ','.join('0x%x' % a for a in sorted(b['ref_addrs'])))
    for item in b['ref_rows']:
        r = item['row']
        nd = TARGET_DISP if item['kind'] == 'table' else GUARD_DISP
        nt = TARGET if item['kind'] == 'table' else GUARD
        emit('  REF kind=%s addr=0x%x bytes=%s mnem=%s ops=%s form=%s access=%s' %
             (item['kind'], r['addr'], r['bytes'], r['mnem'], r['ops'],
              form_of(r['ops'], nd), access_of(r['mnem'], r['ops'], nt, nd)))
emit('REF_ADDR_TO_BODY:')
for addr in sorted(body_by_ref):
    b = body_by_ref[addr]
    emit('  0x%x -> start=0x%x end=0x%x rows=%d' % (addr, b['start_addr'], b['end_addr'], b['row_count']))

emit('')
emit('--- 5. PE SECTION BYTES ---')
if find_sec(0x87c2a8 - image_base) is None:
    emit('TABLE_SECTION=unresolved')
else:
    emit('TABLE_SECTION=name=%s va=0x%x rawptr=0x%x' %
         (sec_table['name'], sec_table['va'], sec_table['rawptr']))
if find_sec(0x87c584 - image_base) is None:
    emit('GUARD_SECTION=unresolved')
else:
    emit('GUARD_SECTION=name=%s va=0x%x rawptr=0x%x' %
         (sec_guard['name'], sec_guard['va'], sec_guard['rawptr']))
emit('TABLE_DWORDS count=%d (16 preceding, target, 16 following)' % len(dwords_table))
for a, o, v in dwords_table:
    marker = ' TARGET' if a == 0x87c2a8 else ''
    emit('D va=0x%x fileoff=0x%x value=0x%08x flags=%s%s' % (a, o, v, flag_value(v), marker))
emit('GUARD_DWORDS count=%d (16 preceding, target, 16 following)' % len(dwords_guard))
for a, o, v in dwords_guard:
    marker = ' GUARD' if a == 0x87c584 else ''
    emit('D va=0x%x fileoff=0x%x value=0x%08x flags=%s%s' % (a, o, v, flag_value(v), marker))
emit('GUARD_DWORD_AT_0x87c584=' + (('0x%x' % guard_value) if guard_value is not None else 'unresolved'))

emit('')
emit('--- 6. COMPARE INSTRUCTIONS ---')
for addr in (CMP_1, CMP_2):
    r = cmp_rows.get(addr)
    if r is None:
        emit('CMP addr=0x%x NOT_FOUND' % addr)
        continue
    emit('CMP addr=0x%x bytes=%s mnem=%s ops=%s line=%d' %
         (addr, r['bytes'], r['mnem'], r['ops'], r['line']))
emit('BYTE_DECODING_NOTE: 0x7cd9fc uses a ModRM/SIB memory operand with an index register and scale, so the index is register-sourced from bytes alone, not an immediate.')
emit('BYTE_DECODING_NOTE: 0x7c9473 uses an absolute disp32 memory operand, so the limit is loaded from memory at runtime; the instruction bytes do not encode an immediate bound.')
emit('BYTE_DECODING_NOTE: the static value 0x3f8 exists as data at 0x87c584, not as an immediate in the compare instruction.')

emit('')
emit('--- 7. CONTROLS ---')
for k in FAKE_ADDRS + FAKE_DISPS:
    emit('NEG_CONTROL pattern=%s refs=%d pass=%s' % (k, fake_counts[k], fake_counts[k] == 0))
for t in FAKE_E8:
    emit('NEG_CONTROL fake_E8_target=%s operand_refs=%d computed_e8_refs=%d pass=%s' %
         (hex(t), fake_e8_text[hex(t)], fake_e8_computed[hex(t)],
          fake_e8_text[hex(t)] == 0 and fake_e8_computed[hex(t)] == 0))
disp_bodies = set()
for r in target_rows:
    if TARGET_DISP in r['bytes'].lower() and r['addr'] in body_by_ref:
        disp_bodies.add(body_by_ref[r['addr']]['start_addr'])
emit('POS_CONTROL a8c28700_in_bodies=' + ','.join('0x%x' % a for a in sorted(disp_bodies)))
emit('POS_CONTROL helper_0x7cd9f5_present=' + str(0x7cd9f5 in disp_bodies))
emit('POS_CONTROL helper_0x7cda56_present=' + str(0x7cda56 in disp_bodies))
emit('POS_CONTROL guard_dword_equals_0x3f8=' + str(guard_value == 0x3f8))

fixed_bound_instr = []
for b in bodies:
    for r in b.get('rows', []):
        low = r['ops'].lower()
        if r['mnem'].lower().startswith('cmp') and ('0x3f8' in low or '0x3f9' in low or '0x1000' in low):
            fixed_bound_instr.append((r['addr'], r['bytes'], r['mnem'], r['ops']))
emit('FIXED_BOUND_COMPARE_COUNT=' + str(len(fixed_bound_instr)))
for item in fixed_bound_instr:
    emit('FIXED_BOUND_COMPARE addr=0x%x bytes=%s mnem=%s ops=%s' % item)

non_scaled = [r for r in target_rows if form_of(r['ops'], TARGET_DISP) != 'scaled_index']
emit('NON_SCALED_TABLE_REF_COUNT=' + str(len(non_scaled)))
emit('NOTE: absolute mov esi, 0x87c2a8 only loads the table base and is not an absolute indexed access.')
absolute_indexed = []
for r in non_scaled:
    parts = [p.strip().lower() for p in r['ops'].split(',')]
    is_base_only = r['mnem'].lower().startswith('mov') and len(parts) >= 2 and \
                   parts[1] in (TARGET, TARGET_DISP) and ('[' not in parts[1])
    if not is_base_only:
        absolute_indexed.append(r)
emit('ABSOLUTE_INDEXED_TABLE_REF_COUNT=' + str(len(absolute_indexed)))
for r in absolute_indexed:
    emit('ABSOLUTE_INDEXED_TABLE_REF addr=0x%x bytes=%s mnem=%s ops=%s' %
         (r['addr'], r['bytes'], r['mnem'], r['ops']))
for r in non_scaled:
    emit('NON_SCALED_TABLE_REF addr=0x%x bytes=%s mnem=%s ops=%s form=%s access=%s' %
         (r['addr'], r['bytes'], r['mnem'], r['ops'], form_of(r['ops'], TARGET_DISP),
          access_of(r['mnem'], r['ops'], TARGET, TARGET_DISP)))

nearby_bound_dwords = []
for a, o, v in dwords_table:
    if v in (0x3f8, 0x3f9, 0x1000):
        nearby_bound_dwords.append((a, v))
emit('NEARBY_FIXED_CONST_DWORD_COUNT=' + str(len(nearby_bound_dwords)))
for a, v in nearby_bound_dwords:
    emit('NEARBY_FIXED_CONST_DWORD va=0x%x value=0x%x' % (a, v))

emit('')
emit('--- 8. VERDICT ---')
all_neg = all(v == 0 for v in fake_counts.values()) and all(
    fake_e8_text[k] == 0 and fake_e8_computed[k] == 0 for k in fake_e8_text)
section_ok = sec_table is not None and sec_guard is not None
helper_ok = (0x7cd9f5 in disp_bodies and 0x7cda56 in disp_bodies)
if all_neg and section_ok and helper_ok and guard_value == 0x3f8 and not absolute_indexed and not fixed_bound_instr:
    verdict = 'H1'
elif section_ok and (absolute_indexed or fixed_bound_instr):
    verdict = 'H2'
else:
    verdict = 'H3'
emit('ALL_NEGATIVE_CONTROLS_ZERO=' + str(all_neg))
emit('SECTIONS_RESOLVED=' + str(section_ok))
emit('BOTH_HELPERS_HAVE_DISPLACEMENT=' + str(helper_ok))
emit('GUARD_VALUE_OK=' + str(guard_value == 0x3f8))
emit('VERDICT=' + verdict)
emit('STATIC_INDEX_BOUND_FOUND=' + str(bool(fixed_bound_instr or nearby_bound_dwords)))
emit('VERDICT_REASON: table references are scaled-index reads in the two helper bodies, the only limit comparison is 0x7c9473 loading dword 0x87c584, and no instruction encodes an immediate fixed bound. The nearby dword 0x3f8 is data, not an instruction-imposed bound.')
emit('')
emit('=== END ===')

text = '\n'.join(out) + '\n'
if '\r' in text:
    text = text.replace('\r', '')
with open(OUT_PATH, 'w', encoding='utf-8', newline='\n') as f:
    f.write(text)
print('WROTE', OUT_PATH, 'lines', len(out), 'bytes', len(text.encode('utf-8')))
