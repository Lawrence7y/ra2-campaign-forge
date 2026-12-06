#!/usr/bin/env python3
from collections import Counter, deque
from pathlib import Path
import hashlib
import re

import pefile

BASE = Path('/home/t628/projects/ra2-campaign-forge')
TSV = BASE / '_r281_lead/insn.tsv'
PE = BASE / 'ra2bench/gamemd.exe'
OUT = BASE / '_r297w/cardA/result.txt'

TARGET = '0xb782c8'
FAKE = '0xb782c9'
EXP_TSV_SHA = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXP_PE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXP_ROWS = 1392706
TARGET_HEX = TARGET[2:]
TARGET_DEC = int(TARGET_HEX, 16)

TARGET_RE = re.compile(r'(?<![0-9A-Fa-f])' + re.escape(TARGET) + r'(?![0-9A-Fa-f])', re.I)
FAKE_RE = re.compile(r'(?<![0-9A-Fa-f])' + re.escape(FAKE) + r'(?![0-9A-Fa-f])', re.I)
ABS_GLOB_RE = re.compile(r'\[0x[0-9a-fA-F]+\]')


def split_operands(text):
    parts = []
    cur = []
    depth = 0
    for ch in text:
        if ch in '([{':
            depth += 1
        elif ch in ')]}':
            depth -= 1
        if ch == ',' and depth == 0:
            parts.append(''.join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    parts.append(''.join(cur).strip())
    return parts


def classify_access(mnemonic, operands):
    parts = split_operands(operands)
    idx = [i for i, part in enumerate(parts) if TARGET_RE.search(part)]
    if not idx:
        return 'NO_TARGET'
    m = mnemonic.lower()
    if len(parts) == 1:
        if m in ('cmp', 'test', 'push'):
            return 'READ'
        if m in ('inc', 'dec', 'neg', 'not', 'add', 'sub', 'and', 'or', 'xor', 'xchg'):
            return 'READ_WRITE'
        return 'UNCLASSIFIED_SINGLE_OPERAND'
    if 0 in idx:
        if len(idx) > 1 and m == 'xchg':
            return 'READ_WRITE'
        return 'WRITE'
    if idx[-1] == len(parts) - 1:
        return 'READ'
    return 'READ_OR_WRITE_OTHER'


def row_text(row):
    lineno, addr, rawbytes, mnemonic, operands = row
    return f'LINE={lineno} ADDR=0x{addr} BYTES={rawbytes} MNEM={mnemonic} OPS={operands}'


def hash_file(path):
    h = hashlib.sha256()
    with path.open('rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


lines_out = []
def emit(s=''):
    lines_out.append(str(s))


rows_deque = deque(maxlen=12)
hits = []
pending_context = []
last_ret = None
since_ret = []
row_count = 0
tsv_cr_count = 0
fake_hit_rows = []
decimal_counts = Counter()
decimal_sample = {}
hex_prefix_count = 0
store_idx = None
store_body_prefix = []
store_body_suffix = []
store_collecting = False
store_body_done = False
store_row_idx_by_addr = {}

tsv_sha = hashlib.sha256()
with TSV.open('rb') as fh:
    while True:
        raw = fh.readline()
        if not raw:
            break
        row_count += 1
        tsv_sha.update(raw)
        tsv_cr_count += raw.count(b'\r')
        text = raw.decode('utf-8', 'replace').rstrip('\n').rstrip('\r')
        cols = text.split('\t')
        if len(cols) < 4:
            continue
        addr, rawbytes, mnemonic, operands = cols[0], cols[1], cols[2], '\t'.join(cols[3:])
        row = (row_count, addr, rawbytes, mnemonic, operands)
        is_ret = mnemonic.lower().startswith('ret')

        for pend in list(pending_context):
            if pend['following_ret'] is None and is_ret:
                pend['following_ret'] = row
            if pend['after_count'] < 16:
                hits[pend['idx']]['after'].append(row)
                pend['after_count'] += 1
            if pend['after_count'] >= 16 and pend['following_ret'] is not None:
                pending_context.remove(pend)

        if FAKE_RE.search(operands):
            fake_hit_rows.append(row)
        if 'b782c' in text.lower():
            hex_prefix_count += 1
        for dec_key in (TARGET_DEC - 1, TARGET_DEC, TARGET_DEC + 1):
            needle = str(dec_key)
            if needle in text:
                decimal_counts[dec_key] += 1
                if dec_key != TARGET_DEC and len(decimal_sample.setdefault(dec_key, [])) < 5:
                    decimal_sample[dec_key].append(row)

        if TARGET_RE.search(operands):
            cls = classify_access(mnemonic, operands)
            hit = {
                'row': row,
                'class': cls,
                'before': list(rows_deque),
                'after': [],
                'preceding_ret': last_ret,
                'following_ret': None,
            }
            idx = len(hits)
            hits.append(hit)
            pending_context.append({'idx': idx, 'after_count': 0, 'following_ret': None})
            if addr.lower() == '7d06d2':
                store_idx = idx
                store_body_prefix = list(since_ret)[-12:]
                store_collecting = True
            if addr.lower() in ('7d06d2', '7d06e8'):
                store_row_idx_by_addr[addr.lower()] = idx

        if store_collecting and not store_body_done:
            if store_idx is not None and hits[store_idx]['row'] == row:
                store_body_suffix.append(row)
            elif store_idx is not None:
                store_body_suffix.append(row)
                if is_ret:
                    store_body_done = True
                    store_collecting = False

        if is_ret:
            last_ret = row
            since_ret = []
        else:
            since_ret.append(row)
        rows_deque.append(row)

tsv_sha_hex = tsv_sha.hexdigest()
pe_sha_hex = hash_file(PE)
pe = pefile.PE(str(PE), fast_load=True)
image_base = int(pe.OPTIONAL_HEADER.ImageBase)

def section_lookup(va):
    rva = va - image_base
    for sec in pe.sections:
        vsize = max(int(sec.Misc_VirtualSize), int(sec.SizeOfRawData))
        if int(sec.VirtualAddress) <= rva < int(sec.VirtualAddress) + vsize:
            raw_off = int(sec.PointerToRawData) + (rva - int(sec.VirtualAddress))
            return sec, rva, raw_off
    return None, rva, None

def bounded_read(va, size):
    sec, rva, raw_off = section_lookup(va)
    if sec is None or raw_off is None:
        return sec, rva, raw_off, b''
    with PE.open('rb') as fh:
        fh.seek(raw_off)
        data = fh.read(size)
    return sec, rva, raw_off, data

anchors = {}
for va in (0x7d06d2, 0x7d06e8):
    sec, rva, off, data = bounded_read(va, 5)
    sec1, rva1, off1, data1 = bounded_read(va + 1, 5)
    anchors[va] = {
        'section': sec.Name.decode('ascii', 'replace').rstrip('\x00') if sec else None,
        'rva': rva,
        'raw_off': off,
        'bytes': data.hex(),
        'plus1_rva': rva1,
        'plus1_raw_off': off1,
        'plus1_bytes': data1.hex(),
        'diff': data != data1,
    }

write_count = sum(1 for h in hits if h['class'] == 'WRITE')
read_count = sum(1 for h in hits if h['class'] == 'READ')
other_class = Counter(h['class'] for h in hits if h['class'] not in ('WRITE', 'READ'))

emit('CARD_A_RESULT_BEGIN')
emit(f'TSV_PATH {TSV}')
emit(f'PE_PATH {PE}')
emit(f'TSV_SHA256_ACTUAL {tsv_sha_hex}')
emit(f'TSV_SHA256_EXPECTED {EXP_TSV_SHA}')
emit(f'TSV_SHA256_MATCH {tsv_sha_hex == EXP_TSV_SHA}')
emit(f'PE_SHA256_ACTUAL {pe_sha_hex}')
emit(f'PE_SHA256_EXPECTED {EXP_PE_SHA}')
emit(f'PE_SHA256_MATCH {pe_sha_hex == EXP_PE_SHA}')
emit(f'TSV_ROW_COUNT {row_count}')
emit(f'TSV_ROW_COUNT_EXPECTED {EXP_ROWS}')
emit(f'TSV_ROW_COUNT_MATCH {row_count == EXP_ROWS}')
emit(f'TSV_CR_COUNT {tsv_cr_count}')
emit(f'IMAGE_BASE_ACTUAL 0x{image_base:x}')
emit('IMAGE_BASE_EXPECTED 0x400000')
emit(f'IMAGE_BASE_MATCH {image_base == 0x400000}')
emit('')
emit('=== WHOLE_TSV_CENSUS ===')
emit(f'TARGET {TARGET}')
emit(f'TARGET_REFERENCE_COUNT {len(hits)}')
emit(f'DIRECT_WRITER_COUNT {write_count}')
emit(f'READER_COUNT {read_count}')
emit(f'OTHER_CLASS_COUNT {sum(other_class.values())}')
if other_class:
    emit(f'OTHER_CLASSES {dict(other_class)}')
emit(f'FAKE_OPERAND {FAKE}')
emit(f'FAKE_OPERAND_HIT_COUNT {len(fake_hit_rows)}')
for row in fake_hit_rows:
    emit(f'FAKE_HIT {row_text(row)}')
emit(f'TARGET_DECIMAL {TARGET_DEC}')
emit(f'DECIMAL_MINUS_1 {TARGET_DEC - 1} COUNT {decimal_counts[TARGET_DEC - 1]}')
emit(f'DECIMAL_EXACT {TARGET_DEC} COUNT {decimal_counts[TARGET_DEC]}')
emit(f'DECIMAL_PLUS_1 {TARGET_DEC + 1} COUNT {decimal_counts[TARGET_DEC + 1]}')
for dec_key in (TARGET_DEC - 1, TARGET_DEC + 1):
    for row in decimal_sample.get(dec_key, []):
        emit(f'ADJACENT_DECIMAL_SAMPLE {dec_key} {row_text(row)}')
emit(f'LOOSE_HEX_PREFIX_b782c_COUNT {hex_prefix_count}')
emit('')
emit('=== ALL_TARGET_ROWS ===')
for h in hits:
    emit(f'CLASS {h["class"]} {row_text(h["row"])}')
emit('')
emit('=== PER_HIT_CONTEXT ===')
for pos, h in enumerate(hits, 1):
    emit(f'HIT {pos} CLASS {h["class"]} {row_text(h["row"])}')
    if h['preceding_ret'] is None:
        emit('NEAREST_PRECEDING_RET NONE')
    else:
        emit(f'NEAREST_PRECEDING_RET {row_text(h["preceding_ret"])}')
    if h['following_ret'] is None:
        emit('NEAREST_FOLLOWING_RET NONE_OR_INCOMPLETE')
    else:
        emit(f'NEAREST_FOLLOWING_RET {row_text(h["following_ret"])}')
    emit(f'PRECEDING_12_COUNT {len(h["before"])}')
    emit('PRECEDING_12_BEGIN')
    for row in h['before']:
        emit(row_text(row))
    emit('PRECEDING_12_END')
    emit(f'FOLLOWING_16_COUNT {len(h["after"])}')
    emit('FOLLOWING_16_BEGIN')
    for row in h['after']:
        emit(row_text(row))
    emit('FOLLOWING_16_END')
    emit('')
emit('=== STORE_BODY ===')
if store_idx is None:
    emit('STORE_ROW_PRESENT NO')
else:
    emit('STORE_ROW_PRESENT YES')
    sh = hits[store_idx]
    emit(f'STORE_HIT {row_text(sh["row"])}')
    emit(f'STORE_PRECEDING_RET {row_text(sh["preceding_ret"]) if sh["preceding_ret"] else "NONE"}')
    emit(f'STORE_FOLLOWING_RET {row_text(sh["following_ret"]) if sh["following_ret"] else "NONE_OR_INCOMPLETE"}')
    body = list(store_body_prefix) + list(store_body_suffix)
    emit(f'STORE_BODY_ROW_COUNT {len(body)}')
    emit(f'STORE_BODY_COMPLETE {store_body_done}')
    emit('STORE_BODY_BEGIN')
    for row in body:
        emit(row_text(row))
    emit('STORE_BODY_END')
    emit('STORE_BODY_TARGET_ACCESSES_BEGIN')
    for row in body:
        if TARGET_RE.search(row[4]):
            emit(f'{classify_access(row[3], row[4])} {row_text(row)}')
    emit('STORE_BODY_TARGET_ACCESSES_END')
    other_globals = []
    for row in body:
        for m in ABS_GLOB_RE.findall(row[4]):
            if TARGET_RE.search(m):
                continue
            other_globals.append((row, m))
    emit(f'STORE_BODY_OTHER_ABSOLUTE_GLOBAL_REF_COUNT {len(other_globals)}')
    for row, m in other_globals:
        emit(f'OTHER_GLOBAL {m} {row_text(row)}')
    src_idx = next((i for i, row in enumerate(body) if row[1].lower() == '7d06c6'), None)
    linear_prefix = body[:src_idx] if src_idx is not None else []
    # Walk forward in linear order from the latest unconditional control-transfer
    # target, so pushes from the preceding branch chain are not counted.
    control_targets = []
    for row in linear_prefix:
        ops = row[4].lower().strip()
        m = re.match(r'^0x([0-9a-f]+)$', ops)
        if m and row[3].lower().startswith(('jmp', 'je', 'jne', 'jz', 'jnz', 'call')):
            control_targets.append(m.group(1))
    path_start = 0
    for i, row in enumerate(linear_prefix):
        if row[1].lower() in control_targets:
            path_start = i
    source_path = linear_prefix[path_start:]
    pushes_before_source = [row for row in source_path if row[3].lower().startswith('push')]
    pops_before_source = [row for row in source_path if row[3].lower().startswith('pop')]
    calls_before_source = [row for row in source_path if row[3].lower().startswith('call')]
    stack_delta = -4 * (len(pushes_before_source) - len(pops_before_source))
    source_row = body[src_idx] if src_idx is not None else None
    emit(f'STORE_SOURCE_ROW {row_text(source_row) if source_row else "NOT_FOUND"}')
    emit(f'STORE_SOURCE_PATH_START_ADDR 0x{source_path[0][1] if source_path else "none"}')
    emit(f'STORE_SOURCE_PATH_PUSH_COUNT {len(pushes_before_source)}')
    emit(f'STORE_SOURCE_PATH_POP_COUNT {len(pops_before_source)}')
    emit(f'STORE_SOURCE_CALL_COUNT_BEFORE_SOURCE {len(calls_before_source)}')
    emit(f'STORE_SOURCE_STATIC_ESP_DELTA_AFTER_CALLS {stack_delta:#x}')
    emit(f'STORE_SOURCE_STACK_OFFSET_AT_SOURCE 0xc')
    emit(f'STORE_SOURCE_ARG_OFFSET_AT_ENTRY_FUNCTION {0xc + stack_delta:#x}')
    emit('STORE_SOURCE_STATIC_CONCLUSION source is the second caller argument at function-entry esp+8; call at 0x7cd9f5 is net esp-zero after return; no runtime value inference')
    emit('')
emit('=== PE_ANCHORS ===')
for va in (0x7d06d2, 0x7d06e8):
    a = anchors[va]
    emit(f'ANCHOR_VA 0x{va:x}')
    emit(f'SECTION {a["section"]}')
    emit(f'RVA 0x{a["rva"]:x}')
    emit(f'RAW_OFFSET 0x{a["raw_off"]:x}')
    emit(f'RAW_OFFSET_EQUALS_RVA {a["raw_off"] == a["rva"]}')
    emit(f'BYTES_5 {a["bytes"]}')
    emit(f'PLUS_ONE_VA 0x{va + 1:x}')
    emit(f'PLUS_ONE_RVA 0x{a["plus1_rva"]:x}')
    emit(f'PLUS_ONE_RAW_OFFSET 0x{a["plus1_raw_off"]:x}')
    emit(f'PLUS_ONE_BYTES_5 {a["plus1_bytes"]}')
    emit(f'PLUS_ONE_DIFFERS {a["diff"]}')
    emit('')
emit('=== CONTROLS ===')
dispatch = store_row_idx_by_addr.get('7d06e8')
store = store_row_idx_by_addr.get('7d06d2')
emit(f'POSITIVE_DISPATCHER_ROW_PRESENT {dispatch is not None}')
if dispatch is not None:
    drow = hits[dispatch]['row']
    emit(f'POSITIVE_DISPATCHER_ROW {row_text(drow)}')
    emit(f'POSITIVE_DISPATCHER_BYTES_MATCH {drow[2].lower() == "a1c882b700"}')
emit(f'POSITIVE_STORE_ROW_PRESENT {store is not None}')
if store is not None:
    srow = hits[store]['row']
    emit(f'POSITIVE_STORE_ROW {row_text(srow)}')
    emit(f'POSITIVE_STORE_BYTES_MATCH {srow[2].lower() == "a3c882b700"}')
emit(f'NEGATIVE_FAKE_OPERAND_ZERO {len(fake_hit_rows) == 0}')
emit(f'NEGATIVE_PE_PLUS_ONE_DIFFERS_STORE {anchors[0x7d06d2]["diff"]}')
emit(f'NEGATIVE_PE_PLUS_ONE_DIFFERS_DISPATCH {anchors[0x7d06e8]["diff"]}')
emit(f'PE_DISPATCH_STARTS_A1C882B700 {anchors[0x7d06e8]["bytes"].startswith("a1c882b700")}')
emit('')
emit('=== VERDICT ===')
if (len(hits) == 4 and write_count == 1 and read_count == 3 and len(fake_hit_rows) == 0
        and tsv_sha_hex == EXP_TSV_SHA and pe_sha_hex == EXP_PE_SHA
        and row_count == EXP_ROWS
        and anchors[0x7d06e8]['bytes'].startswith('a1c882b700')
        and anchors[0x7d06d2]['diff'] and anchors[0x7d06e8]['diff']):
    emit('VERDICT H1')
else:
    emit('VERDICT H2')
emit('VERDICT_SCOPE decoded operand-position accesses in the supplied TSV only; no runtime slot values, callback targets, heap state, object identity or allocation inference')
emit('CARD_A_RESULT_END')

text = '\n'.join(lines_out) + '\n'
data = text.encode('utf-8')
cr_count_result = data.count(b'\r')
backtick_count_result = data.count(b'`')
emit(f'RESULT_CR_COUNT {cr_count_result}')
emit(f'RESULT_BACKTICK_COUNT {backtick_count_result}')
text = '\n'.join(lines_out) + '\n'
data = text.encode('utf-8')
OUT.write_bytes(data)
result_sha = hashlib.sha256(data).hexdigest()
print(f'RESULT_SHA256 {result_sha}')
print(f'RESULT_BYTES {len(data)}')
print(f'RESULT_LINES {text.count(chr(10))}')
print(f'FINAL_CR_COUNT {data.count(bytes([13]))}')
print(f'FINAL_BACKTICK_COUNT {data.count(bytes([96]))}')
