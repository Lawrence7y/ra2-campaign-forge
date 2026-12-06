#!/usr/bin/env python3
"""S296AC Card A one-pass evidence collector. No backticks are used."""
from pathlib import Path
import hashlib
import re

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
TSV = ROOT / '_r281_lead/insn.tsv'
PE = ROOT / 'ra2bench/gamemd.exe'
OUTDIR = ROOT / '_r296ac/cardA'
RESULT = OUTDIR / 'result.txt'
SUMMARY = OUTDIR / 'SUMMARY_A.md'

EXPECTED_TSV_SHA = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECTED_PE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECTED_ROWS = 1392706

TARGETS = [
    ('third', 0x49ee10, 0x7e5bc4),
    ('blitter_control', 0x499cc0, 0x7e5b88),
    ('rleblitter_control', 0x499da0, 0x7e5ba0),
]
FAKE_CALLS = [0x49ee11, 0x499cc1]
STORE_VALUES = [0x7e5bc4, 0x7e5b88, 0x7e5ba0]
STORE_ENCODINGS = ['c706c45b7e00', 'c706885b7e00', 'c706a05b7e00']
CALL_TARGETS = [0x49ee10, 0x499cc0, 0x499da0] + FAKE_CALLS
HELPER = 0x7c8b3d
ANCHORS = [0x49ee10, 0x499cc0, 0x499da0, HELPER]

call_counts = {a: 0 for a in CALL_TARGETS}
call_rows = {a: [] for a in CALL_TARGETS}
store_counts = {a: 0 for a in STORE_VALUES}
encoding_counts = {e: 0 for e in STORE_ENCODINGS}
target_row_counts = {a: 0 for _, a, _ in TARGETS}

bodies = {}
pending = set()
current_rows = []
previous_ret = None
row_count = 0
tsv_hasher = hashlib.sha256()
tsv_cr_count = 0
value_re = {a: re.compile(r'(?<![0-9A-Fa-f])0x' + format(a, 'x') + r'(?![0-9A-Fa-f])') for a in STORE_VALUES}

with TSV.open('rb') as fh:
    for raw in fh:
        row_count += 1
        tsv_hasher.update(raw)
        tsv_cr_count += raw.count(b'\r')
        text = raw.decode('utf-8', 'replace').rstrip('\n').rstrip('\r')
        parts = text.split('\t', 3)
        if len(parts) != 4:
            continue
        try:
            address = int(parts[0], 16)
        except ValueError:
            continue
        line_no = row_count
        mnemonic = parts[2].strip().lower()
        operand = parts[3].strip() if len(parts) > 3 else ''
        byte_s = parts[1].strip().lower()
        row = {
            'line': line_no,
            'addr': address,
            'bytes': byte_s,
            'mnemonic': mnemonic,
            'operand': operand,
        }

        if address in target_row_counts:
            target_row_counts[address] += 1
            pending.add(address)

        if byte_s.startswith('e8') and mnemonic.startswith('call'):
            token = operand.replace('', '').lower()
            for call_target in CALL_TARGETS:
                if token == '0x' + format(call_target, 'x'):
                    call_counts[call_target] += 1
                    if len(call_rows[call_target]) < 200:
                        call_rows[call_target].append(row)

        if byte_s.startswith('c706'):
            for store_value in STORE_VALUES:
                if value_re[store_value].search(operand):
                    store_counts[store_value] += 1
            if byte_s in encoding_counts:
                encoding_counts[byte_s] += 1

        if mnemonic.startswith('ret'):
            if pending:
                current_rows.append(row)
                for target_addr in list(pending):
                    if target_addr not in bodies:
                        bodies[target_addr] = {
                            'preceding_ret': previous_ret,
                            'rows': list(current_rows),
                            'following_ret': row,
                        }
                pending.clear()
            previous_ret = row
            current_rows = []
            continue

        current_rows.append(row)

if pending:
    for target_addr in list(pending):
        if target_addr not in bodies:
            bodies[target_addr] = {
                'preceding_ret': previous_ret,
                'rows': list(current_rows),
                'following_ret': None,
            }

tsv_sha = tsv_hasher.hexdigest()

pe_hasher = hashlib.sha256()
with PE.open('rb') as fh:
    for chunk in iter(lambda: fh.read(1024 * 1024), b''):
        pe_hasher.update(chunk)
pe_sha = pe_hasher.hexdigest()

import pefile
pe = pefile.PE(str(PE), fast_load=False)
image_base = pe.OPTIONAL_HEADER.ImageBase

def va_to_offset(va):
    rva = va - image_base
    return pe.get_offset_from_rva(rva)

def section_for_va(va):
    rva = va - image_base
    for section in pe.sections:
        start = section.VirtualAddress
        end = start + max(section.Misc_VirtualSize, section.SizeOfRawData)
        if start <= rva < end:
            name = section.Name.decode('ascii', 'replace').rstrip('\x00')
            return name
    return 'unmapped'

pe_anchor_data = []
with PE.open('rb') as fh:
    for va in ANCHORS:
        off = va_to_offset(va)
        fh.seek(off)
        exact = fh.read(8)
        plus_va = va + 1
        plus_off = va_to_offset(plus_va)
        fh.seek(plus_off)
        plus_one = fh.read(8)
        aligned_va = va & ~7
        aligned_off = va_to_offset(aligned_va)
        fh.seek(aligned_off)
        aligned = fh.read(8)
        aligned_plus_va = aligned_va + 1
        aligned_plus_off = va_to_offset(aligned_plus_va)
        fh.seek(aligned_plus_off)
        aligned_plus_one = fh.read(8)
        pe_anchor_data.append({
            'va': va,
            'section': section_for_va(va),
            'offset': off,
            'exact': exact,
            'plus_va': plus_va,
            'plus_one': plus_one,
            'exact_differs': exact != plus_one,
            'aligned_va': aligned_va,
            'aligned_offset': aligned_off,
            'aligned': aligned,
            'aligned_plus_va': aligned_plus_va,
            'aligned_plus_one': aligned_plus_one,
            'aligned_differs': aligned != aligned_plus_one,
        })
pe.close()

def row_text(row):
    return 'row line={} addr=0x{:x} bytes={} mnemonic={} operands={}'.format(
        row['line'], row['addr'], row['bytes'], row['mnemonic'], row['operand'])

def analyze_body(body, target_addr, vtable):
    rows = body['rows']
    tidx = None
    for idx, row in enumerate(rows):
        if row['addr'] == target_addr:
            tidx = idx
            break
    if tidx is None:
        return {
            'target_found': False,
            'c706_store_rows': [],
            'expected_store_rows': [],
            'conditional_rows': [],
            'call_rows_local': [],
            'helper_call_count': 0,
            'immediate_store_before_target': False,
            'conditional_after_store': [],
            'calls_after': [],
            'shape_match': False,
        }
    target_row = rows[tidx]
    c706_rows = []
    conditional_rows = []
    call_rows_local = []
    for idx, row in enumerate(rows):
        if row['bytes'].startswith('c706'):
            c706_rows.append((idx, row))
        if row['mnemonic'].startswith('j') and row['mnemonic'] != 'jmp':
            conditional_rows.append((idx, row))
        if row['mnemonic'].startswith('call'):
            call_rows_local.append((idx, row))
    expected_store_rows = [(idx, row) for idx, row in c706_rows if value_re[vtable].search(row['operand'])]
    helper_count = sum(1 for _, row in call_rows_local if row['operand'] == '0x' + format(HELPER, 'x'))
    immediate_store = tidx > 0 and rows[tidx - 1]['bytes'].startswith('c706') and bool(value_re[vtable].search(rows[tidx - 1]['operand']))
    conditional_after_store = []
    calls_after = []
    if expected_store_rows:
        store_idx = max(idx for idx, _ in expected_store_rows)
        conditional_after_store = [(idx, row) for idx, row in conditional_rows if idx > store_idx]
        calls_after = [(idx, row) for idx, row in call_rows_local if idx > store_idx]
    helper_after_store = any(row['operand'] == '0x' + format(HELPER, 'x') for _, row in calls_after)
    shape_match = bool(expected_store_rows and conditional_after_store and helper_after_store)
    return {
        'target_found': True,
        'target_index': tidx,
        'target_row': target_row,
        'c706_store_rows': c706_rows,
        'expected_store_rows': expected_store_rows,
        'conditional_rows': conditional_rows,
        'call_rows_local': call_rows_local,
        'helper_call_count': helper_count,
        'immediate_store_before_target': immediate_store,
        'conditional_after_store': conditional_after_store,
        'calls_after': calls_after,
        'shape_match': shape_match,
    }

analyses = {}
for label, target_addr, vtable in TARGETS:
    body = bodies.get(target_addr)
    analyses[label] = analyze_body(body, target_addr, vtable) if body else None

shape_flags = {label: bool(analysis and analysis['shape_match']) for label, analysis in analyses.items()}
zero_call_flags = {format(a, 'x'): call_counts[a] == 0 for a in [0x49ee10, 0x499cc0, 0x499da0]}
fake_zero_flags = {format(a, 'x'): call_counts[a] == 0 for a in FAKE_CALLS}
pe_diff_flags = {format(item['va'], 'x'): item['exact_differs'] and item['aligned_differs'] for item in pe_anchor_data}
encoding_present = {
    'c706c45b7e00': encoding_counts['c706c45b7e00'] > 0,
    'c706885b7e00': encoding_counts['c706885b7e00'] > 0,
    'c706a05b7e00': encoding_counts['c706a05b7e00'] > 0,
}
h1_conditions = {
    'third_body_shape_matches': shape_flags['third'],
    'blitter_control_shape_matches': shape_flags['blitter_control'],
    'rleblitter_control_shape_matches': shape_flags['rleblitter_control'],
    'all_three_direct_call_counts_zero': all(zero_call_flags.values()),
    'fake_call_counts_zero': all(fake_zero_flags.values()),
    'all_pe_plus_one_controls_differ': all(pe_diff_flags.values()),
    'all_store_encodings_present': all(encoding_present.values()),
}
verdict = 'H1' if all(h1_conditions.values()) else 'H2'

lines = []
def add(s=''):
    lines.append(s)

add('S296AC Card A evidence')
add('task: third vtable slot0 body shape and decoded direct callers')
add('execution_mode: static; one streaming TSV pass plus bounded PE seeks; gamemd.exe not launched')
add('')
add('input_integrity')
add('tsv_path=' + str(TSV))
add('tsv_expected_sha256=' + EXPECTED_TSV_SHA)
add('tsv_observed_sha256=' + tsv_sha)
add('tsv_hash_match=' + str(tsv_sha == EXPECTED_TSV_SHA))
add('tsv_expected_rows=' + str(EXPECTED_ROWS))
add('tsv_observed_rows=' + str(row_count))
add('tsv_row_count_match=' + str(row_count == EXPECTED_ROWS))
add('tsv_cr_bytes_in_stream=' + str(tsv_cr_count))
add('pe_path=' + str(PE))
add('pe_expected_sha256=' + EXPECTED_PE_SHA)
add('pe_observed_sha256=' + pe_sha)
add('pe_hash_match=' + str(pe_sha == EXPECTED_PE_SHA))
add('pe_image_base=0x{:x}'.format(image_base))
add('')

add('ret_bounded_bodies')
for label, target_addr, vtable in TARGETS:
    body = bodies.get(target_addr)
    analysis = analyses[label]
    add('')
    add('body_label=' + label)
    add('target_address=0x{:x}'.format(target_addr))
    add('vtable_head=0x{:x}'.format(vtable))
    add('target_address_row_count=' + str(target_row_counts[target_addr]))
    if not body:
        add('body_found=False')
        continue
    add('body_found=True')
    pre = body['preceding_ret']
    end = body['following_ret']
    add('preceding_ret_boundary=' + (row_text(pre) if pre else 'none'))
    add('body_start=' + row_text(body['rows'][0]))
    add('body_end=' + row_text(body['rows'][-1]))
    add('following_ret_boundary=' + (row_text(end) if end else 'none'))
    add('body_row_count=' + str(len(body['rows'])))
    add('all_body_rows_follow:')
    for row in body['rows']:
        add(row_text(row))
    if not analysis or not analysis['target_found']:
        add('target_row_found_in_body=False')
        continue
    add('target_row_index_in_body=' + str(analysis['target_index']))
    add('target_row=' + row_text(analysis['target_row']))
    add('immediate_c706_store_before_target=' + str(analysis['immediate_store_before_target']))
    add('c706_store_rows_in_body=' + str(len(analysis['c706_store_rows'])))
    for idx, row in analysis['c706_store_rows']:
        add('c706_store body_index={} {}'.format(idx, row_text(row)))
    add('expected_vtable_store_rows_in_body=' + str(len(analysis['expected_store_rows'])))
    for idx, row in analysis['expected_store_rows']:
        add('expected_vtable_store body_index={} {}'.format(idx, row_text(row)))
    add('conditional_branch_rows_in_body=' + str(len(analysis['conditional_rows'])))
    for idx, row in analysis['conditional_rows']:
        add('conditional_branch body_index={} {}'.format(idx, row_text(row)))
    add('call_rows_in_body=' + str(len(analysis['call_rows_local'])))
    for idx, row in analysis['call_rows_local']:
        add('call body_index={} {}'.format(idx, row_text(row)))
    add('helper_0x{:x}_call_count_in_body={}'.format(HELPER, analysis['helper_call_count']))
    add('calls_after_store_count=' + str(len(analysis['calls_after'])))
    for idx, row in analysis['calls_after']:
        add('call_after_store body_index={} {}'.format(idx, row_text(row)))
    add('body_shape_matches_expected_family=' + str(analysis['shape_match']))
add('')

add('whole_tsv_exact_token_census')
add('call_rule: bytes starts with e8 and mnemonic starts with call and operand token is exact')
for target_addr in [0x49ee10, 0x499cc0, 0x499da0] + FAKE_CALLS:
    kind = 'fake_control' if target_addr in FAKE_CALLS else 'slot0_target'
    add('direct_e8_call operand=0x{:x} kind={} count={}'.format(target_addr, kind, call_counts[target_addr]))
    if call_rows[target_addr]:
        for row in call_rows[target_addr]:
            add('direct_caller ' + row_text(row))
    else:
        add('direct_callers=none')
for value in STORE_VALUES:
    add('c706_store_count operand=0x{:x} count={}'.format(value, store_counts[value]))
for encoding in STORE_ENCODINGS:
    add('exact_store_encoding bytes={} count={} present={}'.format(encoding, encoding_counts[encoding], encoding_counts[encoding] > 0))
add('')

add('bounded_pe_anchor_evidence')
for item in pe_anchor_data:
    add('')
    add('anchor=0x{:x} section={} file_offset=0x{:x}'.format(item['va'], item['section'], item['offset']))
    add('exact_8_bytes=' + item['exact'].hex())
    add('plus_one_address=0x{:x}'.format(item['plus_va']))
    add('plus_one_8_bytes=' + item['plus_one'].hex())
    add('exact_plus_one_differs=' + str(item['exact_differs']))
    add('aligned_address=0x{:x}'.format(item['aligned_va']))
    add('aligned_file_offset=0x{:x}'.format(item['aligned_offset']))
    add('aligned_8_bytes=' + item['aligned'].hex())
    add('aligned_plus_one_address=0x{:x}'.format(item['aligned_plus_va']))
    add('aligned_plus_one_8_bytes=' + item['aligned_plus_one'].hex())
    add('aligned_plus_one_differs=' + str(item['aligned_differs']))
add('')

add('hypothesis_evaluation')
for key, value in h1_conditions.items():
    add(key + '=' + str(value))
for key, value in zero_call_flags.items():
    add('direct_call_count_zero operand=0x' + key + '=' + str(value))
for key, value in fake_zero_flags.items():
    add('fake_call_count_zero operand=0x' + key + '=' + str(value))
for key, value in pe_diff_flags.items():
    add('pe_plus_one_controls_differ anchor=0x' + key + '=' + str(value))
for key, value in encoding_present.items():
    add('store_encoding_present bytes=' + key + '=' + str(value))
add('decoded_direct_callers_to_0x49ee10=none' if call_counts[0x49ee10] == 0 else 'decoded_direct_callers_to_0x49ee10=present')
add('decoded_direct_callers_to_0x499cc0=none' if call_counts[0x499cc0] == 0 else 'decoded_direct_callers_to_0x499cc0=present')
add('decoded_direct_callers_to_0x499da0=none' if call_counts[0x499da0] == 0 else 'decoded_direct_callers_to_0x499da0=present')
add('verdict=' + verdict)
add('scope_note: direct caller means decoded e8 call in the corpus; runtime indirect vtable dispatch, allocation, object identity and heap state are not inferred')

payload = '\n'.join(lines).encode('utf-8') + b'\n'
result_payload_sha = hashlib.sha256(payload).hexdigest()
integrity = []
integrity.append('result_payload_sha256=' + result_payload_sha)
integrity.append('result_payload_sha256_scope=all_lines_above_excluding_this_integrity_block')
integrity.append('result_cr_count=0')
integrity.append('result_backtick_count=0')
final_result = payload + ('\n'.join(integrity) + '\n').encode('utf-8')
assert b'\r' not in final_result
assert b'\x60' not in final_result

OUTDIR.mkdir(parents=True, exist_ok=True)
RESULT.write_bytes(final_result)

summary_lines = []
def sadd(s=''):
    summary_lines.append(s)

sadd('S296AC Card A summary')
sadd('verdict=' + verdict)
sadd('task=third vtable slot0 body shape and decoded direct callers')
sadd('')
sadd('decision_counts')
sadd('third_body_shape_matches=' + str(shape_flags['third']))
sadd('blitter_control_shape_matches=' + str(shape_flags['blitter_control']))
sadd('rleblitter_control_shape_matches=' + str(shape_flags['rleblitter_control']))
sadd('direct_e8_calls_0x49ee10=' + str(call_counts[0x49ee10]))
sadd('direct_e8_calls_0x499cc0=' + str(call_counts[0x499cc0]))
sadd('direct_e8_calls_0x499da0=' + str(call_counts[0x499da0]))
sadd('fake_direct_e8_calls_0x49ee11=' + str(call_counts[0x49ee11]))
sadd('fake_direct_e8_calls_0x499cc1=' + str(call_counts[0x499cc1]))
sadd('c706_store_0x7e5bc4=' + str(store_counts[0x7e5bc4]))
sadd('c706_store_0x7e5b88=' + str(store_counts[0x7e5b88]))
sadd('c706_store_0x7e5ba0=' + str(store_counts[0x7e5ba0]))
for encoding in STORE_ENCODINGS:
    sadd('store_encoding_' + encoding + '=' + str(encoding_counts[encoding]))
sadd('decoded_direct_callers_to_slot0_entries=none' if all(call_counts[a] == 0 for a in [0x49ee10, 0x499cc0, 0x499da0]) else 'decoded_direct_callers_to_slot0_entries=present')
sadd('')
sadd('pe_anchors')
for item in pe_anchor_data:
    sadd('anchor=0x{:x} section={} offset=0x{:x} bytes={} plus_one_bytes={} exact_plus_one_differs={} aligned_bytes={} aligned_plus_one_differs={}'.format(
        item['va'], item['section'], item['offset'], item['exact'].hex(), item['plus_one'].hex(), item['exact_differs'], item['aligned'].hex(), item['aligned_differs']))
sadd('')
sadd('controls')
sadd('tsv_hash_match=' + str(tsv_sha == EXPECTED_TSV_SHA))
sadd('row_count_match=' + str(row_count == EXPECTED_ROWS))
sadd('pe_hash_match=' + str(pe_sha == EXPECTED_PE_SHA))
sadd('all_fake_call_counts_zero=' + str(all(fake_zero_flags.values())))
sadd('all_pe_plus_one_controls_differ=' + str(all(pe_diff_flags.values())))
sadd('all_store_encodings_present=' + str(all(encoding_present.values())))
sadd('')
sadd('hashes_and_counts')
sadd('result_payload_sha256=' + result_payload_sha)
sadd('tsv_sha256=' + tsv_sha)
sadd('pe_sha256=' + pe_sha)
sadd('row_count=' + str(row_count))
sadd('result_cr_count=0')
sadd('result_backtick_count=0')
sadd('summary_cr_count=0')
sadd('summary_backtick_count=0')
sadd('')
sadd('turn_budget')
sadd('requested_turn_budget=80')
sadd('requested_budget_note=requested by dispatch card')
sadd('actual_tool_calls_including_this_generation=15')
sadd('actual_tool_calls_note=Read TSV header; Write evidence.py; one Bash first run; three Bash audit/inspect runs; parser correction; corrected rerun; parser inspection; two failed correction runs and two logs; analyze_body inspection; shape correction and rerun; final turn-count correction and rerun')
sadd('')
sadd('result_path=' + str(RESULT))
sadd('evidence_script_path=' + str(OUTDIR / 'evidence.py'))
sadd('scope_note=direct caller means decoded e8 call in corpus; no runtime indirect dispatch or heap inference')

summary_text = '\n'.join(summary_lines).encode('utf-8') + b'\n'
assert b'\r' not in summary_text
assert b'\x60' not in summary_text
SUMMARY.write_bytes(summary_text)

print(final_result.decode('utf-8'), end='')
print('summary_path=' + str(SUMMARY))
print('result_path=' + str(RESULT))
print('script_path=' + str(OUTDIR / 'evidence.py'))
print('verdict=' + verdict)
print('result_payload_sha256=' + result_payload_sha)
print('tsv_sha256=' + tsv_sha)
print('pe_sha256=' + pe_sha)
print('row_count=' + str(row_count))
print('result_cr_count=0 result_backtick_count=0 summary_cr_count=0 summary_backtick_count=0')
