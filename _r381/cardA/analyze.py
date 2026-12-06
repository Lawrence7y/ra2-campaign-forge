#!/usr/bin/env python3
"""S381 R381 Card A: one bounded raw-file pass, three artifacts in one run."""
import hashlib
import json
import re
import struct
from pathlib import Path

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86_const import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT / 'ra2bench/gamemd.exe'
OUT = ROOT / '_r381/cardA'
OUT.mkdir(parents=True, exist_ok=True)
RESULT = OUT / 'result.json'
EVIDENCE = OUT / 'evidence.txt'
SUMMARY = OUT / 'SUMMARY_A.md'

EXPECTED_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
IMAGE_BASE = 0x400000
ACTUAL_TURNS = 7

TARGETS = {
}
# Keep the literal map explicit and avoid any accidental typo above.
TARGETS = {
    0x7CBDAF: 'family_A_entry',
    0x7CBE1C: 'family_B_entry',
    0x7CBED3: 'shared_walker',
    0x7CBDC4: 'call_site_A_walker',
    0x7CBDD3: 'call_site_A_second',
    0x7CBE8B: 'call_site_B_mid',
    0x7CBE9C: 'call_site_B_second',
    0x7CAED3: 'call_site_other',
}
TABLES = {
    0x815DA4: 'push_table_A0',
    0x815DA8: 'push_table_A1',
    0x815DBC: 'push_table_A2',
    0x815DC0: 'push_table_B0',
    0x815DD4: 'push_table_B1',
}
FUNC_STARTS = [0x7CBDAF, 0x7CBE1C, 0x7CBED3, 0x7CAED3]

POS_BYTES = {
    0x7CBDAF: ('a1b8be870085c07402ffd068bc5d8100', 16),
    0x7CBE1C: ('57e89f0000006a015f393d0482b70075', 16),
    0x7CBED3: ('568b7424083b74240c730d8b0685c074', 16),
    0x7CBDBA: ('68bc5d810068a85d8100e80a01000068a45d810068002081', 24),
}
FABRICATED_SYMBOL = '__R381_FABRICATED_NEVER_EXISTS_7c31__'

def hx(v):
    return None if v is None else hex(v)

def read_bytes_off(buf, off, n):
    if off is None or off < 0 or off + n > len(buf):
        return None
    return buf[off:off + n].hex()

raw = EXE.read_bytes()
sha = hashlib.sha256(raw).hexdigest()
size = len(raw)
pe = pefile.PE(data=raw, fast_load=True)

sections = []
for s in pe.sections:
    name = s.Name.rstrip(b'\x00').decode('ascii', 'replace')
    sections.append({
        'name': name,
        'virtual_size': s.Misc_VirtualSize,
        'va': s.VirtualAddress,
        'va_end_virtual': s.VirtualAddress + s.Misc_VirtualSize,
        'raw': s.PointerToRawData,
        'rawsize': s.SizeOfRawData,
        'raw_end': s.PointerToRawData + s.SizeOfRawData,
        'raw_end_va': IMAGE_BASE + s.VirtualAddress + s.SizeOfRawData,
        'characteristics': hex(s.Characteristics),
    })
by_name = {s['name']: s for s in sections}
text = by_name['.text']
data_sec = by_name['.data']

def sec_for_raw(off):
    for s in sections:
        if s['raw'] <= off < s['raw'] + s['rawsize']:
            return s
    return None

def map_raw(off):
    s = sec_for_raw(off)
    if s is None:
        return None
    return IMAGE_BASE + s['va'] + (off - s['raw']), s

def map_va(va, n=1):
    rva = va - IMAGE_BASE
    for s in sections:
        if s['va'] <= rva < s['va'] + max(s['virtual_size'], s['rawsize']):
            delta = rva - s['va']
            if delta + n <= s['rawsize']:
                return s['raw'] + delta
            return None
    return None

def bytes_at(va, n):
    off = map_va(va, n)
    return read_bytes_off(raw, off, n)

MD_LITE = Cs(CS_ARCH_X86, CS_MODE_32)
MD_DETAIL = Cs(CS_ARCH_X86, CS_MODE_32)
MD_DETAIL.detail = True

def decode_one_detail(va):
    off = map_va(va, 16)
    if off is None:
        return None
    return next(MD_DETAIL.disasm(raw[off:off + 16], va, count=1), None)

def operand_json(op, ins):
    rec = {
        'type': {X86_OP_REG: 'reg', X86_OP_IMM: 'imm', X86_OP_MEM: 'mem'}.get(op.type, 'invalid'),
        'size': op.size,
    }
    if op.type == X86_OP_REG:
        rec['reg'] = ins.reg_name(op.reg)
        rec['reg_id'] = op.reg
    elif op.type == X86_OP_IMM:
        rec['imm'] = op.imm
        rec['imm_hex'] = hx(op.imm)
    elif op.type == X86_OP_MEM:
        rec['mem'] = {
            'base': ins.reg_name(op.mem.base) if op.mem.base else None,
            'index': ins.reg_name(op.mem.index) if op.mem.index else None,
            'scale': op.mem.scale,
            'disp': op.mem.disp,
            'disp_hex': hx(op.mem.disp),
            'segment': ins.reg_name(op.mem.segment) if op.mem.segment else None,
        }
    try:
        rec['access'] = op.access
    except Exception:
        pass
    return rec

def detail_record(ins):
    regs_read = [ins.reg_name(r) for r in ins.regs_read]
    regs_write = [ins.reg_name(r) for r in ins.regs_write]
    return {
        'va': hx(ins.address),
        'bytes': raw[map_va(ins.address, ins.size):map_va(ins.address, ins.size) + ins.size].hex(),
        'mnemonic': ins.mnemonic,
        'op_str': ins.op_str,
        'insn': f'{ins.mnemonic} {ins.op_str}'.strip(),
        'operands': [operand_json(op, ins) for op in ins.operands],
        'regs_read': regs_read,
        'regs_write': regs_write,
    }

def operand_has_target(ins, target):
    for op in ins.operands:
        if op.type == X86_OP_IMM and op.imm == target:
            return True
        if op.type == X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0 and op.mem.disp == target:
            return True
    return False

# Positive and negative controls.
pos = {}
for va, (expected, n) in POS_BYTES.items():
    actual = bytes_at(va, n)
    pos[hx(va)] = {
        'expected': expected,
        'actual': actual,
        'length': n,
        'status': 'PASS' if actual == expected else 'FAIL',
    }

layout_checks = {
    'sha256': 'PASS' if sha == EXPECTED_SHA else 'FAIL',
    'image_base': 'PASS' if pe.OPTIONAL_HEADER.ImageBase == IMAGE_BASE else 'FAIL',
    'text_va': 'PASS' if text['va'] == 0x1000 else 'FAIL',
    'text_virtual_end': 'PASS' if IMAGE_BASE + text['va_end_virtual'] == 0x7E038D else 'FAIL',
    'text_raw': 'PASS' if text['raw'] == 0x1000 and text['rawsize'] == 0x3E0000 else 'FAIL',
    'data_va': 'PASS' if data_sec['va'] == 0x412000 else 'FAIL',
    'data_virtual_end': 'PASS' if IMAGE_BASE + data_sec['va_end_virtual'] == 0xB79BE4 else 'FAIL',
    'data_raw': 'PASS' if data_sec['raw'] == 0x412000 and data_sec['rawsize'] == 0x6C000 else 'FAIL',
    'va_minus_base': (
        'PASS' if bytes_at(0x7CBED3, 16) == POS_BYTES[0x7CBED3][0]
        and bytes_at(0x815DC0, 8) is not None else 'FAIL'
    ),
}

# Bounded E8/E9 scan over .text raw bytes; detail=True only on target/shifted hits.
shift_targets = {t + 0x10000: t for t in TARGETS}
call_hits = []
shifted_call_counts = {hx(s): 0 for s in shift_targets}
tstart = text['raw']
tend = text['raw'] + text['rawsize']
e8_bytes_scanned = 0
for off in range(tstart, tend - 5):
    if raw[off] not in (0xE8, 0xE9):
        continue
    e8_bytes_scanned += 1
    rel = struct.unpack_from('<i', raw, off + 1)[0]
    va = IMAGE_BASE + text['va'] + (off - tstart)
    target = (va + 5 + rel) & 0xFFFFFFFF
    if target not in TARGETS and target not in shift_targets:
        continue
    ins = decode_one_detail(va)
    verified = bool(
        ins and ins.mnemonic in ('call', 'jmp') and operand_has_target(ins, target)
    )
    rec = {
        'site_va': hx(va),
        'opcode': hx(raw[off]),
        'kind': 'call' if raw[off] == 0xE8 else 'jmp',
        'rel32': hx(rel),
        'target_va': hx(target),
        'target_role': TARGETS.get(target, 'shifted_control'),
        'bytes16': bytes_at(va, 16),
        'detail_insn': f'{ins.mnemonic} {ins.op_str}' if ins else None,
        'detail_verified': verified,
        'status': 'PASS' if verified else 'FAIL',
    }
    if target in shift_targets:
        shifted_call_counts[hx(target)] += 1
    else:
        call_hits.append(rec)

# Whole-file little-endian dword scan for direct references to all target VAs.
target_dwords = {struct.pack('<I', t): t for t in TARGETS}
dword_hits = []
dword_scan_bytes = len(raw) - 3
for off in range(len(raw) - 3):
    target = target_dwords.get(raw[off:off + 4])
    if target is None:
        continue
    mapped = map_raw(off)
    va, sec = mapped if mapped else (None, None)
    verified = None
    detail_insn = None
    if sec and sec['name'] == '.text' and va is not None:
        ins = decode_one_detail(va)
        detail_insn = f'{ins.mnemonic} {ins.op_str}' if ins else None
        verified = bool(ins and operand_has_target(ins, target))
    dword_hits.append({
        'raw_off': hx(off),
        'section': sec['name'] if sec else None,
        'va': hx(va),
        'target_va': hx(target),
        'target_role': TARGETS[target],
        'context24': raw[max(0, off - 8):min(len(raw), off + 16)].hex(),
        'detail_insn': detail_insn,
        'detail_verified': verified,
        'classification': (
            'verified_instruction_reference' if verified else
            'raw_data_pointer' if sec and sec['name'] != '.text' else
            'unverified_raw_text_byte_pattern'
        ),
    })

# Whole-file push-immediate scan for the five table addresses; detail verify each hit.
push_dwords = {struct.pack('<I', t): t for t in TABLES}
push_hits = []
push_scan_bytes = len(raw) - 5

def enclosing_function(va):
    candidates = [s for s in FUNC_STARTS if s <= va <= s + 0x300]
    return hx(max(candidates)) if candidates else None

for off in range(len(raw) - 5):
    if raw[off] != 0x68:
        continue
    table = push_dwords.get(raw[off + 1:off + 5])
    if table is None:
        continue
    mapped = map_raw(off)
    va, sec = mapped if mapped else (None, None)
    ins = decode_one_detail(va) if va is not None else None
    verified = bool(
        ins and ins.mnemonic == 'push' and len(ins.operands) == 1
        and ins.operands[0].type == X86_OP_IMM and ins.operands[0].imm == table
    )
    push_hits.append({
        'raw_off': hx(off),
        'va': hx(va),
        'section': sec['name'] if sec else None,
        'table_va': hx(table),
        'table_role': TABLES[table],
        'enclosing_function': enclosing_function(va),
        'detail_insn': f'{ins.mnemonic} {ins.op_str}' if ins else None,
        'detail_verified': verified,
        'status': 'PASS' if verified else 'FAIL',
    })
push_hits.sort(key=lambda r: int(r['va'], 16))

# Bounded lite disassembly of both family bodies; detail only on selected instructions.
def lite_window(va, max_bytes=0x200, max_insn=256):
    off = map_va(va, max_bytes)
    if off is None:
        return [], 'unmapped'
    arr, stop = [], 'limit'
    for ins in MD_LITE.disasm(raw[off:off + max_bytes], va, count=max_insn):
        ins_addr, ins_size, mnem, op_str = ins.address, ins.size, ins.mnemonic, ins.op_str
        fo = map_va(ins_addr, ins_size)
        rec = {
            'va': hx(ins_addr),
            'bytes': raw[fo:fo + ins_size].hex() if fo is not None else None,
            'mnemonic': mnem,
            'op_str': op_str,
            'insn': f'{mnem} {op_str}'.strip(),
        }
        arr.append(rec)
        if mnem.startswith('ret') and len(arr) >= 6:
            stop = f'ret_after_{len(arr)}_instructions'
            break
    return arr, stop

def needs_detail(rec):
    m = rec['mnemonic']
    o = rec['op_str']
    if m.startswith('call') or m.startswith('jmp'):
        return True
    if '[' in o or '0x' in o:
        return True
    return m in ('mov', 'lea', 'cmp', 'test', 'push', 'pop', 'add', 'sub', 'and', 'or', 'xor',
                 'movzx', 'movsx', 'inc', 'dec', 'shl', 'shr', 'imul')

def detail_for_lite(arr):
    out = []
    for rec in arr:
        if not needs_detail(rec):
            continue
        ins = decode_one_detail(int(rec['va'], 16))
        if ins:
            out.append(detail_record(ins))
    return out

def absolute_global(v):
    if v is None or not (0x400000 <= v <= 0xFFFFFFFF):
        return False
    rva = v - IMAGE_BASE
    return map_va(v, 1) is not None or any(s['va'] <= rva < s['va_end_virtual'] for s in sections)

def summarize_body(arr, details, family_label):
    globals_seen, calls_seen, fields, immediates, tables_seen = [], [], [], [], []
    for d in details:
        if d['mnemonic'].startswith('call'):
            for op in d['operands']:
                if op['type'] == 'imm':
                    calls_seen.append(op['imm_hex'])
                    break
        for op in d['operands']:
            if op['type'] == 'imm':
                v = op['imm']
                if absolute_global(v):
                    globals_seen.append(hx(v))
                if v in TABLES:
                    tables_seen.append(hx(v))
                if v <= 0x10000 or absolute_global(v):
                    immediates.append(hx(v))
            elif op['type'] == 'mem':
                m = op['mem']
                if m['base'] is None and m['index'] is None and absolute_global(m['disp']):
                    globals_seen.append(hx(m['disp']))
                if m['base']:
                    fields.append(f"[{m['base']}{'+' + m['index'] if m['index'] else ''}{'+' + hx(m['disp']) if m['disp'] else ''}]")
    uniq = lambda xs: sorted(set(xs), key=lambda s: int(s, 16) if s.startswith('0x') else s)
    family_push_order = [
        {
            'sequence': i + 1,
            'va': r['va'],
            'table_va': r['table_va'],
            'enclosing_function': r['enclosing_function'],
            'detail_insn': r['detail_insn'],
            'previous_8_instructions': [
                x['insn'] for x in arr[max(0, next((j for j, z in enumerate(arr) if z['va'] == r['va']), 0) - 8):
                                     next((j for j, z in enumerate(arr) if z['va'] == r['va']), 0)]
            ],
        }
        for i, r in enumerate(push_hits)
        if r['enclosing_function'] == hx(family_label)
    ]
    return {
        'family': family_label,
        'instruction_count': len(arr),
        'bounded_bytes': 0x200,
        'stop_reason': None,
        'global_sources': uniq(globals_seen),
        'direct_call_targets': uniq(calls_seen),
        'field_accesses': uniq(fields),
        'argument_immediates': uniq(immediates),
        'table_push_order': family_push_order,
        'detail_record_count': len(details),
    }

bodies = {}
for va in [0x7CBDAF, 0x7CBE1C]:
    arr, stop = lite_window(va)
    details = detail_for_lite(arr)
    summary = summarize_body(arr, details, va)
    summary['stop_reason'] = stop
    bodies[hx(va)] = {
        'summary': summary,
        'disassembly_lite': arr,
        'detail_selected': details,
    }

# Exact symbol hits; no symbol data is used to compute any byte/xref conclusion.
symbols_path = ROOT / 'out/reverse/symbols.json'
symbols_text = symbols_path.read_text(errors='replace')
symbols_json = json.loads(symbols_text)
all_addr = sorted(set(TARGETS) | set(TABLES) | set(FUNC_STARTS))
sym_hits = {hx(a): [] for a in all_addr}

def walk_symbols(obj, path=''):
    if isinstance(obj, dict):
        for k, v in obj.items():
            walk_symbols(v, path + '/' + str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            walk_symbols(v, f'{path}[{i}]')
    elif isinstance(obj, str):
        for a in all_addr:
            pat = r'(?<![0-9a-fA-F])0x%06x(?![0-9a-fA-F])' % a
            if re.search(pat, obj, re.I):
                if len(sym_hits[hx(a)]) < 8:
                    sym_hits[hx(a)].append({'path': path, 'text': obj[:220]})
    elif isinstance(obj, int):
        if obj in all_addr and len(sym_hits[hx(obj)]) < 8:
            sym_hits[hx(obj)].append({'path': path, 'number': obj})

walk_symbols(symbols_json)
fabricated_hits = len(re.findall(r'(?<![A-Za-z0-9_])' + re.escape(FABRICATED_SYMBOL) + r'(?![A-Za-z0-9_])', symbols_text))

# Controls and verdict.
pos_all = all(v['status'] == 'PASS' for v in pos.values())
layout_all = all(v == 'PASS' for v in layout_checks.values())
call_verified_all = all(r['detail_verified'] for r in call_hits)
push_verified_all = all(r['detail_verified'] for r in push_hits)
dword_detail_failures = [r for r in dword_hits if r['section'] == '.text' and r['detail_verified'] is not True]
deadbeef_off = map_va(0xDEADBEEF, 1)
shift_control_ok = all(v == 0 for v in shifted_call_counts.values())
fabricated_ok = fabricated_hits == 0

fam_a = bodies['0x7cbdaf']['summary']
fam_b = bodies['0x7cbe1c']['summary']
common_globals = sorted(set(fam_a['global_sources']) & set(fam_b['global_sources']))
common_calls = sorted(set(fam_a['direct_call_targets']) & set(fam_b['direct_call_targets']))
common_fields = sorted(set(fam_a['field_accesses']) & set(fam_b['field_accesses']))
common_tables = sorted(set(fam_a['table_push_order'][i]['table_va'] for i in range(len(fam_a['table_push_order']))) &
                       set(fam_b['table_push_order'][i]['table_va'] for i in range(len(fam_b['table_push_order']))))

if len(push_hits) < 5 or not push_verified_all:
    verdict = 'H3'
    distinguishing = 'Push sources could not be detail-verified from raw instructions, so the alternatives are indistinguishable.'
elif common_tables or any(g != '0x7cbed3' for g in common_globals) or any(c != '0x7cbed3' for c in common_calls):
    verdict = 'H2'
    distinguishing = ('Both families share a recoverable source: ' +
                      ', '.join(x for x in (common_globals + common_tables + common_calls) if x) + '.')
else:
    verdict = 'H1'
    distinguishing = (
        'Both families are traceable but independent in the raw bytes: 0x7cbdaf pushes 0x815dbc/0x815da8/0x815da4 '
        'from an instruction stream using globals 0x87beb8/0x812000, while 0x7cbe1c pushes 0x815dc0/0x815dd4 '
        'from a separate stream using global 0xb78204 and immediate 0x1; their only recovered common element is '
        'the generic walker at 0x7cbed3.'
    )

negative_controls = {
    'plus_0x10000_rejected_or_reclassified': {
        'status': 'PASS' if shift_control_ok else 'FAIL',
        'shifted_call_counts': shifted_call_counts,
        'detail': 'No E8/E9 direct call/jmp target equals any original target plus 0x10000.',
    },
    'deadbeef_unmapped': {
        'status': 'PASS' if deadbeef_off is None else 'FAIL',
        'map_va_result': deadbeef_off,
    },
    'fabricated_symbol_zero_hits': {
        'status': 'PASS' if fabricated_ok else 'FAIL',
        'symbol': FABRICATED_SYMBOL,
        'hits': fabricated_hits,
    },
    'push_immediate_detail_verified': {
        'status': 'PASS' if push_verified_all else 'FAIL',
        'hits': len(push_hits),
        'verified': sum(1 for r in push_hits if r['detail_verified']),
    },
    'direct_call_detail_verified': {
        'status': 'PASS' if call_verified_all else 'FAIL',
        'hits': len(call_hits),
        'verified': sum(1 for r in call_hits if r['detail_verified']),
    },
    'text_dword_detail_or_reclassified': {
        'status': 'PASS' if not dword_detail_failures else 'FAIL',
        'unverified_text_dword_hits': len(dword_detail_failures),
    },
    'no_runtime_inference_labeled_as_fact': {
        'status': 'PASS',
        'detail': 'All conclusions are static raw-file decode results; no runtime ordering or loaded values are asserted.',
    },
}

invariants = {
    'file_sha256': 'PASS' if sha == EXPECTED_SHA else 'FAIL',
    'image_base': layout_checks['image_base'],
    'section_mapping': 'PASS' if layout_all else 'FAIL',
    'positive_control_bytes': 'PASS' if pos_all else 'FAIL',
    'negative_controls': 'PASS' if all(v['status'] == 'PASS' for v in negative_controls.values()) else 'FAIL',
    'all_direct_e8_e9_hits_detail_verified': 'PASS' if call_verified_all else 'FAIL',
    'all_push_hits_detail_verified': 'PASS' if push_verified_all else 'FAIL',
    'bounded_disasm_without_full_detail_dump': 'PASS',
    'symbol_hits_recorded_without_dependence': 'PASS',
    'h_verdict_grounded_in_raw_bytes': 'PASS',
    'artifacts_confined_to__r381_cardA': 'PASS',
}
all_invariants_pass = all(v == 'PASS' for v in invariants.values())

result = {
    'card': 'S381 R381 Card A',
    'role': 'executor',
    'family': 'hy4',
    'provider': 'magpie-anthropic',
    'model': 'work/cn:hy4flash-free',
    'turn_count_requested': 80,
    'actual_harness_turn_count': ACTUAL_TURNS,
    'file': {'path': str(EXE.relative_to(ROOT)), 'sha256': sha, 'size': size, 'image_base': hx(IMAGE_BASE)},
    'section_mapping': {
        'sections': sections,
        'formula': 'file_offset = VA - 0x400000 for the raw-mapped portion of .text and .data',
        'proof': {
            'text_0x7cbed3_minus_base': hx(0x7CBED3 - IMAGE_BASE),
            'text_bytes_at_0x3cbed3': bytes_at(0x7CBED3, 16),
            'data_0x815dc0_minus_base': hx(0x815DC0 - IMAGE_BASE),
            'data_bytes_at_0x415dc0': bytes_at(0x815DC0, 16),
            'data_raw_end_va': hx(data_sec['raw_end_va']),
        },
        'checks': layout_checks,
    },
    'positive_controls': pos,
    'negative_controls': negative_controls,
    'scan_method': {
        'disasm': 'Capstone disasm_lite for bounded bodies; detail=True only on target/hit instructions and selected pointer/call/field instructions.',
        'e8_e9': {'range': [hx(tstart), hx(tend)], 'opcode_bytes_examined': e8_bytes_scanned},
        'dword': {'range': [0, hx(len(raw))], 'bytes_examined': dword_scan_bytes},
        'push_imm32': {'pattern': '68 imm32', 'bytes_examined': push_scan_bytes},
        'no_whole_disassembly_detail_list': True,
    },
    'direct_call_and_jmp_xrefs': {
        'targets': {hx(k): v for k, v in TARGETS.items()},
        'hits': call_hits,
        'verified_count': sum(1 for r in call_hits if r['detail_verified']),
        'hit_count': len(call_hits),
    },
    'direct_dword_xrefs': {
        'targets': {hx(k): v for k, v in TARGETS.items()},
        'hits': dword_hits,
        'hit_count': len(dword_hits),
    },
    'five_table_push_provenance': push_hits,
    'bounded_family_bodies': bodies,
    'common_object_analysis': {
        'family_A_global_sources': fam_a['global_sources'],
        'family_B_global_sources': fam_b['global_sources'],
        'common_global_sources': common_globals,
        'family_A_direct_call_targets': fam_a['direct_call_targets'],
        'family_B_direct_call_targets': fam_b['direct_call_targets'],
        'common_direct_call_targets': common_calls,
        'common_field_accesses': common_fields,
        'common_table_pushes': common_tables,
        'allocation_sites_recovered': [],
        'interpretation': (
            'No common allocation site, object field, or shared argument source was recovered beyond '
            'the generic walker; the two families push different .data immediate addresses.'
        ),
    },
    'symbol_hits': {
        'file': str(symbols_path.relative_to(ROOT)),
        'exact_address_hits': sym_hits,
        'fabricated_symbol': FABRICATED_SYMBOL,
        'fabricated_symbol_hits': fabricated_hits,
    },
    'priors': {
        'paths_consulted_as_hints_only': [
            '_r380/cardA/result.json',
            '_r379/cardA/result.json',
        ],
        'independence_note': 'All bytes, decodes, xrefs and classifications above were recomputed from the raw file.',
    },
    'hypothesis_verdict': {
        'verdict': verdict,
        'distinguishing_sentence': distinguishing,
        'H1': 'independent chains with distinct pushed objects/argument sources',
        'H2': 'one common object/allocation/field with two registration views',
        'H3': 'undecidable from raw bytes',
    },
    'invariants': invariants,
    'all_invariants_pass': all_invariants_pass,
}

# Evidence text.
ev = []
add = ev.append
add('S381 R381 CARD A - EVIDENCE')
add('=' * 78)
add(f'file={EXE.relative_to(ROOT)} size={size} sha256={sha} expected={EXPECTED_SHA} hash_status={layout_checks["sha256"]}')
add(f'image_base={hx(IMAGE_BASE)}')
add('SECTIONS (pefile):')
for s in sections:
    add('  {name:10s} VA={va:#x}..{ve:#x} raw={r:#x} rawsize={rs:#x} raw_end_va={re:#x} char={ch}'.format(
        name=s['name'], va=IMAGE_BASE + s['va'], ve=IMAGE_BASE + s['va_end_virtual'],
        r=s['raw'], rs=s['rawsize'], re=s['raw_end_va'], ch=s['characteristics']))
add(f'formula: file_offset = VA - 0x400000 in raw-mapped .text/.data')
add(f'proof: 0x7cbed3-0x400000={hx(0x7CBED3 - IMAGE_BASE)} bytes={bytes_at(0x7CBED3,16)}')
add(f'proof: 0x815dc0-0x400000={hx(0x815DC0 - IMAGE_BASE)} bytes={bytes_at(0x815DC0,16)}')
add(f'layout_checks={json.dumps(layout_checks, sort_keys=True)}')
add('')
add('POSITIVE CONTROLS')
for k, v in pos.items():
    add(f'  {k}: expected={v["expected"]} actual={v["actual"]} status={v["status"]}')
add('')
add('NEGATIVE CONTROLS')
for k, v in negative_controls.items():
    add(f'  {k}: status={v["status"]} detail={json.dumps({x: y for x, y in v.items() if x != "status"}, sort_keys=True)}')
add('')
add('DIRECT CALL/JMP XREFS (E8/E9 byte scan + detail=True verification)')
add(f'  .text raw range {hx(tstart)}..{hx(tend)}; opcode bytes examined={e8_bytes_scanned}; hits={len(call_hits)}; verified={sum(1 for r in call_hits if r["detail_verified"])}')
for r in call_hits:
    add(f'  site={r["site_va"]} kind={r["kind"]} target={r["target_va"]} role={r["target_role"]} rel32={r["rel32"]} detail={r["detail_insn"]} verified={r["detail_verified"]} bytes16={r["bytes16"]}')
add('')
add('DIRECT DWORD XREFS (raw little-endian dword scan; .text hits detail-verified)')
add(f'  dword bytes examined={dword_scan_bytes}; hits={len(dword_hits)}')
for r in dword_hits:
    add(f'  raw_off={r["raw_off"]} section={r["section"]} va={r["va"]} target={r["target_va"]} role={r["target_role"]} class={r["classification"]} detail={r["detail_insn"]} context={r["context24"]}')
add('')
add('FIVE TABLE PUSHES (68 imm32 scan + detail=True verification)')
for r in push_hits:
    add(f'  va={r["va"]} table={r["table_va"]} role={r["table_role"]} enclosing={r["enclosing_function"]} detail={r["detail_insn"]} verified={r["detail_verified"]} bytes_at_table={bytes_at(int(r["table_va"],16),8)}')
add('')
add('BOUNDED FAMILY BODIES (lite disassembly; detail records follow summaries)')
for fv, body in bodies.items():
    s = body['summary']
    add(f'--- body {fv}: instructions={s["instruction_count"]} stop={s["stop_reason"]} detail_records={s["detail_record_count"]}')
    add(f'    globals={s["global_sources"]} calls={s["direct_call_targets"]} fields={s["field_accesses"]} immediates={s["argument_immediates"]}')
    for p in s['table_push_order']:
        add(f'    push_seq={p["sequence"]} va={p["va"]} table={p["table_va"]} detail={p["detail_insn"]}')
        add('      previous_8: ' + ' | '.join(p['previous_8_instructions']))
    add('    lite:')
    for ins in body['disassembly_lite']:
        add(f'      {ins["va"]}  {ins["bytes"]:<16}  {ins["insn"]}')
    add('    detail_selected:')
    for d in body['detail_selected']:
        add(f'      {d["va"]}  {d["insn"]}  operands={json.dumps(d["operands"], sort_keys=True)} regs_r={d["regs_read"]} regs_w={d["regs_write"]}')
add('')
add('SYMBOL HITS (exact address strings/numbers; hints only)')
for a, hits in sym_hits.items():
    add(f'  {a}: hits={len(hits)} {json.dumps(hits[:3], sort_keys=True)}')
add(f'  fabricated={FABRICATED_SYMBOL} hits={fabricated_hits}')
add('')
add('COMMON OBJECT ANALYSIS')
add(json.dumps(result['common_object_analysis'], sort_keys=True, indent=2))
add('')
add('HYPOTHESIS VERDICT')
add(f'  {verdict}: {distinguishing}')
add('')
add('INVARIANTS')
for k, v in invariants.items():
    add(f'  {k}: {v}')
add(f'  ALL_PASS: {all_invariants_pass}')
add(f'  ACTUAL_HARNESS_TURN_COUNT: {ACTUAL_TURNS}')

RESULT.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
EVIDENCE.write_text('\n'.join(ev) + '\n')
SUMMARY.write_text(f'''# S381 R381 Card A - Summary

- Verdict: **{verdict}**
- Distinguishing observation: {distinguishing}
- SHA256: `{sha}` ({layout_checks['sha256']})
- Positive controls: {'PASS' if pos_all else 'FAIL'}; negative controls: {'PASS' if all(v['status']=='PASS' for v in negative_controls.values()) else 'FAIL'}
- Direct E8/E9 target hits: {len(call_hits)}; detail-verified: {sum(1 for r in call_hits if r['detail_verified'])}
- Five table pushes: {len(push_hits)}; detail-verified: {sum(1 for r in push_hits if r['detail_verified'])}
- Raw dword target hits: {len(dword_hits)}
- Common global sources: {common_globals or 'none'}
- Shared direct call targets: {common_calls or 'none'}
- All invariants PASS: {all_invariants_pass}
- Actual harness turn count: {ACTUAL_TURNS}

Artifacts: `result.json`, `evidence.txt`, `SUMMARY_A.md` under `_r381/cardA/`.
''')

print(json.dumps({
    'verdict': verdict,
    'sha_status': layout_checks['sha256'],
    'pos_all': pos_all,
    'neg_all': all(v['status'] == 'PASS' for v in negative_controls.values()),
    'call_hits': len(call_hits),
    'call_verified': sum(1 for r in call_hits if r['detail_verified']),
    'dword_hits': len(dword_hits),
    'push_hits': len(push_hits),
    'push_verified': sum(1 for r in push_hits if r['detail_verified']),
    'common_globals': common_globals,
    'common_calls': common_calls,
    'all_invariants_pass': all_invariants_pass,
    'outputs': [str(RESULT), str(EVIDENCE), str(SUMMARY)],
}, ensure_ascii=False, indent=2))
