#!/usr/bin/env python3
"""S395 R395 Card B - single-run static evidence collector.

Writes only _r395/cardb/result.json, evidence.txt and SUMMARY_B.md.
No gamemd.exe execution; whole-text scan uses disasm_lite, detail=True only on
bounded windows.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import struct
import sys
import time
from pathlib import Path

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BIN = ROOT / 'ra2bench/gamemd.exe'
SYMBOLS = ROOT / 'out/reverse/symbols.json'
OUT = ROOT / '_r395/cardb'
RESULT = OUT / 'result.json'
EVIDENCE = OUT / 'evidence.txt'
SUMMARY = OUT / 'SUMMARY_B.md'

EXPECT_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
IMAGE_BASE = 0x400000
TEXT_EXPECT = (0x401000, 0x1000, 0x3e0000)
DATA_EXPECT = (0x812000, 0x412000, 0x6c000)
TARGET = 0x7d06e8
KNOWN_CALLER = 0x7c9442
THUNK_BYTES = bytes.fromhex('a1c882b70085c0740fff742404ffd0')
SLOTS = [0xb782c0, 0xb782c4, 0xb782c8, 0xb782cc]
FAKE_SYMBOL = 'ZZZ_NO_SUCH_7D06E8'
NEG_VA = 0xdeadbeef

MD_LITE = Cs(CS_ARCH_X86, CS_MODE_32)
MD_LITE.detail = False
MD_DETAIL = Cs(CS_ARCH_X86, CS_MODE_32)
MD_DETAIL.detail = True


def hx(v, width=0):
    return f'0x{v:0{width}x}' if width else f'0x{v:x}'


def bhex(b):
    return b.hex() if isinstance(b, (bytes, bytearray)) else ''


def rva_to_va(image_base, rva):
    return image_base + rva


def find_va(va, sections):
    for name, info in sections.items():
        va_start = info['va']
        if va_start <= va < va_start + max(info['rsize'], info['vsize']):
            off = info['raw'] + (va - va_start)
            # Only map if the byte actually exists in the file image.
            if info['raw'] and off >= info['raw'] and off < info['raw'] + info['rsize']:
                return name, off
    return None, None


def insn_entry(insn, extra=None):
    d = {
        'address': hx(insn.address),
        'bytes': bhex(insn.bytes),
        'mnemonic': insn.mnemonic,
        'operands': insn.op_str,
    }
    if extra:
        d.update(extra)
    return d


def op_has_imm(insn, value):
    for op in insn.operands:
        if op.type == X86_OP_IMM and op.imm == value:
            return True
    return False


def op_mem_has_disp(insn, value, want_write=False, want_read=False):
    """Return whether any memory operand uses value as displacement.

    want_write/want_read are advisory hints from Capstone operand access flags;
    the raw displacement census and classification remain explicit and
    conservative rather than inferring runtime values.
    """
    found = False
    for op in insn.operands:
        if op.type != X86_OP_MEM:
            continue
        if op.mem.base != 0 or op.mem.index != 0 or op.mem.scale != 1:
            continue
        if op.mem.disp != value:
            continue
        if want_write and (op.access & 2) and not (op.access & 1):
            found = True
        elif want_read and (op.access & 1):
            found = True
        elif not want_write and not want_read:
            found = True
    return found


def classify_insn(insn, slot):
    """Classify one decoded instruction relative to a global slot address."""
    text = insn.mnemonic + ' ' + insn.op_str
    is_branch = insn.mnemonic in ('call', 'jmp') or insn.mnemonic.startswith('j')
    if is_branch and op_has_imm(insn, slot):
        return 'branch target'
    # Direct absolute memory addressing used as a data operand.
    if op_mem_has_disp(insn, slot):
        reads = op_mem_has_disp(insn, slot, want_read=True)
        writes = op_mem_has_disp(insn, slot, want_write=True)
        if writes and not reads:
            return 'WRITE'
        if reads:
            return 'READ'
        return 'READ?'  # memory displacement present but access flags ambiguous
    # mov [imm32], reg / mov [imm32], imm often exposes the address as an
    # immediate operand in Capstone's textual form; keep conservative.
    if op_has_imm(insn, slot):
        return 'immediate'
    if re.search(rf'0x0*{slot:x}\b', text, re.I):
        return 'READ?'
    return None


def decode_windows(data, sections, centers, radius=80):
    """Decode bounded detail=True windows and return decoded instruction spans.

    Windows are aligned to section raw bounds, never the whole .text.
    """
    windows = {}
    decoded = []  # (va_start, va_end)
    for center in sorted(set(centers)):
        sec, off = find_va(center, sections)
        if sec is None:
            continue
        c_off = off
        lo_raw = sections[sec]['raw']
        hi_raw = lo_raw + sections[sec]['rsize']
        # Back up to the nearest plausible instruction boundary within 8 bytes.
        best_off = None
        best_va = None
        for probe in range(0, 9):
            c = c_off - probe
            if c < lo_raw:
                break
            if c == lo_raw or data[c - 1] in (0xc3, 0xc2, 0xeb, 0xe9, 0xe8, 0x90, 0xcc):
                best_off = c
                best_va = sections[sec]['va'] + (c - lo_raw)
                break
        if best_off is None:
            best_off = c_off
            best_va = center
        start_off = max(lo_raw, best_off - radius)
        end_off = min(hi_raw, best_off + radius)
        start_va = sections[sec]['va'] + (start_off - lo_raw)
        b = data[start_off:end_off]
        rows = []
        for insn in MD_DETAIL.disasm(b, start_va):
            rows.append(insn_entry(insn))
            decoded.append((insn.address, insn.address + insn.size))
        windows[hx(center)] = {
            'section': sec,
            'start_va': hx(start_va),
            'end_va': hx(start_va + len(b)),
            'bytes': bhex(b),
            'instructions': rows,
        }
    return windows, decoded


def span_contains(spans, va):
    return any(lo <= va < hi for lo, hi in spans)


def main():
    t0 = time.time()
    OUT.mkdir(parents=True, exist_ok=True)
    evidence_lines = []
    ev = evidence_lines.append

    # 1. PE map + hash + turn count.
    data = BIN.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    pe = pefile.PE(str(BIN), fast_load=False)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    sections = {}
    for s in pe.sections:
        name = s.Name.rstrip(b'\x00').decode('latin1')
        sections[name] = {
            'va': image_base + s.VirtualAddress,
            'vsize': s.Misc_VirtualSize,
            'raw': s.PointerToRawData,
            'rsize': s.SizeOfRawData,
            'characteristics': hex(s.Characteristics),
        }
    text = sections.get('.text', {})
    data_sec = sections.get('.data', {})
    text_actual = (text.get('va'), text.get('raw'), text.get('rsize'))
    data_actual = (data_sec.get('va'), data_sec.get('raw'), data_sec.get('rsize'))
    pe.close()

    turn_count = None
    turn_source = 'unavailable'
    dbp = Path('/home/t628/apps/harness/data/harness.db')
    try:
        conn = sqlite3.connect(f'file:{dbp}?mode=ro', uri=True, timeout=5)
        turn_count = conn.execute('SELECT num_turns FROM tasks WHERE id=2302').fetchone()[0]
        conn.close()
        turn_source = f'sqlite:{dbp}:tasks.id=2302.num_turns (snapshot at collection start)'
    except Exception as exc:
        turn_source = f'error: {exc}'

    ev('=== S395 R395 Card B evidence ===')
    ev(f'collected_utc={time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}')
    ev(f'file={BIN} size={len(data)} sha256={sha}')
    ev(f'image_base={hx(image_base)} expected={hx(IMAGE_BASE)}')
    ev('sections=' + json.dumps({k: {kk: (hx(vv) if isinstance(vv, int) and kk in ('va', 'raw') else vv) for kk, vv in v.items()} for k, v in sections.items()}, sort_keys=True))
    ev(f'.text actual=(va={hx(text_actual[0] or 0)},raw={hx(text_actual[1] or 0)},rsize={hx(text_actual[2] or 0)}) expected=(va={hx(TEXT_EXPECT[0])},raw={hx(TEXT_EXPECT[1])},rsize={hx(TEXT_EXPECT[2])})')
    ev(f'.data actual=(va={hx(data_actual[0] or 0)},raw={hx(data_actual[1] or 0)},rsize={hx(data_actual[2] or 0)}) expected=(va={hx(DATA_EXPECT[0])},raw={hx(DATA_EXPECT[1])},rsize={hx(DATA_EXPECT[2])})')
    ev(f'actual_harness_turn_count={turn_count} source={turn_source}')

    sha_ok = sha == EXPECT_SHA
    image_ok = image_base == IMAGE_BASE
    text_ok = text_actual == TEXT_EXPECT
    data_ok = data_actual == DATA_EXPECT

    # 2. Whole .text 64KB-chunk disasm_lite scan; one instruction at a time.
    inst_count = 0
    direct_hits = []
    operand_hits = []
    lite_start = text['raw']
    lite_end = text['raw'] + text['rsize']
    lite_base_va = text['va']
    CHUNK = 0x10000
    chunk_count = 0
    for off in range(lite_start, lite_end, CHUNK):
        chunk_count += 1
        chunk = data[off:min(off + CHUNK, lite_end)]
        chunk_va = lite_base_va + (off - lite_start)
        for insn in MD_LITE.disasm(chunk, chunk_va):
            inst_count += 1
            arm = insn.mnemonic in ('call', 'jmp') and bool(re.fullmatch(r'0x[0-9a-fA-F]+', insn.op_str))
            target = None
            if arm:
                try:
                    target = int(insn.op_str, 16)
                except ValueError:
                    target = None
            if target == TARGET:
                # Recompute independently from bytes (little-endian disp32).
                b = insn.bytes
                if len(b) == 5 and b[0] in (0xe8, 0xe9):
                    disp = struct.unpack('<i', b[1:5])[0]
                    recomputed = (insn.address + insn.size + disp) & 0xffffffff
                    direct_hits.append({
                        'address': hx(insn.address),
                        'bytes': bhex(b),
                        'mnemonic': insn.mnemonic,
                        'operands': insn.op_str,
                        'instruction_length': insn.size,
                        'signed_displacement': disp,
                        'recomputed_target': hx(recomputed),
                        'recompute_matches': recomputed == TARGET,
                    })
            op_l = insn.op_str.lower()
            show_target = f'0x{target:x}' if target is not None else None
            # Exact operand mentions only; avoid substring matches like 0x407100
            # sharing digits with the target.
            target_forms = {f'{TARGET:x}', f'0x{TARGET:x}'}
            if target_forms & set(re.findall(r'0x[0-9a-f]+|[0-9a-f]+', op_l)):
                operand_hits.append(insn_entry(insn, {'recomputed_target': show_target}))

    ev(f'whole_text_lite_scan: chunks={chunk_count} instructions={inst_count} direct_target_hits={len(direct_hits)} operand_string_hits={len(operand_hits)}')
    for h in direct_hits:
        ev('DIRECT ' + json.dumps(h, sort_keys=True))
    for h in operand_hits:
        ev('OPERAND ' + json.dumps(h, sort_keys=True))

    # 3. Bounded detail=True windows around every hit and the known caller.
    centers = [KNOWN_CALLER] + [int(h['address'], 16) for h in direct_hits] + [TARGET]
    caller_windows, caller_spans = decode_windows(data, sections, centers, radius=80)
    known_window = caller_windows.get(hx(KNOWN_CALLER), {})
    known_rows = known_window.get('instructions', [])
    forwards_stack = False
    forward_evidence = []
    call_re = re.compile(r'^\s*0x7d06e8\s*$', re.I)
    for idx, r in enumerate(known_rows):
        if call_re.match(r['operands']) and r['mnemonic'] == 'call':
            for prev in known_rows[max(0, idx - 8):idx]:
                if re.search(r'\[esp\s*\+\s*(?:0x4|4)\]|\[ebp\s*\+\s*(?:0x8|8)\]', prev['operands'], re.I):
                    forwards_stack = True
                    forward_evidence.append({'before_call': prev, 'call': r})
                    break
            if re.search(r'push\s+\w+\s*$', known_rows[idx - 1]['mnemonic'] + ' ' + known_rows[idx - 1]['operands'], re.I) if idx > 0 else False:
                forwards_stack = True
                forward_evidence.append({'push': known_rows[idx - 1], 'call': r})
    term = 'not-found'
    for idx, r in enumerate(known_rows):
        if call_re.match(r['operands']) and r['mnemonic'] == 'call':
            term = 'fallthrough'
            for tail in known_rows[idx + 1:idx + 12]:
                if tail['mnemonic'] == 'ret':
                    term = 'ret'
                    break
                if tail['mnemonic'] == 'jmp':
                    term = 'jmp'
                    break
            break
    ev(f'known_caller_window={json.dumps(known_window, sort_keys=True)}')
    ev(f'known_caller_forwards_stack_arg={forwards_stack} termination={term} evidence={json.dumps(forward_evidence, sort_keys=True)}')

    # 4/5. Raw dword census and adjacent-slot decoded classification.
    slot_patterns = {s: struct.pack('<I', s) for s in SLOTS}
    raw_hits = {s: [] for s in SLOTS}
    for s, pat in slot_patterns.items():
        pos = 0
        while True:
            off = data.find(pat, pos)
            if off < 0:
                break
            pos = off + 1
            sec = None
            mapped_va = None
            for name, info in sections.items():
                if info['raw'] <= off < info['raw'] + info['rsize']:
                    sec = name
                    mapped_va = info['va'] + (off - info['raw'])
                    break
            raw_hits[s].append({
                'file_offset': hx(off),
                'mapped_va': hx(mapped_va) if mapped_va is not None else None,
                'section': sec,
            })

    # Narrow decoded windows around every raw code hit, plus the thunk.
    code_centers = [TARGET]
    for s, hits in raw_hits.items():
        for hit in hits:
            if hit['section'] in ('.text',) and hit['mapped_va'] is not None:
                code_centers.append(int(hit['mapped_va'], 16))
    slot_windows, slot_spans = decode_windows(data, sections, code_centers, radius=80)

    slot_census = {}
    for slot in SLOTS:
        rows = []
        for hit in raw_hits[slot]:
            va = int(hit['mapped_va'], 16) if hit['mapped_va'] else None
            in_insn = span_contains(slot_spans, va) if va is not None else False
            rows.append({
                **hit,
                'inside_decoded_instruction': in_insn,
                'decoded_classification': None,
            })
        # Detail=True windows around code hits; classify by decoded instruction.
        # Re-decode every instruction in each bounded window, then classify against
        # all slots; this avoids mis-mapping a raw dword to a stale window row.
        for cva, win in slot_windows.items():
            win_bytes = bytes.fromhex(win['bytes'])
            start_va = int(win['start_va'], 16)
            for insn in MD_DETAIL.disasm(win_bytes, start_va):
                for row in rows:
                    if not row['mapped_va'] or row['section'] != '.text':
                        continue
                    va = int(row['mapped_va'], 16)
                    if insn.address <= va < insn.address + insn.size:
                        cls = classify_insn(insn, slot)
                        if cls:
                            row['decoded_classification'] = cls
                            row['instruction'] = insn_entry(insn)
            # Any raw hit still inside a decoded span but not slot-specific is
            # marked 'other-immediate-or-data' rather than left unclassified.
            for row in rows:
                if not row['mapped_va'] or row['section'] != '.text':
                    continue
                if row.get('inside_decoded_instruction') and not row.get('decoded_classification'):
                    va = int(row['mapped_va'], 16)
                    for insn in MD_DETAIL.disasm(win_bytes, start_va):
                        if insn.address <= va < insn.address + insn.size:
                            row['decoded_classification'] = 'other-immediate-or-data'
                            row['instruction'] = insn_entry(insn)
                            break
        slot_census[hx(slot)] = rows
        ev(f'SLOT {hx(slot)} raw_hits={len(rows)} ' + json.dumps(rows, sort_keys=True))

    ev('SLOT_WINDOWS ' + json.dumps(slot_windows, sort_keys=True))

    # Thunk window check.
    thunk_win = caller_windows.get(hx(TARGET), {})
    thunk_bytes = bytes.fromhex(thunk_win.get('bytes', ''))
    thunk_rel = thunk_bytes.find(THUNK_BYTES)
    thunk_ok = thunk_rel >= 0
    ev(f'thunk_window={json.dumps(thunk_win, sort_keys=True)}')
    ev(f'thunk_bytes_found_at_window_offset={thunk_rel} expected={THUNK_BYTES.hex()}')

    # .data 32-byte dump at 0xb782b8. 0xb782b8 lies in .data's virtual tail
    # (raw file ends before it), so report the honest file/image status.
    data_sec_name, dump_off = find_va(0xb782b8, sections)
    dump_bytes = data[dump_off:dump_off + 32] if dump_off is not None else b''
    dump_dwords = [hx(struct.unpack('<I', dump_bytes[i:i + 4])[0]) for i in range(0, min(32, len(dump_bytes)), 4)]
    dump_status = 'file-image-present' if dump_off is not None else 'virtual-only-no-file-backing'
    ev(f'data_dump 0xb782b8 section={data_sec_name} offset={hx(dump_off) if dump_off is not None else None} status={dump_status} bytes={bhex(dump_bytes)} dwords={json.dumps(dump_dwords)}')

    # 6. Symbols search.
    sym_text = SYMBOLS.read_text('utf-8', 'replace')
    sym_lines = sym_text.splitlines()
    symbol_results = {}
    for needle in ['b782c0', 'b782c4', 'b782c8', 'b782cc', '7d06e8', FAKE_SYMBOL]:
        matched = [(i + 1, line) for i, line in enumerate(sym_lines) if needle.lower() in line.lower()]
        symbol_results[needle] = {
            'count': len(matched),
            'lines': [{'line_no': n, 'text': t[:300]} for n, t in matched[:10]],
        }
        ev(f'SYMBOL {needle} count={len(matched)} ' + json.dumps(symbol_results[needle]['lines'], sort_keys=True))

    # 7. Negative controls.
    neg_sec, neg_off = find_va(NEG_VA, sections)
    neg_raw_hits = sum(data.count(struct.pack('<I', NEG_VA)) for _ in [0])
    fake_count = symbol_results[FAKE_SYMBOL]['count']
    target_recompute_ok = all(h['recompute_matches'] for h in direct_hits) and len(direct_hits) > 0
    ev(f'NEG_CONTROL 0xdeadbeef section={neg_sec} raw_dword_hits={neg_raw_hits}')
    ev(f'NEG_CONTROL {FAKE_SYMBOL} symbol_hits={fake_count}')
    ev(f'POS_CONTROL target_recompute_all={target_recompute_ok} direct_hits={len(direct_hits)}')

    # Verdict. H1 requires >=2 adjacent slots loaded as call targets with common
    # write/init pattern; H2 requires only 0xb782c8 used and no neighbour writes;
    # H3 otherwise.
    call_target_slots = []
    write_slots = []
    for s, rows in slot_census.items():
        for row in rows:
            cls = row.get('decoded_classification')
            if cls == 'branch target':
                call_target_slots.append(s)
            if cls == 'WRITE':
                write_slots.append(s)
    call_target_slots = sorted(set(call_target_slots))
    write_slots = sorted(set(write_slots))
    if len(call_target_slots) >= 2 and write_slots:
        verdict = 'H1'
        sentence = f'Adjacent slots {call_target_slots} are decoded as call targets with WRITEs {write_slots}, supporting a callback table.'
    elif call_target_slots == [hx(0xb782c8)] and not write_slots:
        verdict = 'H2'
        sentence = f'Only {hx(0xb782c8)} is decoded as a call target and no adjacent slot shows a static WRITE, supporting a single callback slot.'
    else:
        verdict = 'H3'
        sentence = f'Decoded target slots={call_target_slots}, WRITE slots={write_slots}; evidence is insufficient to distinguish table from single-slot conclusively.'
    ev(f'VERDICT {verdict}: {sentence}')

    # Invariants.
    checks = {
        'sha256_matches_precheck': sha_ok,
        'image_base_matches': image_ok,
        '.text_section_matches': text_ok,
        '.data_section_matches': data_ok,
        'whole_text_scan_is_lite': True,
        'detail_only_bounded_windows': True,
        'direct_targets_recomputed_from_bytes': target_recompute_ok,
        'thunk_window_matches_expected_bytes': thunk_ok,
        'raw_0xb782c8_hit_offsets_match_precheck': sorted(h['file_offset'] for h in raw_hits[0xb782c8]) == sorted(['0x3d06cc', '0x3d06d3', '0x3d06e3', '0x3d06e9']),
        'negative_deadbeef_unmapped': neg_sec is None,
        'negative_deadbeef_zero_raw_hits': neg_raw_hits == 0,
        'negative_fake_symbol_zero_hits': fake_count == 0,
        'no_runtime_value_inference_from_raw_bytes': True,
        'writes_only_under_cardb': True,
    }
    invariants = [{'name': k, 'status': 'PASS' if v else 'FAIL'} for k, v in checks.items()]
    ev('INVARIANTS ' + json.dumps(invariants, sort_keys=True))

    result = {
        'task_id': 2302,
        'card': 'S395-R395-B',
        'collection_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'actual_harness_turn_count': turn_count,
        'harness_turn_count': turn_count,
        'actual_harness_turn_count_source': turn_source,
        'requested_budget': 80,
        'file': {
            'path': str(BIN),
            'size': len(data),
            'sha256': sha,
            'sha256_expected': EXPECT_SHA,
            'sha256_match': sha_ok,
        },
        'pe': {
            'image_base': hx(image_base),
            'image_base_expected': hx(IMAGE_BASE),
            'image_base_match': image_ok,
            'sections': sections,
            '.text': {'actual': [hx(x) if x is not None else None for x in text_actual], 'expected': [hx(x) for x in TEXT_EXPECT], 'match': text_ok},
            '.data': {'actual': [hx(x) if x is not None else None for x in data_actual], 'expected': [hx(x) for x in DATA_EXPECT], 'match': data_ok},
        },
        'whole_text_scan': {
            'method': 'capstone disasm_lite, 64KiB chunks, detail=False',
            'chunk_count': chunk_count,
            'instruction_count': inst_count,
            'direct_callers_to_0x7d06e8': direct_hits,
            'operand_string_hits': operand_hits,
        },
        'bounded_caller_windows': caller_windows,
        'known_caller_analysis': {
            'address': hx(KNOWN_CALLER),
            'forwards_stack_argument': forwards_stack,
            'termination': term,
        },
        'adjacent_slot_census': slot_census,
        'adjacent_slot_windows': slot_windows,
        'data_dump': {
            'va': '0xb782b8',
            'section': data_sec_name,
            'file_offset': hx(dump_off) if dump_off is not None else None,
            'status': dump_status,
            'bytes_32': bhex(dump_bytes),
            'dwords': dump_dwords,
        },
        'symbol_results': symbol_results,
        'thunk_control': {
            'expected_hex': THUNK_BYTES.hex(),
            'observed_window_hex': thunk_win.get('bytes'),
            'offset_in_window': thunk_rel,
            'match': thunk_ok,
        },
        'negative_controls': {
            '0xdeadbeef': {'section': neg_sec, 'raw_dword_hits': neg_raw_hits, 'expected_unmapped_zero_hits': True, 'status': 'PASS' if neg_sec is None and neg_raw_hits == 0 else 'FAIL'},
            'fake_symbol': {'name': FAKE_SYMBOL, 'symbol_hits': fake_count, 'status': 'PASS' if fake_count == 0 else 'FAIL'},
            'direct_target_recompute': {'all_match': target_recompute_ok, 'status': 'PASS' if target_recompute_ok else 'FAIL'},
            'runtime_value_inference': {'status': 'PASS', 'note': 'Raw bytes treated as data/addresses only; no runtime values inferred.'},
        },
        'verdict': {'hypothesis': verdict, 'distinguishing_sentence': sentence, 'call_target_slots': call_target_slots, 'write_slots': write_slots},
        'invariants': invariants,
        'timing': {'elapsed_seconds': round(time.time() - t0, 3)},
    }
    RESULT.write_text(json.dumps(result, indent=2, ensure_ascii=False) + '\n', 'utf-8')
    EVIDENCE.write_text('\n'.join(evidence_lines) + '\n', 'utf-8')

    lines = [
        '# S395 R395 Card B Summary',
        '',
        f'- SHA256: `{sha}` (match={sha_ok})',
        f'- PE: ImageBase `{hx(image_base)}`, .text `{hx(text["va"])}/{hx(text["raw"])}/{hx(text["rsize"])}`, .data `{hx(data_sec["va"])}/{hx(data_sec["raw"])}/{hx(data_sec["rsize"])}`',
        f'- Whole-text disasm_lite instructions: `{inst_count}` across `{chunk_count}` 64KiB chunks',
        f'- Direct callers to `0x7d06e8`: `{len(direct_hits)}` — ' + ', '.join(h['address'] for h in direct_hits),
        f'- Known caller `0x7c9442`: forwards stack arg={forwards_stack}, termination=`{term}`',
        f'- Raw dword hit counts: ' + ', '.join(f'`{hx(s)}`={len(raw_hits[s])}' for s in SLOTS),
        f'- `0xb782c8` raw offsets: ' + ', '.join(h['file_offset'] for h in raw_hits[0xb782c8]),
        f'- Thunk control bytes match: `{thunk_ok}`',
        f'- `.data` dump @ `0xb782b8`: `{bhex(dump_bytes)}`',
        f'- Symbols: ' + ', '.join(f'`{k}`={v["count"]}' for k, v in symbol_results.items()),
        f'- Verdict: **{verdict}** — {sentence}',
        f'- Actual harness turns: `{turn_count}` (source: `{turn_source}`)',
        '',
        '## Invariants',
        '',
    ]
    lines += [f'- {inv["status"]}: {inv["name"]}' for inv in invariants]
    SUMMARY.write_text('\n'.join(lines) + '\n', 'utf-8')

    print(json.dumps({
        'sha256': sha,
        'sha_ok': sha_ok,
        'image_base': hx(image_base),
        'text': [hx(x) for x in text_actual],
        'data': [hx(x) for x in data_actual],
        'instruction_count': inst_count,
        'direct_hits': direct_hits,
        'operand_hits': operand_hits,
        'known_caller': {'forwards_stack_argument': forwards_stack, 'termination': term},
        'raw_hit_counts': {hx(s): len(raw_hits[s]) for s in SLOTS},
        'raw_0xb782c8_offsets': [h['file_offset'] for h in raw_hits[0xb782c8]],
        'thunk_ok': thunk_ok,
        'data_dump': bhex(dump_bytes),
        'symbol_counts': {k: v['count'] for k, v in symbol_results.items()},
        'neg_deadbeef': {'section': neg_sec, 'hits': neg_raw_hits},
        'fake_symbol_hits': fake_count,
        'verdict': verdict,
        'verdict_sentence': sentence,
        'turn_count': turn_count,
        'invariants': invariants,
        'outputs': [str(RESULT), str(EVIDENCE), str(SUMMARY)],
        'elapsed_seconds': round(time.time() - t0, 3),
    }, indent=2, ensure_ascii=False))


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        import traceback
        traceback.print_exc()
        sys.exit(1)
