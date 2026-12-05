#!/usr/bin/env python3
# Single-pass static evidence collection for R323S2 Card A3.
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import pefile

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
TSV = ROOT / '_r281_lead/insn.tsv'
PE = ROOT / 'ra2bench/gamemd.exe'
SYMS = ROOT / 'out/reverse/symbols.json'
OUT = ROOT / '_r323/cardA3/result.txt'

EXP_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXP_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXP_SYMS = '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688'
WIN_LO, WIN_HI = 0x669000, 0x66B000
EXT_LO, EXT_HI = 0x66B001, 0x66C000
TARGETS = (0x66A9D6, 0x66AF05, 0x66AF0B)
FAKE = 0x66A9D7
BODY_CAP = 400
ADDR_RE = re.compile(r'^(?:0x)?([0-9a-fA-F]{6,8})(?:\t|$)')
DIRECT_MNEMONICS = {'jmp', 'call', 'loop', 'loope', 'loopne', 'loopz', 'loopnz'}
JCC_PREFIXES = ('je', 'jne', 'jz', 'jnz', 'ja', 'jae', 'jb', 'jbe', 'jg', 'jge', 'jl', 'jle',
                'jo', 'jno', 'js', 'jns', 'jp', 'jnp', 'jpe', 'jpo', 'jcxz', 'jecxz', 'jrcxz')


def hx(v: int) -> str:
    return f'0x{v:06x}'


def hxopt(v):
    return hx(v) if v is not None else 'none'


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest()


def decode_target(addr: int, mnemonic: str, operands: str, raw: str):
    """Return (target, target_source) for direct transfers, or (None, reason)."""
    operand = operands.strip()
    if operand.startswith('0x'):
        try:
            return int(operand, 16), 'tsv_operand'
        except ValueError:
            return None, 'unparsable_tsv_operand'
    if not (mnemonic == 'jmp' or mnemonic.startswith('j') and mnemonic not in ('jmp',)):
        if mnemonic != 'call' and not mnemonic.startswith('loop'):
            return None, 'not_direct_transfer_mnemonic'
    data = bytes.fromhex(raw)
    if len(data) < 2:
        return None, 'short_raw_bytes'
    op = data[1:]
    if len(op) == 1:
        rel = int.from_bytes(op, 'little', signed=True)
        return addr + len(data) + rel, 'rel8_from_raw'
    if len(op) == 4:
        rel = int.from_bytes(op, 'little', signed=True)
        return addr + len(data) + rel, 'rel32_from_raw'
    return None, 'unsupported_raw_length'


def edge_region(edge, lo, hi):
    if edge is None:
        return 'none'
    if edge > hi:
        return 'past_second_store'
    if edge <= lo:
        return 'before_or_at_first_store'
    return 'rejoins_inside_store_span'


def is_ret(mnemonic: str) -> bool:
    return mnemonic == 'ret' or mnemonic.startswith('ret')


def is_transfer(mnemonic: str) -> bool:
    low = mnemonic.lower()
    return low in DIRECT_MNEMONICS or low.startswith(JCC_PREFIXES) or is_ret(low)


def parse_tsv():
    rows = []
    ext_rows = []
    index = {}
    all_by_addr = {}
    total_lines = 0
    nonmatching_lines = 0
    first_after = None
    with TSV.open('r', encoding='utf-8', errors='replace') as handle:
        for line in handle:
            total_lines += 1
            match = ADDR_RE.match(line)
            if not match:
                nonmatching_lines += 1
                continue
            addr = int(match.group(1), 16)
            fields = line.rstrip('\r\n').split('\t', 3)
            if len(fields) < 4:
                fields += [''] * (4 - len(fields))
            all_by_addr[addr] = {'addr': addr, 'raw': fields[1], 'mnemonic': fields[2], 'operands': fields[3], 'line': line.rstrip('\r\n')}
            if WIN_LO <= addr <= WIN_HI:
                row = all_by_addr[addr]
                rows.append(row)
                index[addr] = row
            elif EXT_LO <= addr <= EXT_HI:
                ext_rows.append(all_by_addr[addr])
            elif addr < WIN_LO:
                continue
            elif first_after is None and addr > WIN_HI:
                first_after = addr
    rows.sort(key=lambda row: row['addr'])
    ext_rows.sort(key=lambda row: row['addr'])
    return rows, ext_rows, index, total_lines, nonmatching_lines, first_after


def main():
    lines = []
    add = lines.append

    tsv_hash = sha256_file(TSV)
    pe_hash = sha256_file(PE)
    syms_hash = sha256_file(SYMS)
    rows, ext_rows, index, tsv_lines, nonmatching, first_after = parse_tsv()

    add('=== R323S2 CARD A3 STATIC EVIDENCE ===')
    add('claim_scope: static TSV/PE/symbols evidence only; no runtime execution, no object identity claim')
    add('=== 0. HASHES AND CORPUS ===')
    add(f'tsv_path={TSV}')
    add(f'tsv_sha256={tsv_hash}')
    add(f'tsv_sha256_expected={EXP_TSV}')
    add(f'tsv_sha256_match={tsv_hash == EXP_TSV}')
    add(f'pe_path={PE}')
    add(f'pe_sha256={pe_hash}')
    add(f'pe_sha256_expected={EXP_PE}')
    add(f'pe_sha256_match={pe_hash == EXP_PE}')
    add(f'symbols_path={SYMS}')
    add(f'symbols_sha256={syms_hash}')
    add(f'symbols_sha256_expected={EXP_SYMS}')
    add(f'symbols_sha256_match={syms_hash == EXP_SYMS}')
    add(f'tsv_streaming_line_count={tsv_lines}')
    add(f'tsv_expected_line_count=1392706')
    add(f'tsv_nonmatching_address_lines={nonmatching}')
    add(f'window_addr_range={hx(WIN_LO)}..{hx(WIN_HI)}')
    add(f'window_row_count={len(rows)}')
    add(f'first_window_row={hx(rows[0]["addr"]) if rows else "none"}')
    add(f'last_window_row={hx(rows[-1]["addr"]) if rows else "none"}')
    add(f'first_tsv_address_after_window={hx(first_after) if first_after is not None else "none"}')

    add('=== 1. EVERY WINDOW ROW ===')
    for row in rows:
        add(row['line'])

    add('=== 1B. RETS AND DIRECT TRANSFERS IN WINDOW ===')
    rets = [row for row in rows if is_ret(row['mnemonic'])]
    transfers = [row for row in rows if is_transfer(row['mnemonic'])]
    add(f'ret_count_in_window={len(rets)}')
    for row in rets:
        add(f'RET\t{hx(row["addr"])}\t{row["raw"]}\t{row["mnemonic"]}\t{row["operands"]}')
    add(f'direct_transfer_count_in_window={len(transfers)}')
    for row in transfers:
        target, source = decode_target(row['addr'], row['mnemonic'], row['operands'], row['raw'])
        add(f'TRANSFER\t{hx(row["addr"])}\t{row["raw"]}\t{row["mnemonic"]}\t{row["operands"]}\t'
            f'target={hx(target) if target is not None else "none"}\tdecode={source}')

    pe_bytes = PE.read_bytes()
    pe = pefile.PE(data=pe_bytes, fast_load=True)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    add('=== 2. TARGET ROWS AND PE ANCHORS ===')
    add(f'pe_image_base={hx(image_base)}')
    for va in TARGETS:
        row = index.get(va)
        present = row is not None
        add(f'target={hx(va)}')
        add(f'tsv_present={present}')
        if row:
            add(f'tsv_row={row["line"]}')
        else:
            add('tsv_row=none')
        offset = pe.get_offset_from_rva(va - image_base)
        anchor = pe_bytes[offset:offset + 64]
        add(f'pe_file_offset={hx(offset)}')
        add(f'pe_anchor_len={len(anchor)}')
        add(f'pe_anchor_hex={anchor.hex()}')
        dwords = [int.from_bytes(anchor[i:i + 4], 'little') for i in range(0, len(anchor), 4)]
        add('pe_anchor_le_dwords=' + ' '.join(hx(dword) for dword in dwords))

    ext_rets = [row for row in ext_rows if is_ret(row['mnemonic'])]
    ret_addrs = [row['addr'] for row in rets + ext_rets]
    all_rows = sorted(rows + ext_rows, key=lambda row: row['addr'])
    all_addrs = [row['addr'] for row in all_rows]
    add(f'extended_boundary_scan_range={hx(EXT_LO)}..{hx(EXT_HI)}')
    add(f'extended_boundary_scan_row_count={len(ext_rows)}')
    add(f'extended_boundary_ret_count={len(ext_rets)}')
    add('=== 3. RET-BOUNDED BODY CONTAINING ALL THREE TARGETS ===')
    for va in TARGETS:
        preceding = [ret for ret in ret_addrs if ret < va]
        following = [ret for ret in ret_addrs if ret > va]
        add(f'target={hx(va)} nearest_preceding_ret={hx(max(preceding)) if preceding else "none"} '
            f'first_following_ret={hx(min(following)) if following else "none"}')
    common_pre = [ret for ret in ret_addrs if ret < min(TARGETS)]
    common_post = [ret for ret in ret_addrs if ret > max(TARGETS)]
    if common_pre and common_post:
        body_pre, body_post = max(common_pre), min(common_post)
        body_clean = True
        body = [row for row in all_rows if body_pre < row['addr'] < body_post]
    else:
        body_pre, body_post = None, None
        body_clean = False
        body = []
    add(f'smallest_shared_ret_bounded_body={hxopt(body_pre)}..{hxopt(body_post)}')
    add(f'body_cleanly_bounded_by_rets={body_clean}')
    add(f'body_row_count={len(body)}')
    add(f'body_cap={BODY_CAP}')
    if body:
        body_positions = [i for i, row in enumerate(body) if TARGETS[0] <= row['addr'] <= TARGETS[2]]
        if body_positions:
            lo_pos = max(0, body_positions[0] - (BODY_CAP - len(body_positions)) // 2)
            hi_pos = min(len(body), lo_pos + BODY_CAP)
            lo_pos = max(0, hi_pos - BODY_CAP)
        else:
            lo_pos, hi_pos = 0, min(len(body), BODY_CAP)
        body_print = body[lo_pos:hi_pos]
        if len(body) > BODY_CAP:
            add(f'body_print_status=centered_excerpt_{len(body_print)}_of_{len(body)}_rows')
        else:
            add('body_print_status=complete')
    else:
        body_print = []
        add('body_print_status=empty')
    for row in body_print:
        add(f'BODY\t{row["line"]}')

    body_set = {row['addr'] for row in body}
    transfers_first = {}
    transfers_second = {}
    transfers_both = {}
    direct_targets = []
    if body:
        for row in body:
            if not is_transfer(row['mnemonic']) or is_ret(row['mnemonic']):
                continue
            target, source = decode_target(row['addr'], row['mnemonic'], row['operands'], row['raw'])
            next_pos = all_addrs.index(row['addr']) + 1
            fallthrough = all_addrs[next_pos] if next_pos < len(all_addrs) else None
            first_edge = (target == TARGETS[0]) or (fallthrough == TARGETS[0])
            second_edge = (target == TARGETS[1]) or (fallthrough == TARGETS[1])
            record = (f'branch={hx(row["addr"])}\tbytes={row["raw"]}\tmnemonic={row["mnemonic"]}\t'
                      f'operands={row["operands"]}\ttarget={hx(target) if target is not None else "none"}\t'
                      f'target_decode={source}\tfallthrough={hx(fallthrough) if fallthrough is not None else "none"}\t'
                      f'edge_to_first_store={first_edge}\tedge_to_second_store={second_edge}')
            if target is not None:
                if target < TARGETS[0]:
                    region = 'below_0x66a9d6'
                elif target < TARGETS[1]:
                    region = 'between_0x66a9d6_and_0x66af05'
                else:
                    region = 'at_or_above_0x66af05'
                if target not in body_set:
                    region += '_outside_common_body'
                else:
                    region += '_inside_common_body'
                direct_targets.append((row['addr'], target, region))
                record += f'\ttarget_region={region}'
            else:
                record += '\ttarget_region=unresolved'
            if first_edge:
                transfers_first[row['addr']] = record
            if second_edge:
                transfers_second[row['addr']] = record
            if first_edge and second_edge:
                transfers_both[row['addr']] = record

    add('=== 4. BRANCH EDGES REACHING STORES (DECISIVE) ===')
    add(f'conditional_or_direct_branches_with_edge_to_first_store={len(transfers_first)}')
    for addr in sorted(transfers_first):
        add(transfers_first[addr])
    add(f'conditional_or_direct_branches_with_edge_to_second_store={len(transfers_second)}')
    for addr in sorted(transfers_second):
        add(transfers_second[addr])
    add(f'branches_with_edge_to_both_stores={len(transfers_both)}')
    for addr in sorted(transfers_both):
        add(transfers_both[addr])
    between_branches = [row for row in body if TARGETS[0] < row['addr'] < TARGETS[1] and is_transfer(row['mnemonic']) and not is_ret(row['mnemonic'])]
    branch_rows = [row for row in between_branches if row['mnemonic'] == 'jmp' or row['mnemonic'].startswith('j') or row['mnemonic'].startswith('loop')]
    add(f'transfer_instructions_strictly_between_two_store_addresses={len(between_branches)}')
    add(f'diverting_branches_strictly_between_two_store_addresses={len(branch_rows)}')
    edge_escapes = 0
    edge_rejoins = 0
    for row in between_branches:
        target, source = decode_target(row['addr'], row['mnemonic'], row['operands'], row['raw'])
        pos = all_addrs.index(row['addr']) if row['addr'] in all_addrs else -1
        ft = all_addrs[pos + 1] if pos >= 0 and pos + 1 < len(all_addrs) else None
        is_call = row['mnemonic'] == 'call'
        taken_status = 'call_returns' if is_call else edge_region(target, TARGETS[0], TARGETS[1])
        ft_status = edge_region(ft, TARGETS[0], TARGETS[1])
        if not is_call:
            if taken_status in ('past_second_store', 'before_or_at_first_store') or ft_status in ('past_second_store', 'before_or_at_first_store'):
                edge_escapes += 1
            else:
                edge_rejoins += 1
        add(f'INTERVENING\t{hx(row["addr"])}\t{row["raw"]}\t{row["mnemonic"]}\t{row["operands"]}\t'
            f'target={hx(target) if target is not None else "none"}\tdecode={source}\t'
            f'fallthrough={hx(ft) if ft is not None else "none"}\t'
            f'taken_region={taken_status}\tfallthrough_region={ft_status}')
    add(f'diverting_branches_with_all_edges_rejoining_before_second_store={edge_rejoins}')
    add(f'diverting_branches_with_edge_escaping_store_span={edge_escapes}')
    add(f'direct_call_instructions_between_stores={len(between_branches) - len(branch_rows)}')
    fake_row = index.get(FAKE)
    add(f'fake_address_{hx(FAKE)}_present_in_tsv={fake_row is not None}')
    add(f'fallthrough_after_first_store={hx(index[TARGETS[0] + 6]["addr"]) if TARGETS[0] + 6 in index else "none"}')
    add(f'first_store_raw={index[TARGETS[0]]["raw"] if TARGETS[0] in index else "none"}')

    add('=== 4B. ALL DIRECT BRANCH TARGETS IN COMMON BODY ===')
    add(f'direct_target_count_inside_body={len(direct_targets)}')
    for branch_addr, target, region in direct_targets:
        add(f'branch={hx(branch_addr)} target={hx(target)} region={region}')
    for label, low, high in (
        ('below_0x66a9d6', 0, TARGETS[0] - 1),
        ('between_0x66a9d6_and_0x66af05', TARGETS[0], TARGETS[1] - 1),
        ('at_or_above_0x66af05', TARGETS[1], 0xFFFFFFFF),
    ):
        count = sum(1 for _, target, _ in direct_targets if low <= target <= high)
        add(f'target_region_count[{label}]={count}')
    outside_count = sum(1 for _, target, _ in direct_targets if target not in body_set)
    add(f'target_region_count[outside_common_body]={outside_count}')

    add('=== 5. WRITES TO THE STORE DESTINATION OPERAND IN COMMON BODY ===')
    dest_operand, dest_dword = 'dword ptr [ebx]', 0x7E4E78
    add(f'destination_operand={dest_operand}')
    add(f'destination_immediate_from_first_store={hx(dest_dword)}')
    writes = []
    for row in body:
        if row['mnemonic'].startswith('mov') and row['operands'].lower().startswith(dest_operand):
            writes.append(row)
    add(f'write_count={len(writes)}')
    for row in writes:
        add(f'WRITE\t{hx(row["addr"])}\t{row["raw"]}\t{row["mnemonic"]}\t{row["operands"]}')
    add('write_order_note=static_address_order_only; no runtime execution order is claimed')

    add('=== 6. SYMBOL CROSS-CHECK FOR THREE IMMEDIATES ===')
    symbol_data = json.loads(SYMS.read_text(encoding='utf-8'))
    symbols_note = []
    wanted = {'7E4E78', '7E4DD8', '7E4DB8'}
    for cls in symbol_data.get('classes', {}).values():
        vtable = cls.get('vtable_va') or ''
        normalized = vtable.upper().lstrip('0X')
        if normalized in wanted:
            symbols_note.append(f'{vtable}\t{cls.get("name")}\tvfunc_count={cls.get("vfunc_count")}')
    add(f'symbol_class_matches={len(symbols_note)}')
    for note in symbols_note:
        add(note)

    add('=== 6B. CONTROLS ===')
    all_present = all(target in index for target in TARGETS)
    all_anchors = True
    for va in TARGETS:
        offset = pe.get_offset_from_rva(va - image_base)
        if len(pe_bytes[offset:offset + 64]) != 64:
            all_anchors = False
    anchors_ok = bool(all_anchors)
    hashes_ok = tsv_hash == EXP_TSV and pe_hash == EXP_PE and syms_hash == EXP_SYMS
    positive_controls = all_present and anchors_ok and bool(rets) and tsv_lines > 0
    add(f'all_three_targets_present_in_tsv={all_present}')
    add(f'all_pe_anchors_are_64_bytes={anchors_ok}')
    add(f'all_hash_anchors_match={hashes_ok}')
    add(f'at_least_one_ret_in_window={bool(rets)}')
    add(f'corpus_row_count_positive={tsv_lines > 0}')
    add(f'positive_controls_pass={positive_controls}')
    add(f'negative_control_fake_0x66a9d7_not_treated_as_target={fake_row is None}')
    add('negative_control_result_text_must_have_zero_CR_and_zero_backticks=checked_by_shell_after_write')

    add('=== 7. VERDICT ===')
    if not body_clean or not all_present or not hashes_ok:
        verdict = 'H3'
        reason = 'body/hash/target controls failed'
    elif edge_escapes > 0:
        verdict = 'H1'
        reason = (f'{edge_escapes} diverting branch(es) between the two stores have an edge '
                  'leaving the 0x66a9d6..0x66af05 span; no fall-through path connects the stores')
    elif branch_rows:
        verdict = 'H2'
        reason = (f'{len(branch_rows)} diverting branch(es) between the stores all rejoin before '
                  '0x66af05; direct calls return; both stores lie on one fall-through path in the '
                  'same ret-bounded body, so the later write statically supersedes the earlier one')
    else:
        verdict = 'H2'
        reason = ('zero diverting branches between the stores; one contiguous fall-through path '
                  'in the same ret-bounded body; the later write statically supersedes the earlier one')
    add(f'verdict={verdict}')
    add(f'verdict_reason={reason}')
    add('verdict_scope=static address-ordered evidence only; no claim about runtime execution order')

    OUT.write_text('\n'.join(lines) + '\n', encoding='utf-8', newline='\n')
    print(f'wrote {OUT}')
    print(f'result_lines={len(lines)} tsv_lines={tsv_lines} window_rows={len(rows)} '
          f'rets={len(rets)} transfers={len(transfers)} body_rows={len(body)} '
          f'writes={len(writes)} verdict={verdict}')


if __name__ == '__main__':
    main()
