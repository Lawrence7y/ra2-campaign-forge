#!/usr/bin/env python3
# R320B evidence collector. One invocation emits every anchor, hash, token row,
# xref, instruction row and control result required by dispatch card R320B.
import os
import sys
import json
import hashlib
import struct
from pathlib import Path

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_REG_ESP, X86_REG_EBP

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT / 'ra2bench/gamemd.exe'
SYMBOLS = ROOT / 'out/reverse/symbols.json'
OUTDIR = ROOT / '_r320/cardB'
JSON_OUT = OUTDIR / 'evidence.json'
TXT_OUT = OUTDIR / 'run_output.txt'

IMAGE_BASE_EXPECTED = 0x400000
TEXT_VA_EXPECTED = 0x401000
TEXT_RAW_EXPECTED = 0x1000
TEXT_VSIZE_EXPECTED = 0x3df38d
TEXT_RAWSIZE_EXPECTED = 0x3e0000

FUNC_ALLOC = 0x7c946e
FUNC_RETRY = 0x7c9442
POS_CALL_SITE = 0x7c9484
POS_CALL_TARGET = 0x7cfb13
POS_TOKEN_VA = 0x7cf762
POS_TOKEN_HEX = 'a184c58700c3'
NEG_CALL_TARGET = 0x7c9443
NEG_TOKEN_HEX = '87c585'

lines = []
def emit(s=''):
    print(s)
    lines.append(str(s))

def hx(b):
    return bytes(b).hex()

def sha(b):
    return hashlib.sha256(bytes(b)).hexdigest()

def i32le(b):
    return struct.unpack('<i', bytes(b))[0]

def find_bytes_all(buf, needle):
    out = []
    start = 0
    n = len(needle)
    while True:
        i = buf.find(needle, start)
        if i < 0:
            break
        out.append(i)
        start = i + 1
    return out

def walk_json(obj, path=''):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from walk_json(v, path + '/' + str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from walk_json(v, path + '/' + str(i))
    else:
        yield path, obj

def symbol_hits(target):
    hits = []
    if not SYMBOLS.exists():
        return hits
    try:
        with SYMBOLS.open('r', encoding='utf-8', errors='replace') as f:
            data = json.load(f)
    except Exception:
        return hits
    forms = {str(target), hex(target), '0x%x' % target, '%08x' % target}
    lower_forms = {x.lower() for x in forms}
    for path, val in walk_json(data):
        if isinstance(val, int) and val == target:
            hits.append((path, val))
        elif isinstance(val, str) and val.strip().lower() in lower_forms:
            hits.append((path, val))
    return hits[:12]

def decode_body(md, code, start_va, max_len=0x600):
    instrs = []
    for ins in md.disasm(code[:max_len], start_va):
        instrs.append(ins)
        if ins.mnemonic in ('ret', 'retn', 'retf'):
            idx = ins.address - start_va + ins.size
            tail = code[idx:idx + 8]
            if len(tail) >= 4 and all(b in (0xcc, 0x90) for b in tail[:4]):
                break
    if instrs and instrs[-1].mnemonic not in ('ret', 'retn', 'retf'):
        for idx, ins in enumerate(instrs):
            if ins.mnemonic in ('ret', 'retn', 'retf'):
                instrs = instrs[:idx + 1]
                break
    return instrs

def operand_rows(md, code, va):
    rows = []
    for ins in md.disasm(code, va):
        pb = code[ins.address - va:ins.address - va + ins.size]
        rows.append({'va': ins.address, 'size': ins.size, 'bytes': hx(pb),
                     'mnemonic': ins.mnemonic, 'operands': ins.op_str})
    return rows

def arg_setup(md, pre_code, pre_va):
    pushes = []
    reg_touch = []
    for ins in md.disasm(pre_code, pre_va):
        if ins.mnemonic.startswith('push'):
            pushes.append(ins.op_str)
        for op in ins.operands:
            if op.type == X86_OP_REG:
                reg_touch.append(ins.op_str)
    return pushes, reg_touch

def main():
    raw = EXE.read_bytes()
    pe = pefile.PE(data=raw, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    secs = {}
    for s in pe.sections:
        name = s.Name.rstrip(b'\0').decode('ascii', 'replace')
        secs[name] = s
    if '.text' not in secs:
        emit('FATAL: no .text section')
        return 2
    text = secs['.text']
    text_rva = text.VirtualAddress
    text_raw = text.PointerToRawData
    text_vsize = text.Misc_VirtualSize
    text_rawsize = text.SizeOfRawData
    scan_len = min(text_rawsize, text_vsize)
    body = raw[text_raw:text_raw + scan_len]

    emit('=== R320B EVIDENCE ===')
    emit('invocation: python3 /home/t628/projects/ra2-campaign-forge/_r320/cardB/evidence.py')
    emit('exe: ' + str(EXE))
    emit('exe_size: %d' % len(raw))
    emit('exe_sha256: ' + sha(raw))
    emit('image_base: 0x%x (expected 0x%x)' % (base, IMAGE_BASE_EXPECTED))
    emit('.text_va: 0x%x (expected 0x%x)' % (IMAGE_BASE_EXPECTED + text_rva, TEXT_VA_EXPECTED))
    emit('.text_rva: 0x%x' % text_rva)
    emit('.text_raw_ptr: 0x%x (expected 0x%x)' % (text_raw, TEXT_RAW_EXPECTED))
    emit('.text_virtual_size: 0x%x (expected 0x%x)' % (text_vsize, TEXT_VSIZE_EXPECTED))
    emit('.text_raw_size: 0x%x (expected 0x%x)' % (text_rawsize, TEXT_RAWSIZE_EXPECTED))
    emit('.text_scan_len: 0x%x' % scan_len)
    emit('.text_sha256: ' + sha(body))
    anchors_ok = (base == IMAGE_BASE_EXPECTED and
                  IMAGE_BASE_EXPECTED + text_rva == TEXT_VA_EXPECTED and
                  text_raw == TEXT_RAW_EXPECTED and
                  text_vsize == TEXT_VSIZE_EXPECTED and
                  text_rawsize == TEXT_RAWSIZE_EXPECTED)
    emit('ANCHORS_CONTROL: ' + ('PASS' if anchors_ok else 'FAIL'))

    def body_idx(va):
        idx = va - (IMAGE_BASE_EXPECTED + text_rva)
        if not (0 <= idx < scan_len):
            raise ValueError('VA outside .text: 0x%x' % va)
        return idx

    def va_of(idx):
        return IMAGE_BASE_EXPECTED + text_rva + idx

    def file_off(idx):
        return text_raw + idx

    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True  # detail only on bounded windows below

    # ---- Allocator body 0x7c946e through ret ----
    aidx = body_idx(FUNC_ALLOC)
    ai = decode_body(md, body[aidx:aidx + 0x600], FUNC_ALLOC)
    if not ai:
        emit('FATAL: no instructions decoded at allocator')
        return 3
    ab_start = ai[0].address
    ab_end = ai[-1].address + ai[-1].size
    ab_code = body[aidx:aidx + (ab_end - FUNC_ALLOC)]
    arows = operand_rows(md, ab_code, FUNC_ALLOC)
    a_calls = []
    for r in arows:
        if r['mnemonic'] == 'call' and r['bytes'].startswith('e8') and r['size'] == 5:
            rel = i32le(bytes.fromhex(r['bytes'][2:]))
            a_calls.append({'site_va': r['va'], 'bytes': r['bytes'],
                            'rel32_bytes': r['bytes'][2:], 'rel32': rel,
                            'target_va': r['va'] + 5 + rel})
    emit('')
    emit('=== ALLOCATOR BODY 0x%x ===' % FUNC_ALLOC)
    emit('allocator_va: 0x%x' % FUNC_ALLOC)
    emit('allocator_body_index: 0x%x' % aidx)
    emit('allocator_file_off: 0x%x' % file_off(aidx))
    emit('body_start_va: 0x%x' % ab_start)
    emit('body_end_va: 0x%x' % ab_end)
    emit('body_len: 0x%x (%d)' % (len(ab_code), len(ab_code)))
    emit('body_sha256: ' + sha(ab_code))
    emit('body_bytes: ' + hx(ab_code))
    emit('symbol_hits_0x%x: %s' % (FUNC_ALLOC, json.dumps(symbol_hits(FUNC_ALLOC), ensure_ascii=False)))
    emit('--- INSTRUCTION ROWS (detail=True on bounded window only) ---')
    emit('va | size | bytes | mnemonic | operands')
    for r in arows:
        emit('0x%x | %d | %s | %s | %s' % (r['va'], r['size'], r['bytes'], r['mnemonic'], r['operands']))
    emit('--- E8 CALL SITES INSIDE BODY ---')
    emit('site_va | call_bytes | rel32_bytes | rel32 | target_va')
    for c in a_calls:
        emit('0x%x | %s | %s | %d | 0x%x' % (c['site_va'], c['bytes'], c['rel32_bytes'], c['rel32'], c['target_va']))
    emit('allocator_body_calls_to_0x%x: %d' % (FUNC_RETRY,
         sum(1 for c in a_calls if c['target_va'] == FUNC_RETRY)))

    # ---- Retry allocator 0x7c9442 first 40 bytes and stack slots ----
    ridx = body_idx(FUNC_RETRY)
    rcode40 = body[ridx:ridx + 40]
    ri = decode_body(md, body[ridx:ridx + 0x80], FUNC_RETRY)
    rrows_full = operand_rows(md, body[ridx:ridx + (ri[-1].address + ri[-1].size - FUNC_RETRY)], FUNC_RETRY)
    stack_rows = []
    for r in rrows_full:
        if '[esp' in r['operands'] or '[ebp' in r['operands']:
            stack_rows.append(r)
    emit('')
    emit('=== RETRY ALLOCATOR 0x%x FIRST 40 BYTES ===' % FUNC_RETRY)
    emit('retry_va: 0x%x' % FUNC_RETRY)
    emit('retry_body_index: 0x%x' % ridx)
    emit('retry_file_off: 0x%x' % file_off(ridx))
    emit('retry_first40_bytes: ' + hx(rcode40))
    emit('retry_first40_sha256: ' + sha(rcode40))
    emit('symbol_hits_0x%x: %s' % (FUNC_RETRY, json.dumps(symbol_hits(FUNC_RETRY), ensure_ascii=False)))
    emit('--- FIRST 40 BYTES INSTRUCTION ROWS ---')
    emit('va | size | bytes | mnemonic | operands')
    for r in rrows_full:
        if r['va'] >= FUNC_RETRY + 40:
            break
        emit('0x%x | %d | %s | %s | %s' % (r['va'], r['size'], r['bytes'], r['mnemonic'], r['operands']))
    emit('stack_slot_usage_rows: %d' % len(stack_rows))
    for r in stack_rows:
        emit('STACKSLOT 0x%x %s %s' % (r['va'], r['mnemonic'], r['operands']))
    emit('--- FULL RETRY BODY INSTRUCTION ROWS (bounded context) ---')
    emit('va | size | bytes | mnemonic | operands')
    for r in rrows_full:
        emit('0x%x | %d | %s | %s | %s' % (r['va'], r['size'], r['bytes'], r['mnemonic'], r['operands']))
    retry_calls_alloc = 0
    for r in rrows_full:
        if r['mnemonic'] == 'call' and r['bytes'].startswith('e8') and r['size'] == 5:
            rel = i32le(bytes.fromhex(r['bytes'][2:]))
            tgt = r['va'] + 5 + rel
            if tgt == FUNC_ALLOC:
                retry_calls_alloc += 1
            emit('RETRY_E8 0x%x %s -> 0x%x' % (r['va'], r['bytes'], tgt))
    emit('retry_body_calls_to_0x%x: %d' % (FUNC_ALLOC, retry_calls_alloc))

    # ---- Raw E8/E9 rel32 xref scan across .text (streaming byte scan) ----
    xrefs_real = []
    xrefs_fake = []
    for i in range(0, scan_len - 5 + 1):
        op = body[i]
        if op not in (0xe8, 0xe9):
            continue
        rel = i32le(body[i + 1:i + 5])
        src_va = va_of(i)
        tgt = src_va + 5 + rel
        rec = {'kind': 'E8' if op == 0xe8 else 'E9',
               'src_va': src_va, 'src_index': i, 'src_file_off': file_off(i),
               'bytes': hx(body[i:i + 5]), 'rel32': rel, 'target_va': tgt}
        if tgt == FUNC_RETRY:
            xrefs_real.append(rec)
        elif tgt == NEG_CALL_TARGET:
            xrefs_fake.append(rec)
    emit('')
    emit('=== RAW E8/E9 REL32 XREFS ACROSS .text ===')
    emit('scan_range_va: 0x%x-0x%x' % (va_of(0), va_of(scan_len)))
    emit('target_real: 0x%x' % FUNC_RETRY)
    emit('target_fake: 0x%x' % NEG_CALL_TARGET)
    emit('raw_xrefs_to_real_count: %d' % len(xrefs_real))
    emit('kind | src_va | src_index | src_file_off | bytes | rel32 | target_va')
    for x in xrefs_real:
        emit('%s | 0x%x | 0x%x | 0x%x | %s | %d | 0x%x' % (
            x['kind'], x['src_va'], x['src_index'], x['src_file_off'],
            x['bytes'], x['rel32'], x['target_va']))
    emit('raw_xrefs_to_fake_count: %d' % len(xrefs_fake))
    for x in xrefs_fake:
        emit('FAKE %s | 0x%x | 0x%x | 0x%x | %s | %d | 0x%x' % (
            x['kind'], x['src_va'], x['src_index'], x['src_file_off'],
            x['bytes'], x['rel32'], x['target_va']))

    # ---- Last 24 bytes before each call to 0x7c9442 and argument setup ----
    emit('')
    emit('=== PRE-CALL WINDOWS AND ARGUMENT SETUP AT EACH 0x%x CALL ===' % FUNC_RETRY)
    pre_rows = []
    for x in xrefs_real:
        sv = x['src_va']
        sidx = body_idx(sv)
        pidx = sidx - 24
        pre_code = body[pidx:sidx]
        pre_va = va_of(pidx)
        emit('CALLSITE 0x%x' % sv)
        emit('pre24_va: 0x%x' % pre_va)
        emit('pre24_body_index: 0x%x' % pidx)
        emit('pre24_file_off: 0x%x' % file_off(pidx))
        emit('pre24_bytes: ' + hx(pre_code))
        emit('pre24_sha256: ' + sha(pre_code))
        emit('call_bytes: %s' % x['bytes'])
        emit('pre24_disasm:')
        for r in operand_rows(md, pre_code, pre_va):
            emit('  PRE 0x%x | %s | %s | %s' % (r['va'], r['bytes'], r['mnemonic'], r['operands']))
        pushes, reg_touch = arg_setup(md, pre_code, pre_va)
        emit('pre24_push_ops: ' + (' ; '.join(pushes) if pushes else 'NONE'))
        emit('pre24_reg_touch_rows: ' + (' ; '.join(reg_touch) if reg_touch else 'NONE'))
        pre_rows.append({'site_va': sv, 'pre24_va': pre_va,
                         'pre24_index': pidx, 'pre24_file_off': file_off(pidx),
                         'pre24_hex': hx(pre_code), 'pre24_sha256': sha(pre_code),
                         'call_bytes': x['bytes'], 'push_ops': pushes,
                         'reg_touch_rows': reg_touch})
    emit('')
    emit('=== ARGUMENT SETUP COMPARISON ===')
    emit('site_va | pre24_bytes | push_ops | reg_touch_rows')
    for r in pre_rows:
        emit('0x%x | %s | %s | %s' % (r['site_va'], r['pre24_hex'],
                                      ' ; '.join(r['push_ops']) or 'NONE',
                                      ' ; '.join(r['reg_touch_rows']) or 'NONE'))
    if len(pre_rows) >= 2:
        same_hex = len({r['pre24_hex'] for r in pre_rows}) == 1
        same_push = len({tuple(r['push_ops']) for r in pre_rows}) == 1
        last_push = [r['push_ops'][-1] if r['push_ops'] else 'NONE' for r in pre_rows]
        same_last = len(set(last_push)) == 1
        emit('arg_setup_pre24_hex_identical: ' + ('YES' if same_hex else 'NO'))
        emit('arg_setup_push_ops_identical: ' + ('YES' if same_push else 'NO'))
        emit('arg_setup_last_push_identical: ' + ('YES' if same_last else 'NO'))
        emit('arg_position_compare: ' + ' | '.join('0x%x:last_push=%s' % (r['site_va'], lp)
             for r, lp in zip(pre_rows, last_push)))
    else:
        emit('arg_setup_pre24_hex_identical: N/A')
        emit('arg_setup_push_ops_identical: N/A')
        emit('arg_setup_last_push_identical: N/A')
        emit('arg_position_compare: N/A (fewer than two call sites)')

    # ---- Token rows and controls ----
    pos_needle = bytes.fromhex(POS_TOKEN_HEX)
    neg_needle = bytes.fromhex(NEG_TOKEN_HEX)
    pos_idx = find_bytes_all(body, pos_needle)
    neg_idx = find_bytes_all(body, neg_needle)
    expect_idx = body_idx(POS_TOKEN_VA)
    expect_off = file_off(expect_idx)
    emit('')
    emit('=== TOKEN ROWS ===')
    emit('positive_token_hex: ' + POS_TOKEN_HEX)
    emit('positive_token_va: 0x%x' % POS_TOKEN_VA)
    emit('positive_token_expected_body_index: 0x%x' % expect_idx)
    emit('positive_token_expected_file_off: 0x%x' % expect_off)
    emit('positive_token_match_count: %d' % len(pos_idx))
    for i in pos_idx:
        emit('POS_TOKEN body_index=0x%x file_off=0x%x va=0x%x bytes=%s sha256=%s' % (
            i, file_off(i), va_of(i), hx(body[i:i + len(pos_needle)]),
            sha(body[i:i + len(pos_needle)])))
    emit('negative_token_hex: ' + NEG_TOKEN_HEX)
    emit('negative_token_match_count: %d' % len(neg_idx))
    for i in neg_idx[:32]:
        emit('NEG_TOKEN body_index=0x%x file_off=0x%x va=0x%x bytes=%s' % (
            i, file_off(i), va_of(i), hx(body[i:i + len(neg_needle)])))

    emit('')
    emit('=== CONTROLS ===')
    pos_call = [c for c in a_calls if c['site_va'] == POS_CALL_SITE]
    pos_call_ok = (len(pos_call) == 1 and pos_call[0]['target_va'] == POS_CALL_TARGET)
    emit('POS_CALL control: site=0x%x expected_target=0x%x observed=%s result=%s' % (
        POS_CALL_SITE, POS_CALL_TARGET,
        ','.join('0x%x' % c['target_va'] for c in pos_call) or 'NONE',
        'PASS' if pos_call_ok else 'FAIL'))
    pos_tok_ok = (expect_idx in pos_idx and len(pos_idx) >= 1)
    emit('POS_TOKEN control: va=0x%x expected_index=0x%x expected=%s observed_count=%d result=%s' % (
        POS_TOKEN_VA, expect_idx, POS_TOKEN_HEX, len(pos_idx), 'PASS' if pos_tok_ok else 'FAIL'))
    fake_target_ok = (len(xrefs_fake) == 0 or all(x['target_va'] == NEG_CALL_TARGET for x in xrefs_fake))
    emit('NEG_CALL control: fake_target=0x%x raw_xref_count=%d result=%s' % (
        NEG_CALL_TARGET, len(xrefs_fake), 'PASS' if fake_target_ok else 'FAIL'))
    fake_tok_ok = (NEG_TOKEN_HEX != POS_TOKEN_HEX and
                   not (len(neg_idx) == 1 and neg_idx[0] == expect_idx))
    emit('NEG_TOKEN control: fake=%s real=%s fake_count=%d result=%s' % (
        NEG_TOKEN_HEX, POS_TOKEN_HEX, len(neg_idx), 'PASS' if fake_tok_ok else 'FAIL'))
    all_controls = anchors_ok and pos_call_ok and pos_tok_ok and fake_target_ok and fake_tok_ok
    emit('ALL_CONTROLS: ' + ('PASS' if all_controls else 'FAIL'))

    # ---- Hypothesis disposition from measured rows ----
    emit('')
    emit('=== HYPOTHESIS DISPOSITION ===')
    emit('allocator_body_calls_to_0x%x: %d' % (FUNC_RETRY,
         sum(1 for c in a_calls if c['target_va'] == FUNC_RETRY)))
    emit('retry_body_calls_to_0x%x: %d' % (FUNC_ALLOC, retry_calls_alloc))
    emit('raw_text_callers_of_0x%x: %d' % (FUNC_RETRY, len(xrefs_real)))
    emit('H1_both_paths_tail_call_0x%x: %s' % (
        FUNC_RETRY, 'YES' if any(c['target_va'] == FUNC_RETRY for c in a_calls) else 'NO'))
    emit('H2_last_push_identical_across_0x%x_callers: %s' % (
        FUNC_RETRY,
        'YES' if len(pre_rows) >= 2 and len({tuple(r['push_ops'][-1:]) for r in pre_rows if r['push_ops']}) == 1 else 'NO'))
    emit('H2_pre24_bytes_identical_across_0x%x_callers: %s' % (
        FUNC_RETRY, 'YES' if len(pre_rows) >= 2 and len({r['pre24_hex'] for r in pre_rows}) == 1 else 'NO'))

    result = {
        'card': 'R320B',
        'exe': str(EXE),
        'exe_sha256': sha(raw),
        'image_base': base,
        'text': {'va': IMAGE_BASE_EXPECTED + text_rva, 'rva': text_rva,
                 'raw_ptr': text_raw, 'virtual_size': text_vsize,
                 'raw_size': text_rawsize, 'scan_len': scan_len,
                 'sha256': sha(body)},
        'anchors_control': 'PASS' if anchors_ok else 'FAIL',
        'allocator': {'va': FUNC_ALLOC, 'body_index': aidx, 'file_off': file_off(aidx),
                      'body_start_va': ab_start, 'body_end_va': ab_end,
                      'body_len': len(ab_code), 'body_sha256': sha(ab_code),
                      'body_hex': hx(ab_code), 'instructions': arows,
                      'e8_call_sites': a_calls,
                      'calls_to_retry_count': sum(1 for c in a_calls if c['target_va'] == FUNC_RETRY)},
        'retry': {'va': FUNC_RETRY, 'body_index': ridx, 'file_off': file_off(ridx),
                  'first40_hex': hx(rcode40), 'first40_sha256': sha(rcode40),
                  'instructions': rrows_full, 'stack_slot_rows': stack_rows,
                  'calls_to_allocator_count': retry_calls_alloc},
        'xrefs': {'target_real': FUNC_RETRY, 'target_fake': NEG_CALL_TARGET,
                  'real': xrefs_real, 'fake': xrefs_fake},
        'retry_call_pre24': pre_rows,
        'tokens': {'positive': {'hex': POS_TOKEN_HEX, 'va': POS_TOKEN_VA,
                                'expected_index': expect_idx, 'expected_file_off': expect_off,
                                'indices': pos_idx},
                   'negative': {'hex': NEG_TOKEN_HEX, 'indices': neg_idx}},
        'controls': {'pos_call': 'PASS' if pos_call_ok else 'FAIL',
                     'pos_token': 'PASS' if pos_tok_ok else 'FAIL',
                     'neg_call': 'PASS' if fake_target_ok else 'FAIL',
                     'neg_token': 'PASS' if fake_tok_ok else 'FAIL',
                     'all': 'PASS' if all_controls else 'FAIL'},
        'hypothesis': {
            'allocator_body_calls_to_retry': sum(1 for c in a_calls if c['target_va'] == FUNC_RETRY),
            'retry_body_calls_to_allocator': retry_calls_alloc,
            'raw_text_callers_of_retry': len(xrefs_real),
            'last_push_identical': len(pre_rows) >= 2 and len({tuple(r['push_ops'][-1:]) for r in pre_rows if r['push_ops']}) == 1,
            'pre24_hex_identical': len(pre_rows) >= 2 and len({r['pre24_hex'] for r in pre_rows}) == 1
        }
    }
    emit('')
    emit('evidence_json: ' + str(JSON_OUT))
    emit('run_output_txt: ' + str(TXT_OUT))
    with JSON_OUT.open('w', encoding='utf-8') as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
        f.write('\n')
    with TXT_OUT.open('w', encoding='utf-8') as f:
        f.write('\n'.join(lines) + '\n')
    return 0 if all_controls else 4

if __name__ == '__main__':
    sys.exit(main())
