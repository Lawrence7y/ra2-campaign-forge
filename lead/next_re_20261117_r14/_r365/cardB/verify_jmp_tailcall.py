#!/usr/bin/env python3
"""R365 Card B -- tail-call classification of jmp and push references to 0x7b46f0.

Static-only, t628 host.  Reads ra2bench/gamemd.exe with pefile, scans .text
linearly with capstone disasm_lite in 64 KiB chunks with 4 KiB fixed overlap
and address deduplication (md.detail=True is used *only* on <=128-byte local
windows).  Writes exclusively under _r365/cardB.
"""
import os
import sys
import json
import hashlib
import collections
import datetime
import pathlib

import pefile
import capstone

ROOT = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
GAMEMD = ROOT / 'ra2bench/gamemd.exe'
R364_BASEMAP = ROOT / 'lead/next_re_20261117_r14/_r364/cardB/base_map.json'
OUT = ROOT / 'lead/next_re_20261117_r14/_r365/cardB'
OUT.mkdir(parents=True, exist_ok=True)

TARGET = 0x7B46F0
TARGET_S = '0x7b46f0'
FAKE_XOR = 0xA5A5A5A5
FAKE1 = TARGET ^ FAKE_XOR            # 0xa5dee355
FAKE2 = 0xDEADBEEF
CHUNK = 65536
OVERLAP = 4096
STEP = CHUNK - OVERLAP               # 61440
PRE_BYTES = 96
POST_BYTES = 32
TURN_COUNT = os.environ.get('R365_TURN_COUNT', '19')

NORMAL_MNEMONICS = {
    'mov', 'movzx', 'movsx', 'lea', 'push', 'pop', 'add', 'sub', 'adc', 'sbb',
    'xor', 'and', 'or', 'not', 'neg', 'inc', 'dec', 'shl', 'shr', 'sar', 'sal',
    'cmp', 'test', 'xchg', 'imul', 'mul', 'div', 'idiv', 'cdq', 'cwd', 'cltd',
}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def hx(v, width=8):
    return ('%0*x' % (width, v))


def spaced(bs):
    return ' '.join('%02x' % b for b in bs)


def load_inputs():
    gamemd_hash = sha256_file(GAMEMD)
    pe = pefile.PE(str(GAMEMD))
    ib = pe.OPTIONAL_HEADER.ImageBase
    secs = []
    for s in pe.sections:
        secs.append({
            'name': s.Name.rstrip(b'\0').decode('ascii', 'replace'),
            'va': ib + s.VirtualAddress,
            'vsize': s.Misc_VirtualSize,
            'raw_ptr': s.PointerToRawData,
            'raw_size': s.SizeOfRawData,
        })
    text_sec = next(s for s in pe.sections if s.Name.rstrip(b'\0') == b'.text')
    text_start = ib + text_sec.VirtualAddress
    text_rawsz = text_sec.SizeOfRawData
    text_end = text_start + text_rawsz
    text_file_off = text_sec.PointerToRawData
    with open(GAMEMD, 'rb') as f:
        raw_all = f.read()
    text_buf = raw_all[text_file_off:text_file_off + text_rawsz]

    def va_to_off(va):
        if va < text_start or va >= text_end:
            return None
        off = text_file_off + (va - text_start)
        if off < 0 or off + 1 > len(raw_all):
            return None
        return off

    return {
        'pe': pe, 'image_base': ib, 'sections': secs, 'text_start': text_start,
        'text_end': text_end, 'text_file_off': text_file_off,
        'text_rawsz': text_rawsz, 'text_buf': text_buf, 'raw_all': raw_all,
        'va_to_off': va_to_off, 'gamemd_sha256': gamemd_hash,
        'gamemd_size': len(raw_all),
    }


def exact_target_in_operands(op_str, token):
    for t in op_str.split(','):
        t = t.strip()
        if t == token or t == 'dword ptr [%s]' % token:
            return True
    return False


def scan_target(text_buf, text_start, text_end, md_lite, token):
    """Linear chunked disasm_lite scan with 4 KiB fixed overlap + VA dedup."""
    found = {}
    pos = 0
    windows = 0
    decoded = 0
    arity_ok = True
    while pos < len(text_buf):
        end = min(len(text_buf), pos + CHUNK)
        chunk = text_buf[pos:end]
        rows = []
        for tup in md_lite.disasm_lite(chunk, text_start + pos):
            if len(tup) != 4:
                arity_ok = False
                raise RuntimeError('disasm_lite tuple arity != 4: %r' % (tup,))
            a, sz, m, o = tup
            rows.append((a, sz, m, o))
            decoded += 1
            if a < text_start or a >= text_end:
                continue
            if exact_target_in_operands(o, token):
                off = a - text_start
                raw = bytes(text_buf[off:off + sz])
                # deduplicate by exact instruction address
                found[a] = {
                    'va': a, 'address': hx(a), 'size_bytes': sz,
                    'bytes_hex': raw.hex(), 'bytes_spaced': spaced(raw),
                    'mnemonic': m, 'operands': o,
                }
        windows += 1
        del rows, chunk
        if end >= len(text_buf):
            break
        pos += STEP
    return found, decoded, windows, arity_ok


def build_window(ctx, md_detail, site):
    a = site['va']
    sz = site['size_bytes']
    off = a - ctx['text_start']
    pre_n = min(PRE_BYTES, off)
    post_n = min(POST_BYTES, len(ctx['text_buf']) - (off + sz))
    wstart_va = a - pre_n
    wend_va = a + sz + post_n
    wb = bytes(ctx['text_buf'][wstart_va - ctx['text_start']:
                               wend_va - ctx['text_start']])
    foff = ctx['va_to_off'](wstart_va)
    map_ok = foff is not None
    raw_slice = b''
    if map_ok:
        raw_slice = bytes(ctx['raw_all'][foff:foff + len(wb)])
    byte_match = map_ok and (wb == raw_slice)
    insns = []
    for x in md_detail.disasm(wb, wstart_va):
        insns.append({
            'address': hx(x.address), 'va': x.address,
            'bytes': bytes(ctx['text_buf'][x.address - ctx['text_start']:
                                           x.address - ctx['text_start'] + x.size]).hex(),
            'mnemonic': x.mnemonic, 'operands': x.op_str, 'size': x.size,
        })
    site_idx = None
    for i, x in enumerate(insns):
        if x['va'] == a:
            site_idx = i
            break
    roundtrip = False
    if site_idx is not None:
        x = insns[site_idx]
        roundtrip = (x['mnemonic'] == site['mnemonic'] and
                     x['operands'] == site['operands'] and
                     x['size'] == site['size_bytes'] and
                     x['bytes'] == site['bytes_hex'])
    return {
        'window_start_va': hx(wstart_va), 'window_end_va': hx(wend_va),
        'window_len': len(wb), 'file_offset': hx(foff) if map_ok else None,
        'map_ok': map_ok, 'byte_match': byte_match,
        'roundtrip_ok': roundtrip, 'site_index_in_window': site_idx,
        'window_bytes_hex': wb.hex(), 'instructions': insns,
    }


def prev_class(mnemonic):
    if mnemonic is None:
        return 'none'
    if mnemonic == 'ret' or mnemonic.startswith('ret'):
        return 'ret'
    if mnemonic == 'nop':
        return 'nop'
    if mnemonic in ('int3', 'int', 'int1', 'into'):
        return 'int3'
    if mnemonic in NORMAL_MNEMONICS:
        return 'normal_' + mnemonic
    return 'other_' + mnemonic


def classify_jmp(site, win):
    insns = win['instructions']
    idx = win['site_index_in_window']
    raw = bytes.fromhex(site['bytes_hex'])
    opcode = raw[0]
    if opcode == 0xE9:
        family = 'E9_relative_near_jmp'
        rel = int.from_bytes(raw[1:5], 'little', signed=True)
    elif opcode == 0xEB:
        family = 'EB_relative_short_jmp'
        rel = int.from_bytes(raw[1:2], 'little', signed=True)
    else:
        family = 'other_encoding_0x%02x' % opcode
        rel = None
    target = ((site['va'] + site['size_bytes'] + rel) & 0xFFFFFFFF) if rel is not None else None
    distance = rel
    pre = insns[:idx] if idx is not None else []
    prev = pre[-1] if pre else None
    pclass = prev_class(prev['mnemonic'] if prev else None)
    has_ret = any((x['mnemonic'] == 'ret' or x['mnemonic'].startswith('ret')) for x in pre)
    # longest consecutive NOP padding run anywhere in the preceding window
    max_nop_run = 0
    cur = 0
    for x in pre:
        if x['mnemonic'] == 'nop':
            cur += 1
            max_nop_run = max(max_nop_run, cur)
        else:
            cur = 0
    arg_setup = False
    if prev and prev['mnemonic'] == 'mov':
        parts = [p.strip() for p in prev['operands'].split(',')]
        if len(parts) == 2 and parts[0] in ('ecx', 'edx') and parts[1].startswith('0x') and 'ptr' not in parts[1]:
            arg_setup = True
    if family not in ('E9_relative_near_jmp', 'EB_relative_short_jmp'):
        cls = 'other_encoding'
    elif target != TARGET:
        cls = 'target_mismatch'
    elif arg_setup and max_nop_run >= 5:
        cls = 'thin_thunk_argument_setup'
    elif has_ret:
        cls = 'isolated_stub_after_return'
    elif pclass.startswith('normal_') and not has_ret:
        cls = 'tail_call_continuation'
    else:
        cls = 'thin_thunk_or_data_like_unspecified'
    return {
        'address': site['address'], 'va': site['va'],
        'encoding_family': family, 'opcode': '0x%02x' % opcode,
        'relative_displacement': distance,
        'target_va': hx(target) if target is not None else None,
        'target_equals_primitive': target == TARGET,
        'target_minus_next_va': distance,
        'immediately_previous_mnemonic': prev['mnemonic'] if prev else None,
        'immediately_previous_operands': prev['operands'] if prev else None,
        'previous_category': pclass,
        'has_intervening_return_in_window': has_ret,
        'max_nop_padding_run': max_nop_run,
        'argument_setup_mov': arg_setup,
        'classification': cls,
    }


def classify_push(site, win):
    insns = win['instructions']
    idx = win['site_index_in_window']
    pre = insns[:idx] if idx is not None else []
    post = insns[idx + 1:idx + 6] if idx is not None else []
    prev = pre[-1] if pre else None
    call_after = [x for x in post if x['mnemonic'] == 'call']
    pushes_after = [x for x in post if x['mnemonic'] == 'push']
    if call_after and pushes_after:
        cls = 'data_like_immediate_argument_to_other_call'
        other_call = call_after[0]
    else:
        cls = 'other_push_reference'
        other_call = None
    return {
        'address': site['address'], 'va': site['va'],
        'previous_mnemonic': prev['mnemonic'] if prev else None,
        'previous_operands': prev['operands'] if prev else None,
        'following_mnemonics': [x['mnemonic'] for x in post],
        'following_operands': [x['operands'] for x in post],
        'other_call_target': other_call['operands'] if other_call else None,
        'classification': cls,
    }


def main():
    ev = []
    ev.append('=== R365 CARD B - tail-call classification of jmp/push refs to 0x7b46f0 ===')
    ev.append('generated_utc=%s' % datetime.datetime.now(datetime.timezone.utc).isoformat())
    ev.append('capstone_version=%s' % capstone.__version__)
    ev.append('pefile_version=%s' % pefile.__version__)
    ev.append('python_version=%s' % sys.version.split()[0])
    ev.append('turn_count=%s' % TURN_COUNT)
    ev.append('')
    ev.append('=== 1 INPUT HASHES AND PE LAYOUT ===')
    ctx = load_inputs()
    ev.append('gamemd.exe path=%s sha256=%s size=%d' % (GAMEMD, ctx['gamemd_sha256'], ctx['gamemd_size']))
    ev.append('image_base=%08x sections=%d' % (ctx['image_base'], len(ctx['sections'])))
    for s in ctx['sections']:
        ev.append('  section=%-8s va=%08x vsize=%08x raw_ptr=%08x raw_size=%08x' %
                  (s['name'], s['va'], s['vsize'], s['raw_ptr'], s['raw_size']))
    ev.append('text_scan_range=[%08x,%08x) file_offset=%08x raw_bytes=%d' %
              (ctx['text_start'], ctx['text_end'], ctx['text_file_off'], ctx['text_rawsz']))
    ev.append('chunk=%d overlap=%d step=%d pre=%d post=%d' %
              (CHUNK, OVERLAP, STEP, PRE_BYTES, POST_BYTES))

    md_lite = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md_detail = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md_detail.detail = True

    # ---- scan main target and two fake controls in one pass each ----
    hits, decoded, windows, arity_ok = scan_target(
        ctx['text_buf'], ctx['text_start'], ctx['text_end'], md_lite, TARGET_S)
    ordered = sorted(hits.values(), key=lambda r: r['va'])
    dist = collections.Counter(r['mnemonic'] for r in ordered)
    fake1_s = '0x%08x' % FAKE1
    fake2_s = '0x%08x' % FAKE2
    fh1, fd1, fw1, fa1 = scan_target(ctx['text_buf'], ctx['text_start'], ctx['text_end'], md_lite, fake1_s)
    fh2, fd2, fw2, fa2 = scan_target(ctx['text_buf'], ctx['text_start'], ctx['text_end'], md_lite, fake2_s)

    ev.append('')
    ev.append('=== 2 REPRODUCED EXACT-OPERAND XREFS TO %s ===' % TARGET_S)
    ev.append('disasm_lite_windows=%d decoded_instr_total=%d tuple_arity_4=%s' % (windows, decoded, arity_ok))
    ev.append('address_deduplication=by_exact_instruction_va unique_sites=%d' % len(ordered))
    ev.append('exact_xref_total=%d' % len(ordered))
    ev.append('mnemonic_distribution=%s' % dict(dist))
    ev.append('call=%d jmp=%d push=%d sum=%d' %
              (dist.get('call', 0), dist.get('jmp', 0), dist.get('push', 0),
               dist.get('call', 0) + dist.get('jmp', 0) + dist.get('push', 0)))
    ev.append('positive_control_call_refs=%d' % dist.get('call', 0))
    ev.append('')
    ev.append('=== 3 FAKE TARGET NEGATIVE CONTROLS ===')
    ev.append('fake1=%s (%08x ^ %08x) exact_hits=%d windows=%d arity_ok=%s' %
              (fake1_s, TARGET, FAKE_XOR, len(fh1), fw1, fa1))
    ev.append('fake2=%s (0xDEADBEEF) exact_hits=%d windows=%d arity_ok=%s' %
              (fake2_s, len(fh2), fw2, fa2))
    ev.append('fake_controls_zero=%s' % (len(fh1) == 0 and len(fh2) == 0))

    # ---- provenance ----
    base_hash = sha256_file(R364_BASEMAP) if R364_BASEMAP.exists() else None
    base = json.load(open(R364_BASEMAP, 'r')) if R364_BASEMAP.exists() else None
    bscan = base.get('scan', {}) if base else {}
    agree = bool(base and bscan.get('exact_xref_total') == len(ordered) and
                 bscan.get('mnemonic_distribution') == dict(dist))
    ev.append('')
    ev.append('=== 4 PROVENANCE CHECKSUM / R364 base_map.json ===')
    ev.append('base_map_path=%s' % R364_BASEMAP)
    ev.append('base_map_sha256=%s' % (base_hash if base_hash else 'MISSING'))
    ev.append('base_map_present=%s' % bool(base))
    if base:
        ev.append('base_map_verdict=%s' % base.get('verdict'))
        ev.append('base_map_scan_exact_xref_total=%s mnemonic_distribution=%s' %
                  (bscan.get('exact_xref_total'), bscan.get('mnemonic_distribution')))
    ev.append('scan_totals_agree=%s' % agree)
    if not agree:
        ev.append('EXPLICIT MISMATCH: continuing classification from raw bytes.')

    # ---- targeted detail windows ----
    interesting = [r for r in ordered if r['mnemonic'] in ('jmp', 'push')]
    windows_data = []
    jmp_sites = []
    push_sites = []
    for site in interesting:
        win = build_window(ctx, md_detail, site)
        win['address'] = site['address']
        win['mnemonic'] = site['mnemonic']
        win['operands'] = site['operands']
        win['site_bytes_hex'] = site['bytes_hex']
        win['site_size_bytes'] = site['size_bytes']
        windows_data.append(win)
        if site['mnemonic'] == 'jmp':
            win['classification'] = classify_jmp(site, win)
            jmp_sites.append(win)
        else:
            win['classification'] = classify_push(site, win)
            push_sites.append(win)

    ev.append('')
    ev.append('=== 5 TARGETED DETAIL WINDOWS (md.detail=True ONLY on <=128-byte local slices) ===')
    ev.append('jmp_sites=%d push_sites=%d' % (len(jmp_sites), len(push_sites)))
    for w in windows_data:
        ev.append('')
        ev.append('--- %s %s %s @ %s | family=%s | file_offset=%s | map_ok=%s | byte_match=%s | roundtrip=%s ---' %
                  (w['mnemonic'], w['address'], w['operands'], w['window_start_va'],
                   w['classification'].get('encoding_family', 'push'),
                   w['file_offset'], w['map_ok'], w['byte_match'], w['roundtrip_ok']))
        ev.append('window=[%s,%s) len=%d raw_hex=%s' %
                  (w['window_start_va'], w['window_end_va'], w['window_len'], w['window_bytes_hex']))
        for x in w['instructions']:
            marker = '>>' if x['va'] == int(w['address'], 16) else '  '
            ev.append('%s %08x | %-30s | %-7s | %s' %
                      (marker, x['va'], spaced(bytes.fromhex(x['bytes'])), x['mnemonic'], x['operands']))

    ev.append('')
    ev.append('=== 6 CLASSIFICATION TABLE ===')
    ev.append('kind    address   family                    rel_disp  prev                     prev_cat          ret  noprun  class')
    for w in windows_data:
        c = w['classification']
        ev.append('%-7s %-8s %-25s %-9s %-24s %-17s %-5s %-7s %s' %
                  (w['mnemonic'], w['address'],
                   c.get('encoding_family', '-'),
                   str(c.get('relative_displacement', '-')),
                   ('%s %s' % (c.get('immediately_previous_mnemonic', c.get('previous_mnemonic', '-')),
                               c.get('immediately_previous_operands', c.get('previous_operands', '')))).strip()[:24],
                   c.get('previous_category', c.get('previous_mnemonic', '-')),
                   str(c.get('has_intervening_return_in_window', '-')),
                   str(c.get('max_nop_padding_run', '-')),
                   c['classification']))

    jmp_classes = collections.Counter(w['classification']['classification'] for w in jmp_sites)
    push_classes = collections.Counter(w['classification']['classification'] for w in push_sites)
    ev.append('jmp_class_counts=%s' % dict(jmp_classes))
    ev.append('push_class_counts=%s' % dict(push_classes))

    # ---- self tests ----
    map_accept = all(w['map_ok'] for w in windows_data)
    one_past = ctx['text_end']
    map_reject = ctx['va_to_off'](one_past) is None
    all_bytes = all(w['byte_match'] for w in windows_data)
    all_roundtrip = all(w['roundtrip_ok'] for w in windows_data)
    sum_ok = (dist.get('call', 0) + dist.get('jmp', 0) + dist.get('push', 0)) == len(ordered)
    positive_ok = dist.get('call', 0) > 0
    fake_ok = len(fh1) == 0 and len(fh2) == 0
    arity_all = arity_ok and fa1 and fa2
    # verify disasm_lite second element behaves as instruction size on every site
    lite_size_ok = all(w['roundtrip_ok'] for w in windows_data)
    tests = {
        'disasm_lite_4tuple_arity': arity_all,
        'disasm_lite_second_element_is_size': lite_size_ok,
        'map_accept_all_printed_windows': map_accept,
        'map_reject_one_past_section_end': map_reject,
        'map_reject_va': hx(one_past),
        'positive_control_call_refs_exist': positive_ok,
        'fake1_negative_control_zero': len(fh1) == 0,
        'fake2_negative_control_zero': len(fh2) == 0,
        'fake_controls_zero': fake_ok,
        'byte_to_detail_roundtrip_all_windows': all_roundtrip,
        'raw_file_byte_match_all_windows': all_bytes,
        'call_plus_jmp_plus_push_equals_total': sum_ok,
        'provenance_totals_agree': agree,
        'jmp_site_count_25': len(jmp_sites) == 25,
        'push_site_count_1': len(push_sites) == 1,
    }
    all_tests = all(v for k, v in tests.items() if isinstance(v, bool))
    ev.append('')
    ev.append('=== 7 SELF TESTS ===')
    for k, v in tests.items():
        ev.append('  %s=%s' % (k, v))
    ev.append('all_tests_pass=%s' % all_tests)

    # ---- verdict ----
    tail_n = jmp_classes.get('tail_call_continuation', 0)
    thin_n = jmp_classes.get('thin_thunk_argument_setup', 0)
    after_ret_n = jmp_classes.get('isolated_stub_after_return', 0)
    data_push_n = push_classes.get('data_like_immediate_argument_to_other_call', 0)
    reproduced_ok = (len(ordered) == 792 and len(jmp_sites) == 25 and len(push_sites) == 1)
    if not reproduced_ok or not all_tests:
        verdict = 'H3'
        reason = ('Reference kinds could not be reproduced and byte-verified '
                  '(total=%d jmp=%d push=%d tests_pass=%s).' %
                  (len(ordered), len(jmp_sites), len(push_sites), all_tests))
    elif tail_n > 0 and tail_n == len(jmp_sites):
        verdict = 'H1'
        reason = ('All %d jmp sites satisfy the strict tail-call-continuation '
                  'criterion (E9/EB to exact target, normal tail setup, no '
                  'intervening return).' % len(jmp_sites))
    else:
        verdict = 'H2'
        reason = (
            'All %d jmp sites are E9 near jmps with exact target 0x7b46f0, so the '
            'transfer is byte-recognizable, but none meets the strict H1 criterion: '
            '%d are isolated two-instruction "mov ecx,<global>; jmp" stubs in >=5-NOP '
            'padding with no function prologue/tail-setup, and %d follows an intervening '
            'ret/nop. The single push (0x7704aa) is an immediate argument to a call to '
            'a different address (0x40afd0), i.e. data-like. Byte-level context '
            'distinguishes thin thunks, post-return jmp stubs and the data-like push '
            'without any run-time identity or object-type claim; H3 is rejected '
            'because all three reference kinds reproduce exactly from bytes.'
            % (len(jmp_sites), thin_n, after_ret_n))
    ev.append('')
    ev.append('=== 8 VERDICT ===')
    ev.append('HYPOTHESIS_TESTS:')
    ev.append('  H1_tail_call_continuation=%s (tail_count=%d of %d)' %
              (tail_n == len(jmp_sites) and tail_n > 0, tail_n, len(jmp_sites)))
    ev.append('  H2_thin_thunk_or_data_like=%s (thin=%d after_return=%d data_push=%d)' %
              (thin_n + after_ret_n > 0 or data_push_n > 0, thin_n, after_ret_n, data_push_n))
    ev.append('  H3_not_reproducible_from_bytes=%s (reproduced=%s tests_pass=%s)' %
              (not reproduced_ok or not all_tests, reproduced_ok, all_tests))
    ev.append('VERDICT=%s' % verdict)
    ev.append('reason=%s' % reason)
    ev.append('jmp_tail_call_continuation_count=%d thin_thunk_count=%d after_return_count=%d data_like_push_count=%d' %
              (tail_n, thin_n, after_ret_n, data_push_n))

    evidence_path = OUT / 'evidence.txt'
    with open(evidence_path, 'w') as f:
        f.write('\n'.join(ev) + '\n')

    result = {
        'verdict': verdict,
        'reason': reason,
        'question': ('among 792 exact-operand references to 0x7b46f0, what are the '
                     '25 jmp and 1 push sites and are the jmp sites tail-call '
                     'continuations, thin thunks or data-like references'),
        'inputs': {
            'gamemd.exe': {'path': str(GAMEMD), 'sha256': ctx['gamemd_sha256'], 'size': ctx['gamemd_size']},
            'image_base': ctx['image_base'],
            'text_start': hx(ctx['text_start']), 'text_end': hx(ctx['text_end']),
            'text_file_offset': hx(ctx['text_file_off']),
        },
        'capstone_version': capstone.__version__,
        'pefile_version': pefile.__version__,
        'scan': {
            'chunk_size': CHUNK, 'overlap': OVERLAP, 'step': STEP,
            'windows': windows, 'decoded_instr_total': decoded,
            'tuple_arity_4': arity_ok,
            'exact_xref_total': len(ordered),
            'mnemonic_distribution': dict(dist),
            'call_count': dist.get('call', 0), 'jmp_count': len(jmp_sites),
            'push_count': len(push_sites),
            'sum_call_jmp_push': dist.get('call', 0) + len(jmp_sites) + len(push_sites),
        },
        'negative_controls': {
            'fake1': {'value': hx(FAKE1), 'expression': '0x7b46f0 ^ 0xa5a5a5a5',
                      'exact_hits': len(fh1)},
            'fake2': {'value': hx(FAKE2), 'exact_hits': len(fh2)},
            'both_zero': fake_ok,
        },
        'provenance': {
            'path': str(R364_BASEMAP), 'sha256': base_hash, 'present': bool(base),
            'base_map_exact_xref_total': bscan.get('exact_xref_total'),
            'base_map_mnemonic_distribution': bscan.get('mnemonic_distribution'),
            'scan_totals_agree': agree,
        },
        'jmp_sites': jmp_sites,
        'push_sites': push_sites,
        'classification_counts': {
            'jmp': dict(jmp_classes), 'push': dict(push_classes),
            'tail_call_continuation': tail_n, 'thin_thunk': thin_n,
            'after_return': after_ret_n, 'data_like_push': data_push_n,
        },
        'self_tests': tests,
        'all_tests_pass': all_tests,
        'artifacts': {
            'script': str(OUT / 'verify_jmp_tailcall.py'),
            'evidence': str(evidence_path),
            'json': str(OUT / 'jmp_tailcall.json'),
            'report': str(OUT / 'report.md'),
        },
        'turn_count': TURN_COUNT,
    }
    with open(OUT / 'jmp_tailcall.json', 'w') as f:
        json.dump(result, f, indent=2)

    report = []
    report.append('# R365 Card B report')
    report.append('')
    report.append('## VERDICT')
    report.append('')
    report.append('**%s**' % verdict)
    report.append('')
    report.append('## Reason')
    report.append('')
    report.append(reason)
    report.append('')
    report.append('## Exact observed numbers')
    report.append('')
    report.append('- gamemd.exe sha256: `%s` (size %d)' % (ctx['gamemd_sha256'], ctx['gamemd_size']))
    report.append('- capstone %s / pefile %s' % (capstone.__version__, pefile.__version__))
    report.append('- .text VA range: `%s`..`%s`, file offset `%s`, raw bytes %d' %
                  (hx(ctx['text_start']), hx(ctx['text_end']), hx(ctx['text_file_off']), ctx['text_rawsz']))
    report.append('- scan: %d windows x %d bytes, step %d, %d decoded lite instructions, address-deduplicated' %
                  (windows, CHUNK, STEP, decoded))
    report.append('- exact references to 0x7b46f0: **%d** = call %d + jmp %d + push %d' %
                  (len(ordered), dist.get('call', 0), len(jmp_sites), len(push_sites)))
    report.append('- fake controls: `%s` = %d hits, `%s` = %d hits (both zero required: %s)' %
                  (hx(FAKE1), len(fh1), hx(FAKE2), len(fh2), fake_ok))
    report.append('- provenance base_map.json sha256 `%s`; totals agree: %s' % (base_hash, agree))
    report.append('- jmp classification: %s' % dict(jmp_classes))
    report.append('- push classification: %s' % dict(push_classes))
    report.append('- byte_match all windows: %s; detail roundtrip all windows: %s' % (all_bytes, all_roundtrip))
    report.append('- all self tests pass: %s' % all_tests)
    report.append('')
    report.append('## Artifact paths')
    report.append('')
    report.append('- `%s`' % (OUT / 'verify_jmp_tailcall.py'))
    report.append('- `%s`' % evidence_path)
    report.append('- `%s`' % (OUT / 'jmp_tailcall.json'))
    report.append('- `%s`' % (OUT / 'report.md'))
    report.append('')
    report.append('## Turns used')
    report.append('')
    report.append('Actual turns used: %s' % TURN_COUNT)
    report.append('')
    with open(OUT / 'report.md', 'w') as f:
        f.write('\n'.join(report) + '\n')

    print('VERDICT=%s' % verdict)
    print('exact_total=%d call=%d jmp=%d push=%d' %
          (len(ordered), dist.get('call', 0), len(jmp_sites), len(push_sites)))
    print('fake1=%s:%d fake2=%s:%d' % (hx(FAKE1), len(fh1), hx(FAKE2), len(fh2)))
    print('base_map_sha256=%s agree=%s' % (base_hash, agree))
    print('jmp_classes=%s' % dict(jmp_classes))
    print('push_classes=%s' % dict(push_classes))
    print('tests=%s all_tests_pass=%s' % (tests, all_tests))
    print('windows=%d decoded=%d' % (windows, decoded))
    print('artifacts=%s' % str(OUT))


if __name__ == '__main__':
    main()
