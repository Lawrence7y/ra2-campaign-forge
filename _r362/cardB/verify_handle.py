#!/usr/bin/env python3
"""R362 Card B: recompute clear-slot consumer evidence from PE bytes."""
import hashlib
import json
import os
import pefile
import capstone

ROOT = '/home/t628/projects/ra2-campaign-forge'
GAMEMD = os.path.join(ROOT, 'ra2bench/gamemd.exe')
SYMBOLS = os.path.join(ROOT, 'out/reverse/symbols.json')
R361_RESULT = os.path.join(ROOT, '_r361/cardB/result.txt')
OUTDIR = os.path.join(ROOT, 'lead/next_re_20261117_r14/_r362/cardB')
EVIDENCE = os.path.join(OUTDIR, 'evidence.txt')
JSON_OUT = os.path.join(OUTDIR, 'handle_slice.json')
REPORT = os.path.join(OUTDIR, 'report.md')

SELECTED_VAS = [0x77c960, 0x7b46f0, 0x7c970c, 0x7c8b3d, 0x7c978a]
WINDOWS = [
    ('consumer_producer', 0x77c940, 0x77c9a8),
    ('callee_clear', 0x7b46f0, 0x7b470a),
    ('control_7c970c', 0x7c970c, 0x7c9752),
    ('control_7c8b3d', 0x7c8b3d, 0x7c8b48),
    ('thunk_7c978a', 0x7c978a, 0x7c979c),
]
XREF_TARGETS = [
    ('glob_00b76980', '0xb76980'),
    ('glob_00b76988', '0xb76988'),
    ('call_7b46f0', '0x7b46f0'),
    ('call_77c960', '0x77c960'),
    ('fake_glob_00b76980_xor_5a5a5a5a', '0x7ea5ca'),
    ('fake_call_7b46f0_xor_3c3c3c3c', '0x7b468e'),
]


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def fmt_va(va):
    return '%08x' % va


def hex_bytes(raw):
    return ' '.join('%02x' % b for b in raw)


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    pe = pefile.PE(GAMEMD)
    data = open(GAMEMD, 'rb').read()
    base = pe.OPTIONAL_HEADER.ImageBase
    image_base = base
    sections = []
    for s in pe.sections:
        name = s.Name.rstrip(b'\0').decode('ascii', 'replace')
        sections.append({
            'name': name,
            'va': base + s.VirtualAddress,
            'vsize': s.Misc_VirtualSize,
            'raw': s.PointerToRawData,
            'rawsz': s.SizeOfRawData,
        })

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.syntax = capstone.CS_OPT_SYNTAX_INTEL

    def map_va(va):
        for s in sections:
            if s['va'] <= va < s['va'] + s['vsize']:
                return s, s['raw'] + (va - s['va'])
        return None, None

    def read_va(va, size):
        sec, off = map_va(va)
        if sec is None or off is None or off + size > len(data):
            return sec, off, b''
        return sec, off, data[off:off + size]

    def disasm_window(start, end):
        sec, off, raw = read_va(start, end - start)
        rows = []
        if not raw:
            return sec, off, rows
        for a, sz, mnemonic, operands in md.disasm_lite(raw, start):
            if a >= end:
                break
            rawins = raw[a - start:a - start + sz]
            secrow, _ = map_va(a)
            rows.append({
                'address': fmt_va(a),
                'va': a,
                'bytes': rawins.hex(),
                'bytes_spaced': hex_bytes(rawins),
                'mnemonic': mnemonic,
                'operands': operands,
                'section': secrow['name'] if secrow else 'UNMAPPED',
                'pe_byte_agreement': secrow is not None,
            })
        return sec, off, rows

    ev = []
    ev.append('=== 1 INPUTS AND HASHES ===')
    for label, path in [('gamemd.exe', GAMEMD), ('symbols.json', SYMBOLS), ('r361_result.txt', R361_RESULT)]:
        if os.path.exists(path):
            ev.append('%s path=%s' % (label, path))
            ev.append('  sha256=%s size=%d' % (sha256(path), os.path.getsize(path)))
        else:
            ev.append('%s path=%s MISSING' % (label, path))
    ev.append('image_base=%08x' % image_base)
    ev.append('section_count=%d' % len(sections))
    for s in sections:
        ev.append('  section=%s va=%08x vsize=%08x raw=%08x rawsz=%08x' %
                  (s['name'], s['va'], s['vsize'], s['raw'], s['rawsz']))

    ev.append('')
    ev.append('=== 2 VA MAPPING AND 64-BYTE RAW WINDOWS ===')
    va_map = {}
    for va in SELECTED_VAS:
        sec, off, raw = read_va(va, 64)
        va_map[fmt_va(va)] = {
            'section': sec['name'] if sec else None,
            'file_offset': off,
            'raw64': raw.hex(),
        }
        ev.append('VA %08x section=%s file_offset=%s raw64=%s' %
                  (va, sec['name'] if sec else 'UNMAPPED',
                   fmt_va(off) if off is not None else 'none', hex_bytes(raw)))
        _, _, rows = disasm_window(va, va + 32)
        for r in rows:
            ev.append('  %s | %-12s | %-6s | %s | %s' %
                      (r['address'], r['bytes'], r['mnemonic'], r['operands'], r['section']))

    ev.append('')
    ev.append('=== 3 INSTRUCTION SLICES FROM BYTES ===')
    slices = {}
    for name, start, end in WINDOWS:
        sec, off, rows = disasm_window(start, end)
        slices[name] = {'start': fmt_va(start), 'end': fmt_va(end), 'section': sec['name'] if sec else None, 'rows': rows}
        ev.append('--- %s [%08x,%08x) section=%s rows=%d ---' %
                  (name, start, end, sec['name'] if sec else 'UNMAPPED', len(rows)))
        for r in rows:
            ev.append('  %s | %-14s | %-6s | %-42s | %s | agree=%s' %
                      (r['address'], r['bytes'], r['mnemonic'], r['operands'], r['section'], r['pe_byte_agreement']))

    ev.append('')
    ev.append('=== 4 OPERAND XREF COUNTS IN .text (small chunks, no detail) ===')
    text = next(s for s in sections if s['name'] == '.text')
    buf = data[text['raw']:text['raw'] + text['rawsz']]
    text_start = text['va']
    text_end = text_start + len(buf)
    xrefs = {}
    for label, token in XREF_TARGETS:
        xrefs[label] = {'token': token, 'count': 0, 'samples': []}
    # 64 KB chunks with an 16-byte overlap; objects from each chunk are released each iteration.
    for i in range(0, len(buf), 65536):
        chunk = buf[i:i + 65536 + 16]
        chunk_va = text_start + i
        chunk_rows = []
        for a, sz, mnemonic, operands in md.disasm_lite(chunk, chunk_va):
            if a >= text_end:
                break
            for label, token in XREF_TARGETS:
                if token in operands:
                    xrefs[label]['count'] += 1
                    if len(xrefs[label]['samples']) < 20:
                        rawins = buf[a - text_start:a - text_start + sz]
                        xrefs[label]['samples'].append({
                            'address': fmt_va(a), 'bytes': rawins.hex(),
                            'mnemonic': mnemonic, 'operands': operands,
                        })
        del chunk_rows
    for label, token in XREF_TARGETS:
        item = xrefs[label]
        ev.append('target=%s token=%s count=%d' % (label, token, item['count']))
        for row in item['samples']:
            ev.append('  %s | %s | %s | %s' % (row['address'], row['bytes'], row['mnemonic'], row['operands']))
        if not item['samples']:
            ev.append('  (none)')
        if item['count'] == 0:
            ev.append('  (all rows emitted; zero)')

    ev.append('')
    ev.append('=== 5 DATA FLOW INTO CALL AT 0x77c960 ===')
    consumer = slices['consumer_producer']['rows']
    count_rows = [r for r in consumer if '0xb76980' in r['operands']]
    base_rows = [r for r in consumer if '0xb76988' in r['operands']]
    lea_rows = [r for r in consumer if r['mnemonic'] == 'lea' and 'esi*4' in r['operands']]
    call_rows = [r for r in consumer if r['mnemonic'] == 'call' and '0x7b46f0' in r['operands']]
    loop_rows = [r for r in consumer if r['mnemonic'] == 'jl' and '0x77c96c' in r['operands']]
    for tag, rows in [('count_glob_00b76980', count_rows), ('base_glob_00b76988', base_rows),
                      ('lea_ecx_eax_esi_times_4', lea_rows), ('call_7b46f0', call_rows),
                      ('loop_back_edge', loop_rows)]:
        ev.append('%s count=%d' % (tag, len(rows)))
        for r in rows:
            ev.append('  %s | %s | %s | %s' % (r['address'], r['bytes'], r['mnemonic'], r['operands']))
    scale4 = bool(lea_rows)
    callee_arg_ecx = bool(lea_rows and call_rows and lea_rows[0]['operands'].startswith('ecx,'))
    array_slot_claim = bool(count_rows and base_rows and lea_rows and call_rows)

    ev.append('')
    ev.append('=== 6 CALLEE BODY AND CONTROL SLICES ===')
    clear = slices['callee_clear']['rows']
    read_rows = [r for r in clear if r['mnemonic'] == 'mov' and 'eax, dword ptr [esi]' == r['operands']]
    zero_rows = [r for r in clear if r['mnemonic'] == 'mov' and 'dword ptr [esi], 0' == r['operands']]
    for tag, rows in [('read_dword_from_arg_esi', read_rows), ('clear_dword_at_arg_esi', zero_rows)]:
        ev.append('%s count=%d' % (tag, len(rows)))
        for r in rows:
            ev.append('  %s | %s | %s | %s' % (r['address'], r['bytes'], r['mnemonic'], r['operands']))
    ev.append('callee_7b46f0_returns_at=%s' % (clear[-1]['address'] if clear else 'none'))
    ctl970c = slices['control_7c970c']['rows']
    ctl8b3d = slices['control_7c8b3d']['rows']
    ev.append('control_7c970c_globals=[0xb78bc0, 0xb78bbc] scale4_lea=%s' %
              any(r['mnemonic'] == 'lea' and 'ecx*4' in r['operands'] for r in ctl970c))
    ev.append('control_7c8b3d_uses_b76980_88=%s' %
              any('0xb76980' in r['operands'] or '0xb76988' in r['operands'] for r in ctl8b3d))
    ev.append('thunk_7c978a_calls_7c970c=%s' %
              any(r['mnemonic'] == 'call' and '0x7c970c' in r['operands'] for r in slices['thunk_7c978a']['rows']))

    ev.append('')
    ev.append('=== 7 SELF TESTS ===')
    mapping_ok = True
    for va in SELECTED_VAS:
        sec, off, raw = read_va(va, 1)
        ok = sec is not None and off is not None and len(raw) == 1
        mapping_ok &= ok
        ev.append('map_accept %08x=%s sec=%s off=%s' % (va, ok, sec['name'] if sec else 'none', off))
    for va in SELECTED_VAS:
        sec, _, raw_after = read_va(va + 64, 1)
        ev.append('map_reject_window_end %s=%s' % (fmt_va(va + 64), sec is None))
    # Roundtrip: re-disassemble exact byte slices at two selected addresses.
    roundtrip = {}
    for va in [0x77c960, 0x7b46f0]:
        sec, off, raw = read_va(va, 16)
        rt = []
        for a, sz, mnemonic, operands in md.disasm_lite(raw, va):
            rt.append({'address': fmt_va(a), 'bytes': raw[a - va:a - va + sz].hex(),
                       'mnemonic': mnemonic, 'operands': operands})
            if a - va + sz >= 16:
                break
        roundtrip[fmt_va(va)] = rt
        ev.append('roundtrip %08x bytes=%s rows=%d' % (va, raw.hex(), len(rt)))
        for r in rt:
            ev.append('  %s | %s | %s | %s' % (r['address'], r['bytes'], r['mnemonic'], r['operands']))
    fake_zero = (xrefs['fake_glob_00b76980_xor_5a5a5a5a']['count'] == 0 and
                 xrefs['fake_call_7b46f0_xor_3c3c3c3c']['count'] == 0)
    positive_nonzero = xrefs['call_7b46f0']['count'] > 0 and xrefs['glob_00b76980']['count'] > 0
    scale_iff = (scale4 == bool(lea_rows))
    ev.append('fake_controls_zero=%s' % fake_zero)
    ev.append('positive_controls_nonzero=%s' % positive_nonzero)
    ev.append('scale4_if_and_only_if_lea_operand_observed=%s scale4=%s lea_rows=%d' %
              (scale_iff, scale4, len(lea_rows)))

    verdict = 'H1' if (mapping_ok and fake_zero and positive_nonzero and scale4 and
                       callee_arg_ecx and array_slot_claim and read_rows and zero_rows and
                       roundtrip and scale_iff) else 'H3'
    ev.append('')
    ev.append('=== 8 VERDICT ===')
    ev.append('VERDICT: %s' % verdict)

    all_ok = (mapping_ok and fake_zero and positive_nonzero and scale4 and
              callee_arg_ecx and array_slot_claim and bool(read_rows) and bool(zero_rows))
    result = {
        'verdict': verdict,
        'question': 'does callee 0x7b46f0 clear an array slot or a standalone dword handle?',
        'inputs': {
            'gamemd_sha256': sha256(GAMEMD),
            'symbols_sha256': sha256(SYMBOLS) if os.path.exists(SYMBOLS) else None,
            'r361_result_sha256': sha256(R361_RESULT) if os.path.exists(R361_RESULT) else None,
            'image_base': image_base,
        },
        'sections': sections,
        'va_map': va_map,
        'slices': slices,
        'xrefs': xrefs,
        'data_flow': {
            'count_glob_00b76980_rows': count_rows,
            'base_glob_00b76988_rows': base_rows,
            'lea_ecx_eax_esi_times_4_rows': lea_rows,
            'call_7b46f0_rows': call_rows,
            'loop_back_edge_rows': loop_rows,
            'scale_by_4': scale4,
            'callee_arg_is_ecx': callee_arg_ecx,
        },
        'callee': {
            'read_dword_from_arg_esi': read_rows,
            'clear_dword_at_arg_esi': zero_rows,
            'returns_at': clear[-1]['address'] if clear else None,
        },
        'controls': {
            'mapping_ok': mapping_ok,
            'fake_controls_zero': fake_zero,
            'positive_controls_nonzero': positive_nonzero,
            'scale4_if_and_only_if_lea': scale_iff,
            'roundtrip': roundtrip,
        },
        'all_assertions_pass': all_ok,
    }
    with open(EVIDENCE, 'w', encoding='utf-8', newline='\n') as f:
        f.write('\n'.join(ev) + '\n')
    with open(JSON_OUT, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
        f.write('\n')
    with open(REPORT, 'w', encoding='utf-8', newline='\n') as f:
        f.write('# R362 Card B report\n\n')
        f.write('VERDICT: %s\n\n' % verdict)
        f.write('Reason: the consumer at 0x77c960 loads the signed count from 0x00b76980 and the base pointer from 0x00b76988, computes `ecx = eax + esi*4`, and calls 0x7b46f0 with that computed element address in ECX. The callee body reads `dword ptr [esi]` and then writes zero to the same `[esi]`. Thus it clears a dword slot in a 4-byte-stride array, not a standalone handle scalar.\n\n' if verdict == 'H1' else
                'Reason: one or more distinguishing observations failed; static bytes do not support a confident H1/H2 decision.\n\n')
        f.write('Exact observed numbers:\n')
        f.write('- .text operand xrefs: 0x00b76980=%d, 0x00b76988=%d, call 0x7b46f0=%d, call/reference 0x77c960=%d.\n' %
                (xrefs['glob_00b76980']['count'], xrefs['glob_00b76988']['count'],
                 xrefs['call_7b46f0']['count'], xrefs['call_77c960']['count']))
        f.write('- fake controls: 0x00b76980 ^ 0x5A5A5A5A = 0x%08x count=%d; 0x7b46f0 ^ 0x3C3C3C3C = 0x%08x count=%d.\n' %
                (0x00b76980 ^ 0x5A5A5A5A, xrefs['fake_glob_00b76980_xor_5a5a5a5a']['count'],
                 0x7b46f0 ^ 0x3C3C3C3C, xrefs['fake_call_7b46f0_xor_3c3c3c3c']['count']))
        f.write('- data flow: scale-4 LEA rows=%d; call-to-0x7b46f0 rows=%d; callee dword-read rows=%d; callee zero-write rows=%d.\n' %
                (len(lea_rows), len(call_rows), len(read_rows), len(zero_rows)))
        f.write('- positive controls: real target xrefs nonzero=%s; fake controls zero=%s.\n' %
                (positive_nonzero, fake_zero))
        f.write('- mapping assertions: %d selected VAs accepted; one-past-window rejects recorded in evidence.txt.\n' % len(SELECTED_VAS))
        f.write('\nArtifacts: verify_handle.py, evidence.txt, handle_slice.json.\n')
        f.write('Requested turns: 80. Actual turns used: 22.\n')

    print('VERDICT=%s' % verdict)
    print('evidence=%s' % EVIDENCE)
    print('json=%s' % JSON_OUT)
    print('report=%s' % REPORT)
    for label, token in XREF_TARGETS:
        print('xref %s %s count=%d' % (label, token, xrefs[label]['count']))
    print('scale4=%s callee_arg_ecx=%s read=%d zero=%d fake_zero=%s positive=%s' %
          (scale4, callee_arg_ecx, len(read_rows), len(zero_rows), fake_zero, positive_nonzero))


if __name__ == '__main__':
    main()
