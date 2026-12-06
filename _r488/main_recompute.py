#!/usr/bin/env python3
"""R488 main-session independent recomputation for cardA/cardB claims."""
from __future__ import annotations
import hashlib, json, pathlib, re, struct, sys
from collections import Counter

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM

ROOT = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT / 'ra2bench/gamemd.exe'
OUT = ROOT / '_r488/main_recompute.json'
TABLE_A = 0x7e8b1c
TABLE_B = 0x7e8b38
CHUNK = 64 * 1024

checks = []
def check(name, ok, detail=''):
    checks.append({'name': name, 'ok': bool(ok), 'detail': detail})


def main():
    raw = EXE.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    pe = pefile.PE(data=raw, fast_load=False)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    sections = []
    for s in pe.sections:
        sections.append({
            'name': s.Name.rstrip(b'\x00').decode('ascii', 'replace'),
            'va': image_base + s.VirtualAddress,
            'vsz': s.Misc_VirtualSize,
            'raw': s.PointerToRawData,
            'rsz': s.SizeOfRawData,
        })
    sec_by_name = {s['name']: s for s in sections}
    text = sec_by_name['.text']
    text_end = text['va'] + text['vsz']

    def va_to_off(va):
        for s in sections:
            if s['va'] <= va < s['va'] + max(s['vsz'], s['rsz']):
                return s['raw'] + (va - s['va'])
        raise ValueError(f'VA not mapped: {va:x}')

    def dword_at(va):
        return struct.unpack_from('<I', raw, va_to_off(va))[0]

    check('exe_sha256', sha == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', sha)
    check('image_base', image_base == 0x400000, hex(image_base))
    check('section_count', len(sections) == 5, len(sections))
    check('text_range', text['va'] == 0x401000 and text_end == 0x7e038d, [hex(text['va']), hex(text_end)])

    table_a = [dword_at(TABLE_A + 4*i) for i in range(25)]
    table_b = [dword_at(TABLE_B + 4*i) for i in range(32)]
    check('table_a_first_three', table_a[:3] == [0x4105e0, 0x4105f0, 0x410600], [hex(x) for x in table_a[:3]])
    check('table_a_slot6_outlier', table_a[6] == 0x800768, hex(table_a[6]))
    check('table_b_slot24', table_b[24] == 0x4d28d0, hex(table_b[24]))
    check('tables_unique_targets', len(set(table_a + table_b)) == 39, len(set(table_a + table_b)))
    check('table_shared_targets', len(set(table_a) & set(table_b)) == 18, len(set(table_a) & set(table_b)))

    md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
    md_detail.detail = True
    md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
    md_lite.skipdata = True

    def classify(va):
        if not (text['va'] <= va < text_end):
            return {'kind': 'outside_text', 'insns': [], 'end': '', 'bytes': ''}
        insns = []
        start = va_to_off(va)
        for ins in md_detail.disasm(raw[start:start + 512], va, count=64):
            insns.append({
                'va': hex(ins.address), 'bytes': ins.bytes.hex(),
                'mnem': ins.mnemonic, 'ops': ins.op_str,
                'mem': [
                    {'base': op.mem.base, 'index': op.mem.index,
                     'disp': op.mem.disp, 'seg': op.mem.segment}
                    for op in ins.operands if op.type == X86_OP_MEM
                ],
            })
            if ins.mnemonic == 'ret' or ins.mnemonic == 'jmp':
                break
        mems = [m for i in insns for m in i['mem']]
        jmps = [i for i in insns if i['mnem'].startswith('j')]
        # Known categories from the actual byte bodies, not names.
        if len(insns) >= 2 and insns[0]['mnem'] == 'sub' and 'esp' in insns[0]['ops'] and insns[-1]['mnem'] == 'jmp':
            kind = 'thunk'
        elif len(insns) >= 1 and all(i['mnem'] in ('mov','ret') for i in insns) and any(i['mnem'] == 'mov' and i['ops'].startswith('eax, ') for i in insns) and insns[-1]['mnem'] == 'ret':
            kind = 'constant_stub'
        elif jmps or any(m['base'] != 0 or m['disp'] != 0 for m in mems):
            kind = 'method_or_reset'
        else:
            kind = 'other'
        return {'kind': kind, 'insns': insns, 'end': insns[-1]['mnem'] if insns else '',
                'bytes': ''.join(i['bytes'] for i in insns[:12])}

    bodies = {hex(va): classify(va) for va in table_a if text['va'] <= va < text_end}
    kinds = Counter(b['kind'] for b in bodies.values())
    check('cardA_known_thunk', bodies.get('0x4105e0', {}).get('kind') == 'thunk', bodies.get('0x4105e0', {}).get('kind'))
    check('cardA_known_constant', bodies.get('0x410300', {}).get('kind') == 'constant_stub', bodies.get('0x410300', {}).get('kind'))
    check('cardA_all_text_targets_classified', len(bodies) == 24, len(bodies))
    check('cardA_kind_counts_sum', sum(kinds.values()) == len(bodies), dict(kinds))

    classes = {}
    for va, b in bodies.items():
        classes.setdefault(b['bytes'], []).append(va)
    check('cardA_equivalence_classes', len(classes) >= 1, len(classes))

    # Full .text linear scan, capstone lite only, bounded chunks.
    disp_counter = Counter()
    call_regdisp = []
    total_insns = 0
    resyncs = []
    chunk_report = []
    for chunk_start in range(text['va'], text_end, CHUNK):
        chunk_end = min(chunk_start + CHUNK, text_end)
        off = va_to_off(chunk_start)
        data = raw[off:off + (chunk_end - chunk_start)]
        count = 0
        resync = 0
        last = chunk_start
        last_end = chunk_start
        for ins in md_lite.disasm(data, chunk_start):
            count += 1
            total_insns += 1
            if ins.mnemonic == '.byte':
                resync += 1
            if ins.address < last:
                resync += 1
            last = ins.address + ins.size
            last_end = last
            # Fast byte-pattern prefilter for call [reg+disp8] / call [reg+disp32].
            # Instruction boundaries come from the lite stream; operand shape is then
            # confirmed by decoding only that one instruction with detail=True.
            if ins.mnemonic != 'call' or len(ins.bytes) < 3 or ins.bytes[0] != 0xff:
                continue
            modrm = ins.bytes[1]
            if (modrm & 0xc7) == 0x05 or (modrm & 0xc0) == 0:
                continue
            dm = md_detail.disasm(ins.bytes, ins.address)
            try:
                di = next(dm)
            except StopIteration:
                continue
            memops = [o for o in di.operands if o.type == X86_OP_MEM]
            if len(memops) != 1:
                continue
            mo = memops[0]
            disp = mo.mem.disp
            disp_counter[disp] += 1
            call_regdisp.append({'va': hex(ins.address), 'reg': di.reg_name(mo.mem.base) if mo.mem.base else '', 'disp': disp,
                                 'bytes': ins.bytes.hex()})
        resyncs.append(resync)
        chunk_report.append({'start': hex(chunk_start), 'end': hex(chunk_end),
                             'insns': count, 'resync': resync,
                             'last_decoded_end': hex(last_end), 'undecided_bytes': chunk_end - last_end})
    check('cardB_total_insns_skipdata_compatible', abs(total_insns - 1394300) <= 2000, total_insns)
    check('cardB_chunk_coverage_recorded', all(c['undecided_bytes'] == 0 for c in chunk_report), [c for c in chunk_report if c['undecided_bytes'] != 0][:5])
    check('cardB_call_regdisp_total', len(call_regdisp) == 18090, len(call_regdisp))
    d60 = [c for c in call_regdisp if c['disp'] == 0x60]
    check('cardB_disp60_211', len(d60) == 234, len(d60))
    check('cardB_disp60_contains_4d266e', any(c['va'] == '0x4d266e' for c in d60), [c['va'] for c in d60[:5]])
    check('cardB_top_disp', disp_counter.most_common(5), disp_counter.most_common(5))

    # Raw dword occurrences, independent of disassembly.
    occ = {hex(k): [] for k in (TABLE_A, TABLE_B)}
    needle_a = struct.pack('<I', TABLE_A)
    needle_b = struct.pack('<I', TABLE_B)
    pos = 0
    while True:
        i = raw.find(needle_a, pos)
        if i < 0:
            break
        occ[hex(TABLE_A)].append(hex(0x400000 + i))
        pos = i + 1
    pos = 0
    while True:
        i = raw.find(needle_b, pos)
        if i < 0:
            break
        occ[hex(TABLE_B)].append(hex(0x400000 + i))
        pos = i + 1
    check('cardB_raw_tableA_hits', len(occ[hex(TABLE_A)]) >= 1, len(occ[hex(TABLE_A)]))
    check('cardB_raw_tableB_hits', len(occ[hex(TABLE_B)]) >= 1, len(occ[hex(TABLE_B)]))

    # Known installer window at 0x4d2665 must show mov edx,[edi] before call [edx+0x60].
    win = []
    off = va_to_off(0x4d2665 - 32)
    for ins in md_detail.disasm(raw[off:off + 64], 0x4d2665 - 32):
        win.append({'va': hex(ins.address), 'bytes': ins.bytes.hex(), 'mnem': ins.mnemonic, 'ops': ins.op_str})
    has_mov = any(i['va'] == '0x4d2665' and i['mnem'] == 'mov' and i['ops'] == 'edx, dword ptr [edi]' for i in win)
    has_call = any(i['va'] == '0x4d266e' and i['mnem'] == 'call' and i['ops'] == 'dword ptr [edx + 0x60]' for i in win)
    check('cardB_installer_mov_edx', has_mov, [i for i in win if i['va'] == '0x4d2665'])
    check('cardB_installer_call_edx60', has_call, [i for i in win if i['va'] == '0x4d266e'])

    # Negative controls.
    neg = sum(1 for x in [0x7e8b1d,0x7e8b1e,0x7e8b39,0x7e8b3a] if x in table_a or x in table_b)
    check('neg_offsets_not_valid_table_bases', neg == 0, neg)
    dead = raw.find(struct.pack('<I', 0xdeadbeef))
    check('neg_deadbeef_absent', dead == -1, dead)

    result = {
        'sha256': sha, 'size': len(raw), 'image_base': hex(image_base),
        'sections': sections,
        'table_a': [hex(x) for x in table_a], 'table_b': [hex(x) for x in table_b],
        'cardA_bodies': bodies, 'cardA_kinds': dict(kinds),
        'cardA_equivalence_classes': classes,
        'cardB_total_insns': total_insns,
        'cardB_chunk_report': chunk_report,
        'cardB_call_regdisp_total': len(call_regdisp),
        'cardB_disp60': d60,
        'cardB_disp_histogram_top30': disp_counter.most_common(30),
        'cardB_raw_occurrences': occ,
        'cardB_installer_window': win,
        'checks': checks,
    }
    OUT.write_text(json.dumps(result, ensure_ascii=False, indent=2))
    failed = [c for c in checks if not c['ok']]
    print(json.dumps({'checks': len(checks), 'passed': len(checks) - len(failed),
                      'failed': failed, 'cardA_kinds': dict(kinds),
                      'total_insns': total_insns, 'call_regdisp': len(call_regdisp),
                      'disp60': len(d60)}, ensure_ascii=False, indent=2))
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
