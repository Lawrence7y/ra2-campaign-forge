#!/usr/bin/env python3
"""R489 main-session independent recomputation for cardA/cardB claims.

Memory-safe: full .text linear scan uses disasm_lite in <=64KB chunks and
retains only compact (addr, size, mnemonic, op_str) tuples. detail=True is
used only on individually bounded small windows.
"""
from __future__ import annotations
import hashlib, json, pathlib, struct, re
from collections import Counter

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM

ROOT = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT / 'ra2bench/gamemd.exe'
OUT = ROOT / '_r489/main_recompute.json'
TABLE_A = 0x7e8b1c
TABLE_B = 0x7e8b38
CHUNK = 64 * 1024
SHA_EXPECTED = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'

checks = []
def check(name, ok, detail=''):
    checks.append({'name': name, 'ok': bool(ok), 'detail': detail})


def main():
    raw = EXE.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    pe = pefile.PE(data=raw, fast_load=False)
    base = pe.OPTIONAL_HEADER.ImageBase
    sections = []
    for s in pe.sections:
        sections.append({
            'name': s.Name.rstrip(b'\x00').decode('ascii', 'replace'),
            'va': base + s.VirtualAddress,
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
        raise ValueError('unmapped VA %x' % va)

    def dword_at(va):
        return struct.unpack_from('<I', raw, va_to_off(va))[0]

    check('exe_sha256', sha == SHA_EXPECTED, sha)
    check('image_base', base == 0x400000, hex(base))
    check('text_range', text['va'] == 0x401000 and text_end == 0x7e038d, [hex(text['va']), hex(text_end)])

    tbl_a = [dword_at(TABLE_A + 4*i) for i in range(25)]
    tbl_b = [dword_at(TABLE_B + 4*i) for i in range(32)]
    in_text = set(range(text['va'], text_end))

    check('table_a_first3', tbl_a[:3] == [0x4105e0, 0x4105f0, 0x410600], [hex(x) for x in tbl_a[:3]])
    check('table_b_first3', tbl_b[:3] == [0x410260, 0x410300, 0x410310], [hex(x) for x in tbl_b[:3]])
    check('table_b_slot24', tbl_b[24] == 0x4d28d0, hex(tbl_b[24]))
    check('shared_targets_18', len(set(tbl_a) & set(tbl_b)) == 18, len(set(tbl_a) & set(tbl_b)))
    check('table_a_in_text_count', len([v for v in tbl_a if v in in_text]) == 24, len([v for v in tbl_a if v in in_text]))
    check('table_b_out_of_text', len([v for v in tbl_b if v not in in_text]) >= 1,
          [hex(v) for v in tbl_b if v not in in_text])

    # Raw dword occurrences for both table constants.
    pat_a = struct.pack('<I', TABLE_A)
    pat_b = struct.pack('<I', TABLE_B)
    def raw_hits(pat):
        hits, pos = [], 0
        while True:
            i = raw.find(pat, pos)
            if i < 0:
                break
            hits.append(i)
            pos = i + 1
        return hits
    hits_a = raw_hits(pat_a)
    hits_b = raw_hits(pat_b)
    check('raw_hits_a_8', len(hits_a) == 8, len(hits_a))
    check('raw_hits_b_8', len(hits_b) == 8, len(hits_b))
    check('known_installer_hits', 0xd088f in hits_b and 0xd0896 in hits_a, [hex(x) for x in sorted(hits_b + hits_a)])
    check('neg_shift_offsets', all(raw.count(struct.pack('<I', v)) == 0 for v in [TABLE_A+1, TABLE_B+1, 0xdeadbeef]),
          {hex(v): raw.count(struct.pack('<I', v)) for v in [TABLE_A+1, TABLE_B+1, 0xdeadbeef]})

    # Detail=True on bounded windows only.
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    md.skipdata = True

    def disasm_va(va, nbytes, count=0):
        start = va_to_off(va)
        return [i for i in md.disasm(raw[start:start+nbytes], va, count=count) if i.id != 0]

    # Align installer window to the true instruction start 0x4d0880, not the
    # raw immediate byte location 0xd088f/0xd0896.
    win_all = []
    for ins in disasm_va(0x4d0880, 64):
        if ins.mnemonic != 'mov' or len(ins.operands) != 2:
            continue
        dst, src = ins.operands
        if src.type == X86_OP_IMM and dst.type == X86_OP_MEM:
            win_all.append({
                'va': hex(ins.address), 'bytes': ins.bytes.hex(), 'ops': ins.op_str,
                'base': dst.mem.base, 'disp': dst.mem.disp,
                'imm': hex(src.imm & 0xffffffff),
            })
    w_b = [w for w in win_all if w['imm'] == hex(TABLE_B)]
    w_a = [w for w in win_all if w['imm'] == hex(TABLE_A)]
    check('installer_writes_table_b', len(w_b) == 1, w_b)
    check('installer_writes_table_a', len(w_a) == 1, w_a)
    check('installer_same_base_adjacent', len(w_b) == 1 and len(w_a) == 1
          and w_b[0]['base'] == w_a[0]['base'] and abs(w_b[0]['disp'] - w_a[0]['disp']) == 4,
          {'b': w_b, 'a': w_a})

    # Independently check all 16 raw hits are immediate-write payloads inside
    # aligned instruction starts, and pair into 8 windows with both constants
    # written to the same base at adjacent displacements.
    aligned = {}
    for off32 in hits_a + hits_b:
        va = base + off32
        found = None
        for start in range(va - 8, va + 1):
            ins_list = disasm_va(start, 16)
            for ins in ins_list:
                if ins.address <= va < ins.address + ins.size and ins.mnemonic == 'mov' and len(ins.operands) == 2:
                    dst, src = ins.operands
                    if src.type == X86_OP_IMM and dst.type == X86_OP_MEM and (src.imm & 0xffffffff) in (TABLE_A, TABLE_B):
                        found = {'start': hex(ins.address), 'base': dst.mem.base,
                                 'disp': dst.mem.disp, 'imm': hex(src.imm & 0xffffffff)}
                        break
            if found:
                break
        aligned[off32] = found
    check('all_raw_hits_are_immediate_writes', all(v is not None for v in aligned.values()),
          {hex(k): v for k, v in aligned.items()})
    def addr_of(v):
        return int(v['start'], 16)
    b_starts = sorted(addr_of(v) for v in aligned.values() if v['imm'] == hex(TABLE_B))
    a_starts = sorted(addr_of(v) for v in aligned.values() if v['imm'] == hex(TABLE_A))
    paired = 0
    pair_detail = []
    for bs in b_starts:
        bv = [v for v in aligned.values() if v['imm'] == hex(TABLE_B) and addr_of(v) == bs][0]
        candidates = [v for v in aligned.values()
                      if v['imm'] == hex(TABLE_A) and v['base'] == bv['base']
                      and v['disp'] == bv['disp'] + 4 and 0 <= addr_of(v) - bs <= 16]
        if candidates:
            paired += 1
            pair_detail.append({'b_start': hex(bs), 'a_start': candidates[0]['start'],
                                'base': bv['base'], 'b_disp': bv['disp'], 'a_disp': candidates[0]['disp']})
    check('paired_installer_windows_8', paired == 8 and len(a_starts) == 8 and len(b_starts) == 8,
          {'paired': paired, 'detail': pair_detail})

    # Slot-copy helpers: detail on single bounded addresses only.
    def mem_ops(va, maxn=64):
        out = []
        for ins in disasm_va(va, 512, maxn):
            entry = {'va': hex(ins.address), 'bytes': ins.bytes.hex(), 'mnem': ins.mnemonic, 'ops': ins.op_str, 'mem': []}
            for op in ins.operands:
                if op.type == X86_OP_MEM:
                    entry['mem'].append({'base': op.mem.base, 'disp': op.mem.disp, 'index': op.mem.index})
                if op.type == X86_OP_IMM and (op.imm & 0xffffffff) in (TABLE_A, TABLE_B):
                    entry['table_imm'] = hex(op.imm & 0xffffffff)
            out.append(entry)
            if ins.mnemonic in ('ret', 'jmp'):
                break
        return out

    copies = {hex(va): mem_ops(va) for va in (0x4104c0, 0x4104f0, 0x410540)}
    check('all_copy_helpers_reach_ret', all(v and v[-1]['mnem'] == 'ret' for v in copies.values()),
          {k: (len(v), v[-1]['mnem'] if v else '') for k, v in copies.items()})
    check('no_cross_table_immediates', all('table_imm' not in i for v in copies.values() for i in v),
          {k: [i.get('table_imm') for i in v if 'table_imm' in i] for k, v in copies.items()})

    # Full .text lite scan; retain only compact tuples per chunk and free it.
    md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
    md_lite.skipdata = True
    total_insns = 0
    chunk_count = 0
    calls_mem = 0
    disp60_sites = []
    disp0c_count = 0
    disp60_patterns = Counter()
    known_recovered = False
    table_writers = []
    for off32 in sorted(set(hits_a + hits_b)):
        table_writers.append((base + off32, off32))
    for cstart in range(text['va'], text_end, CHUNK):
        cend = min(cstart + CHUNK, text_end)
        off = va_to_off(cstart)
        data = raw[off:off+(cend-cstart)]
        compact = [(i.address, i.size, i.mnemonic, i.op_str) for i in md_lite.disasm(data, cstart)]
        chunk_count += 1
        total_insns += len(compact)
        for idx, (addr, size, mnem, ops) in enumerate(compact):
            if not mnem.startswith('call'):
                continue
            m = re.match(r'(?:d?word ptr )?\[([a-z0-9]+)(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?\]$', ops)
            if not m:
                continue
            calls_mem += 1
            reg = m.group(1)
            disp = 0
            if m.group(2):
                disp = int(m.group(3), 0) * (1 if m.group(2) == '+' else -1)
            if disp not in (0x0c, 0x60):
                continue
            if disp == 0x0c:
                disp0c_count += 1
                continue
            # Backward scan up to 32 compact instructions for last def of reg.
            pat = 'unknown'
            for paddr, psize, pmnem, pops in reversed(compact[max(0, idx-32):idx]):
                dm = re.match(r'([a-z]{3}),', pops)
                if not dm or dm.group(1) != reg:
                    continue
                if pmnem == 'mov':
                    mm = re.match(r'[a-z]{3}, (?:dword ptr )?\[([a-z0-9]+)(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?\]$', pops)
                    if mm:
                        d = 0
                        if mm.group(2):
                            d = int(mm.group(3), 0) * (1 if mm.group(2) == '+' else -1)
                        pat = 'mov_reg_mem:%s+%d' % (mm.group(1), d)
                    else:
                        pat = 'mov_reg_imm'
                elif pmnem == 'lea':
                    pat = 'lea_reg_mem'
                elif pmnem == 'pop':
                    pat = 'pop_reg'
                else:
                    pat = 'other:' + pmnem
                break
            disp60_patterns[pat] += 1
            disp60_sites.append((hex(addr), reg, pat))
            if addr == 0x4d266e and pat.startswith('mov_reg_mem:edi+0'):
                known_recovered = True
        del compact

    check('full_text_lite_completed', chunk_count == 62 and total_insns > 1000000,
          {'chunks': chunk_count, 'instructions': total_insns})
    check('disp60_count_234', len(disp60_sites) == 234, len(disp60_sites))
    check('known_disp60_call_present', any(a == hex(0x4d266e) for a, _, _ in disp60_sites),
          [a for a, _, _ in disp60_sites if a == hex(0x4d266e)])
    reg_counts = Counter(reg for _, reg, _ in disp60_sites)
    check('disp60_source_regs', reg_counts.get('eax') == 88 and reg_counts.get('ecx') == 35 and reg_counts.get('edx') == 111,
          dict(reg_counts))
    check('backward_patterns_sum', sum(disp60_patterns.values()) == len(disp60_sites), dict(disp60_patterns))
    check('mov_mem_base0_or4_count', sum(v for k, v in disp60_patterns.items() if k.startswith('mov_reg_mem:') and (k.endswith('+0') or k.endswith('+4'))) == 233,
          {k: v for k, v in disp60_patterns.items() if k.startswith('mov_reg_mem:')})
    check('known_call_origin_recovered', known_recovered,
          [p for p in disp60_patterns if 'edi+0' in p])

    # Literal 64-byte locality check for table constant writes at each disp60 site.
    writer_bytes = set(off32 for _, off32 in table_writers)
    locality_hits = []
    for hexaddr, _, _ in disp60_sites:
        site_off = va_to_off(int(hexaddr, 16))
        if any(abs(site_off - wo) <= 64 for wo in writer_bytes):
            locality_hits.append(hexaddr)
    check('literal_64byte_locality_zero', len(locality_hits) == 0, locality_hits)

    # Detail validation on known site only.
    detail_site = disasm_va(0x4d2665, 16)
    check('known_mov_edx_edi_detail', any(ins.mnemonic == 'mov' and ins.op_str == 'edx, dword ptr [edi]' for ins in detail_site),
          [(hex(ins.address), ins.mnemonic, ins.op_str) for ins in detail_site])

    result = {
        'sha256': sha,
        'checks': checks,
        'summary': {
            'total_checks': len(checks),
            'passed': sum(c['ok'] for c in checks),
            'failed': [c['name'] for c in checks if not c['ok']],
            'table_a': [hex(x) for x in tbl_a],
            'table_b': [hex(x) for x in tbl_b],
            'raw_hits_a': [hex(x) for x in hits_a],
            'raw_hits_b': [hex(x) for x in hits_b],
            'installer_window_writes': win_all,
            'aligned_raw_hits': {hex(k): v for k, v in aligned.items()},
            'paired_windows': paired,
            'pair_detail': pair_detail,
            'slot_copy_helpers': copies,
            'scan': {
                'chunks': chunk_count, 'instructions': total_insns,
                'call_mem': calls_mem, 'disp0c': disp0c_count,
                'disp60': len(disp60_sites),
                'disp60_regs': dict(reg_counts),
                'disp60_patterns': dict(disp60_patterns.most_common(20)),
                'literal_64byte_locality_hits': locality_hits,
            },
        },
    }
    OUT.write_text(json.dumps(result, indent=2) + '\n')
    print('PASS %d/%d' % (result['summary']['passed'], len(checks)))
    if result['summary']['failed']:
        print('FAILED:', result['summary']['failed'])
    print('OUT', OUT)


if __name__ == '__main__':
    main()
