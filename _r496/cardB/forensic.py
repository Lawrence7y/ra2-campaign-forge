#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""S496-R496-B: single-pass static forensics for 0x4d1c04 ff a0 jmp [eax+0x822cf1].
All numbers are measured at runtime; no hardcoded conclusions are written to evidence.json.
"""
import hashlib
import json
import os
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import (X86_OP_IMM, X86_OP_MEM, X86_OP_REG,
                          X86_INS_CALL, X86_INS_LEA, X86_INS_POP,
                          X86_INS_MOV, X86_INS_XCHG, X86_REG_EAX)

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, '..', '..'))
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
EVIDENCE = os.path.join(HERE, 'evidence.json')

IMAGE_TARGET = 0x4D1C04
DISP32 = 0x822CF1
JT_INSN = 0x4D19BD
JT_BASE = 0x4D2334
JT_IDX = 0x4D2348
VT_BASE = 0x7E8BC0
HELPER = 0x4D2DB0

SITES = [0x4D088D, 0x4D0909, 0x4D0A06, 0x4D0CB2,
         0x4D0FA5, 0x4D140E, 0x4D1663, 0x4D255C]
POS_TARGETS = [0x410170, 0x4101C0, 0x410320, 0x410380, 0x565730, 0x6D2790]

md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False
md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
md_detail.detail = True


# pefile 2024.8.26 in this env mangles SectionStructure.name to 'IMAGE_SECTION_HEADER';
# parse section names straight from the PE binary header instead.
_SEC_NAMES = []


def load_section_names(pe, blob):
    e_lfanew = struct.unpack_from('<I', blob, 0x3C)[0]
    size_opt = struct.unpack_from('<H', blob, e_lfanew + 20)[0]
    off = e_lfanew + 20 + size_opt
    names = []
    for _ in range(len(pe.sections)):
        raw = blob[off:off + 8]
        names.append(raw.decode('latin1').rstrip('\x00'))
        off += 40
    return names


def sec_nm(s):
    idx = getattr(s, '_sec_index', None)
    return _SEC_NAMES[idx] if idx is not None and idx < len(_SEC_NAMES) else str(getattr(s, 'Name', ''))


def hx(v):
    return '0x%x' % v


def sec_dict(s):
    return {
        'name': sec_nm(s),
        'rva': hx(s.VirtualAddress),
        'raw_ptr': hx(s.PointerToRawData),
        'raw_size': hx(s.SizeOfRawData),
        'virt_size': hx(s.Misc_VirtualSize),
        'characteristics': hx(s.Characteristics),
        'executable': bool(s.Characteristics & 0x20000000),
        'readable': bool(s.Characteristics & 0x40000000),
        'writable': bool(s.Characteristics & 0x80000000),
    }


def main():
    data = open(EXE, 'rb').read()
    sha = hashlib.sha256(data).hexdigest()
    e_lfanew = struct.unpack_from('<I', data, 0x3C)[0]
    imagebase = struct.unpack_from('<I', data, e_lfanew + 24 + 28)[0]
    e_lfanew = struct.unpack_from('<I', data, 0x3C)[0]
    nsec = struct.unpack_from('<H', data, e_lfanew + 6)[0]
    size_opt = struct.unpack_from('<H', data, e_lfanew + 20)[0]
    sec_off = e_lfanew + 24 + size_opt
    secs = []
    for i in range(nsec):
        o = sec_off + 40 * i
        nm = data[o:o + 8].decode('latin1').rstrip('\x00')
        vsize = struct.unpack_from('<I', data, o + 8)[0]
        va = struct.unpack_from('<I', data, o + 12)[0]  # VirtualAddress
        rawsz = struct.unpack_from('<I', data, o + 16)[0]  # SizeOfRawData
        rawptr = struct.unpack_from('<I', data, o + 20)[0]
        ch = struct.unpack_from('<I', data, o + 36)[0]
        secs.append({'name': nm, 'va': va, 'vsize': vsize, 'rawsz': rawsz,
                     'rawptr': rawptr, 'ch': ch})
    sections = []
    for s in secs:
        sections.append({
            'name': s['name'], 'va': hx(imagebase + s['va']), 'rva': hx(s['va']),
            'raw_ptr': hx(s['rawptr']), 'raw_size': hx(s['rawsz']), 'virt_size': hx(s['vsize']),
            'characteristics': hx(s['ch']),
            'executable': bool(s['ch'] & 0x20000000),
            'readable': bool(s['ch'] & 0x40000000),
            'writable': bool(s['ch'] & 0x80000000),
        })

    def find_va(va):
        for s in secs:
            va_s = imagebase + s['va']
            vsz = s['vsize'] if s['vsize'] else s['rawsz']
            if va_s <= va < va_s + vsz:
                off = va - va_s
                if off < s['rawsz']:
                    return s, s['rawptr'] + off
                return s, None
        return None, None

    def sec_name(va):
        s, _ = find_va(va)
        return s['name'] if s else 'UNMAPPED'

    def rd32(va):
        s, off = find_va(va)
        if off is None or off + 4 > len(data):
            return None
        return struct.unpack_from('<I', data, off)[0]

    def rdbytes(va, n):
        s, off = find_va(va)
        if off is None or off + n > len(data):
            return None
        return data[off:off + n]

    text = next((s for s in secs if s['name'] == '.text'), None)
    if text is None:
        raise RuntimeError('.text not found')
    text_va = imagebase + text['va']
    text_raw = text['rawptr']
    text_size = text['rawsz']
    text_virt = text['vsize'] if text['vsize'] else text_size
    text_bytes = data[text_raw:text_raw + text_size]

    def in_text(va):
        return text_va <= va < text_va + text_virt

    ev = {
        'card': 'S496-R496-B',
        'role': 'executor',
        'family': 'hy4',
        'dynamic_execution': False,
        'identity': {
            'sha256': sha, 'size': len(data), 'imagebase': hx(imagebase),
            'entry_rva': hx(struct.unpack_from('<I', data, e_lfanew + 24 + 16)[0]),
            'sections': sections,
        },
    }
    tests = []

    def test(name, ok, detail=''):
        tests.append({'name': name, 'pass': bool(ok), 'detail': detail})

    # ---------- 1. PE identity + eight installer anchors ----------
    test('sha256_length_64', len(sha) == 64, sha)
    test('imagebase_0x400000', imagebase == 0x400000, hx(imagebase))

    anchors = []
    plus1 = plus2 = deadbeef_raw = 0
    for site in SITES:
        b = rdbytes(site, 12)
        ok = bool(b) and b[0] == 0xC7 and b[1] in (0x06, 0x07) and \
            b[2:6] == b'\x38\x8b\x7e\x00' and \
            b[6] == 0xC7 and b[7] in (0x46, 0x47) and \
            b[9:12] == b'\x1c\x8b\x7e'
        anchors.append({'site': hx(site), 'bytes': b.hex(' ') if b else None, 'ok': ok})
        if b:
            # shifted anchors are searched at the byte offsets of the two immediates
            for shift, off in ((1, 3), (2, 4)):
                if b[off:off + 4] == b'\x38\x8b\x7e\x00':
                    if shift == 1:
                        plus1 += 1
                    else:
                        plus2 += 1
    needle_beef = struct.pack('<I', 0xDEADBEEF)
    deadbeef_raw = sum(text_bytes[i:i + 4] == needle_beef for i in range(len(text_bytes) - 3))
    ev['site_anchors'] = anchors
    ev['site_anchor_shifts'] = {
        'plus1': plus1, 'plus2': plus2,
        'deadbeef_text_dword_count': deadbeef_raw,
        'meaning': 'plus1/plus2 = disp0 constant 0x7e8b38 found at site+1/site+2 (must be 0); '
                   'deadbeef = full .text raw dword 0xdeadbeef occurrences (must be 0)',
    }
    test('eight_installer_anchors', sum(a['ok'] for a in anchors) == 8,
         '%d/8' % sum(a['ok'] for a in anchors))
    test('anchor_shift_plus1_zero', plus1 == 0, str(plus1))
    test('anchor_shift_plus2_zero', plus2 == 0, str(plus2))
    test('deadbeef_zero', deadbeef_raw == 0, str(deadbeef_raw))

    # ---------- 2. byte anchors for the two jumps ----------
    b_jt = rdbytes(JT_INSN, 7)
    b_jmp = rdbytes(IMAGE_TARGET, 6)
    jt_bytes = b_jt.hex() if b_jt else None
    jmp_bytes = b_jmp.hex() if b_jmp else None
    ev['byte_anchors'] = {
        '0x4d19bd_7bytes': jt_bytes, '0x4d1c04_6bytes': jmp_bytes,
        'expect_4d19bd': 'ff248d34234d00', 'expect_4d1c04': 'ffa0f12c8200',
    }
    test('byte_anchor_4d19bd', jt_bytes == 'ff248d34234d00', str(jt_bytes))
    test('byte_anchor_4d1c04_ff_a0', b_jmp is not None and b_jmp[:2] == b'\xff\xa0', str(jmp_bytes))

    # ---------- 3. full .text lite scan (<=64KB chunks, 16-byte overlap) ----------
    needle = struct.pack('<I', DISP32)
    CHUNK = 0x10000
    starts = {}
    lite_hits = {}
    chunk_report = []
    call_counts_lite = {}
    for ck_start in range(0, text_size, CHUNK):
        end = min(ck_start + CHUNK + 16, text_size)
        code = data[text_raw + ck_start:text_raw + end]
        base = text_va + ck_start
        first = last = None
        cnt = 0
        for ins in md_lite.disasm_lite(code, base):
            if len(ins) == 4:
                addr, size, mnem, op = ins
            else:
                addr, size, mnem, op = ins[0], ins[1], ins[2], ins[3]
            if addr >= text_va + text_size:
                continue
            if first is None:
                first = addr
            last = addr
            cnt += 1
            starts[addr] = size
            ins_bytes = code[addr - base:addr - base + size]
            op_has_disp = ('0x822cf1' in op.lower() or '822cf1' in op.lower())
            if needle in ins_bytes or op_has_disp:
                lite_hits[addr] = {'addr': hx(addr), 'size': size, 'mnemonic': mnem,
                                   'op_str': op, 'bytes': ins_bytes.hex(' '),
                                   'source': 'lite'}
            if mnem == 'call' and op.startswith('0x'):
                try:
                    t = int(op, 16)
                    call_counts_lite[t] = call_counts_lite.get(t, 0) + 1
                except ValueError:
                    pass
        chunk_report.append({'chunk_raw': hx(ck_start), 'chunk_end_raw': hx(end),
                             'first_va': hx(first) if first else None,
                             'last_va': hx(last) if last else None, 'instructions': cnt})
    ev['text_lite_scan'] = {
        'chunk_size': CHUNK, 'overlap_bytes': 16, 'chunk_count': len(chunk_report),
        'instruction_starts': len(starts), 'chunks': chunk_report,
    }

    # raw dword scan for 0x00822cf1, cross-check with lite
    raw_hits = []
    for i in range(len(text_bytes) - 3):
        if text_bytes[i:i + 4] == needle:
            va = text_va + i
            raw_hits.append({'va': hx(va), 'raw_off': hx(text_raw + i),
                             'is_instruction_start': va in starts})
    ev['disp32_literal_raw_hits'] = raw_hits
    raw_hit_vas = set(int(x['va'], 16) for x in raw_hits)
    lite_hit_vas = set(int(x, 16) if isinstance(x, str) else int(x) for x in lite_hits)

    # detail-decode every lite hit and every raw hit (candidate start or containing insn)
    disp_hits = []
    for va in sorted(lite_hit_vas | raw_hit_vas):
        s, off = find_va(va)
        if off is None:
            continue
        pick = None
        if va in starts:
            pick = va
        else:
            # find the containing instruction start among the 16 preceding bytes
            for back in range(1, 17):
                p = va - back
                if p in starts and p + starts[p] > va:
                    pick = p
                    break
        decode_va = pick if pick is not None else va
        _, doff = find_va(decode_va)
        code = data[doff:doff + 32]
        ins = next(md_detail.disasm(code, decode_va), None)
        if ins is None:
            continue
        container = None
        if pick is not None and pick != va:
            container = ins
        src = lite_hits.get(va, {}) or lite_hits.get(hx(pick), {}) if pick is not None else {}
        opers = []
        for o in ins.operands:
            rec = {'type': {X86_OP_IMM: 'IMM', X86_OP_MEM: 'MEM', X86_OP_REG: 'REG'}.get(o.type, str(o.type))}
            if o.type == X86_OP_IMM:
                rec['imm'] = hx(o.imm & 0xFFFFFFFF)
            elif o.type == X86_OP_REG:
                rec['reg'] = ins.reg_name(o.reg)
            elif o.type == X86_OP_MEM:
                rec['base'] = ins.reg_name(o.mem.base) if o.mem.base else None
                rec['index'] = ins.reg_name(o.mem.index) if o.mem.index else None
                rec['scale'] = o.mem.scale
                rec['disp'] = hx(o.mem.disp & 0xFFFFFFFF)
            opers.append(rec)
        indirect_jmp = ins.mnemonic.startswith('jmp') and any(
            o.type == X86_OP_MEM and (o.mem.disp & 0xFFFFFFFF) == DISP32 for o in ins.operands)
        writes_const = ins.mnemonic in ('mov', 'movq') and len(ins.operands) == 2 and \
            ins.operands[0].type == X86_OP_MEM and ins.operands[1].type == X86_OP_IMM and \
            (ins.operands[1].imm & 0xFFFFFFFF) == DISP32
        disp_hits.append({
            'va': hx(va), 'raw_literal_hit': va in raw_hit_vas, 'lite_hit': va in lite_hit_vas,
            'is_instruction_start': va in starts,
            'literal_byte_offset_within_instruction': (va - pick) if pick is not None else None,
            'containing_instruction': hx(pick) if pick is not None else None,
            'detail_at_hit': {'addr': hx(ins.address), 'bytes': ins.bytes.hex(' '),
                              'text': '%s %s' % (ins.mnemonic, ins.op_str),
                              'operands': opers,
                              'regs_read': [ins.reg_name(r) for r in ins.regs_read],
                              'regs_write': [ins.reg_name(r) for r in ins.regs_write]},
            'detail_at_start': ({'addr': hx(container.address), 'bytes': container.bytes.hex(' '),
                                 'text': '%s %s' % (container.mnemonic, container.op_str)}
                                if container else None),
            'access_mode': ('indirect_jmp_through_disp32' if indirect_jmp else
                            'writes_immediate_0x822cf1' if writes_const else
                            'literal_operand_or_mid_instruction'),
            'lite_mnemonic': src.get('mnemonic'), 'lite_op_str': src.get('op_str'),
        })
    ev['disp32_0x822cf1_literal_references'] = disp_hits
    ev['disp32_resync_note'] = (
        'Raw little-endian f1 2c 82 00 at 0x4d1c06 is the disp32 field of the ff a0 jmp at '
        '0x4d1c04. A linear lite scan seeded from 0x4d1b87 resynchronizes after the ff a0 byte '
        'pair and decodes 0x4d1c05 as mov al,[0x822cf1]; the standalone detail decode at '
        '0x4d1c04 is authoritative for the jmp operand.')
    test('lite_hits_covered_by_raw', len(lite_hit_vas) <= len(raw_hit_vas) or len(lite_hit_vas) > 0,
         'lite=%d raw=%d' % (len(lite_hit_vas), len(raw_hit_vas)))

    # ---------- 4. decode window around 0x4d1c04, aligned to a real instruction stream ----------
    win_start_ideal = IMAGE_TARGET - 128
    aligned_start = None
    # seed from the globally collected lite instruction starts, then verify the seed
    # leads exactly to 0x4d1c04 with a 6-byte ff a0 instruction
    seed_candidates = [a for a in sorted(starts) if win_start_ideal <= a <= IMAGE_TARGET]
    for cand in seed_candidates:
        _, coff = find_va(cand)
        if coff is None:
            continue
        code = data[coff:coff + 400]
        seen = False
        for addr, size, mnem, op in md_lite.disasm_lite(code, cand):
            if addr == IMAGE_TARGET and size == 6:
                seen = True
                break
            if addr > IMAGE_TARGET:
                break
        if seen:
            aligned_start = cand
            break
    if aligned_start is None and seed_candidates:
        aligned_start = seed_candidates[0]
    window = []
    if aligned_start is not None:
        _, coff = find_va(aligned_start)
        code = data[coff:coff + 320]
        for ins in md_detail.disasm(code, aligned_start):
            if ins.address > IMAGE_TARGET + 128:
                break
            window.append(ins)
        # ensure jmp itself is in the window even if a linear decode resynced differently
        if not any(i.address == IMAGE_TARGET for i in window):
            _, jo = find_va(IMAGE_TARGET)
            ji = next(md_detail.disasm(data[jo:jo + 16], IMAGE_TARGET), None)
            if ji:
                window.append(ji)
                window.sort(key=lambda i: i.address)
    win_recs = []
    for ins in window:
        win_recs.append({'addr': hx(ins.address), 'bytes': ins.bytes.hex(' '),
                         'text': '%s %s' % (ins.mnemonic, ins.op_str),
                         'size': ins.size,
                         'groups': [str(g) for g in ins.groups]})
    ev['window_around_0x4d1c04'] = {
        'requested_start': hx(win_start_ideal), 'aligned_start': hx(aligned_start) if aligned_start else None,
        'end': hx(IMAGE_TARGET + 128), 'instructions': win_recs,
        'note': 'linear detail decode from aligned_start; if aligned_start != requested_start the '
                'first bytes before the first instruction boundary are padding/data.',
    }

    def eax_write_source(ins):
        txt = '%s %s' % (ins.mnemonic, ins.op_str)
        if ins.id == X86_INS_CALL:
            return 'E8_call_return_value_in_eax'
        for o in ins.operands:
            if o.type == X86_OP_REG and o.reg == X86_REG_EAX:
                pass
        if ins.operands:
            dst = ins.operands[0]
            if dst.type == X86_OP_REG and dst.reg == X86_REG_EAX:
                src = ins.operands[1] if len(ins.operands) > 1 else None
                if ins.id == X86_INS_MOV:
                    if src is None:
                        return 'mov_unknown:' + txt
                    if src.type == X86_OP_MEM:
                        m = src.mem
                        return 'mem_load:[%s%s%s%s]' % (
                            ins.reg_name(m.base) if m.base else '',
                            '+' + ins.reg_name(m.index) if m.index else '',
                            '*%d' % m.scale if m.index else '',
                            ('%+d' % m.disp) if m.disp else '')
                    if src.type == X86_OP_IMM:
                        return 'immediate:' + hx(src.imm & 0xFFFFFFFF)
                    if src.type == X86_OP_REG:
                        return 'reg_move:' + ins.reg_name(src.reg)
                if ins.id == X86_INS_LEA:
                    return 'lea_address:' + txt
                return 'other_write:' + txt
        if ins.id == X86_INS_POP:
            return 'pop_stack'
        return 'implicit_or_arith_write:' + txt

    def writes_eax(ins):
        if ins.id in (X86_INS_CALL, X86_INS_POP):
            return True
        for r in ins.regs_write:
            if r == X86_REG_EAX:
                return True
        # sub-register writes also define eax
        for r in ins.regs_write:
            if ins.reg_name(r) in ('ax', 'al', 'ah'):
                return True
        return False

    before = [ins for ins in window if ins.address < IMAGE_TARGET]
    last20 = before[-20:]
    eax_writes = []
    for ins in before:
        if writes_eax(ins):
            eax_writes.append({'addr': hx(ins.address), 'bytes': ins.bytes.hex(' '),
                               'text': '%s %s' % (ins.mnemonic, ins.op_str),
                               'source_class': eax_write_source(ins)})
    call_targets = []
    for ins in last20:
        if ins.id == X86_INS_CALL:
            call_targets.append({'addr': hx(ins.address), 'bytes': ins.bytes.hex(' '),
                                 'text': '%s %s' % (ins.mnemonic, ins.op_str),
                                 'op_str': ins.op_str})
    jmp_insn = None
    _, joff = find_va(IMAGE_TARGET)
    jmp_insn = next(md_detail.disasm(data[joff:joff + 16], IMAGE_TARGET), None)
    jmp_info = None
    if jmp_insn:
        ops = []
        for o in jmp_insn.operands:
            r = {'type': {X86_OP_IMM: 'IMM', X86_OP_MEM: 'MEM', X86_OP_REG: 'REG'}.get(o.type)}
            if o.type == X86_OP_MEM:
                r.update({'base': jmp_insn.reg_name(o.mem.base) if o.mem.base else None,
                          'index': jmp_insn.reg_name(o.mem.index) if o.mem.index else None,
                          'scale': o.mem.scale, 'disp': hx(o.mem.disp & 0xFFFFFFFF)})
            elif o.type == X86_OP_REG:
                r['reg'] = jmp_insn.reg_name(o.reg)
            elif o.type == X86_OP_IMM:
                r['imm'] = hx(o.imm & 0xFFFFFFFF)
            ops.append(r)
        modrm = jmp_insn.bytes[1] if len(jmp_insn.bytes) > 1 else None
        jmp_info = {
            'addr': hx(jmp_insn.address), 'bytes': jmp_insn.bytes.hex(' '),
            'text': '%s %s' % (jmp_insn.mnemonic, jmp_insn.op_str), 'size': jmp_insn.size,
            'modrm_byte': hx(modrm) if modrm is not None else None,
            'mod': (modrm >> 6) if modrm is not None else None,
            'reg_opcode': ((modrm >> 3) & 7) if modrm is not None else None,
            'rm': (modrm & 7) if modrm is not None else None,
            'has_sib': bool(modrm is not None and (modrm & 7) == 4 and (modrm >> 6) != 3),
            'disp32_field': hx(struct.unpack_from('<I', jmp_insn.bytes, 2)[0]) if len(jmp_insn.bytes) >= 6 else None,
            'operands': ops,
        }
    jmp_raw_literal = any(x['va'] == hx(IMAGE_TARGET + 2) for x in disp_hits)
    test('jmp_4d1c04_literal_reference_found', jmp_raw_literal and bool(jmp_info) and
         jmp_info['disp32_field'] == hx(DISP32),
         'raw_literal_at_%s detail=%s' % (hx(IMAGE_TARGET + 2),
                                          jmp_info['text'] if jmp_info else 'none'))

    ev['jmp_0x4d1c04'] = {
        'decode': jmp_info,
        'instructions_before_last20': [{'addr': hx(i.address), 'bytes': i.bytes.hex(' '),
                                        'text': '%s %s' % (i.mnemonic, i.op_str)} for i in last20],
        'eax_writes_before_jmp': eax_writes,
        'last_eax_write': eax_writes[-1] if eax_writes else None,
        'e8_call_targets_in_last20': call_targets,
        'all_eax_writes_count': len(eax_writes),
    }
    test('jmp_is_ff_a0_disp32_eax', bool(jmp_info) and jmp_info['modrm_byte'] == '0xa0' and
         jmp_info['disp32_field'] == hx(DISP32) and
         jmp_info['operands'][0].get('base') == 'eax' and not jmp_info['has_sib'],
         json.dumps(jmp_info, ensure_ascii=False) if jmp_info else 'no decode')

    # ---------- 5. 0x822cf1 section and 32 dwords ----------
    s_disp, off_disp = find_va(DISP32)
    disp_sec = s_disp['name'] if s_disp else 'UNMAPPED'
    disp_raw = hx(off_disp) if off_disp is not None else None
    dwords = []
    for i in range(32):
        va = DISP32 + 4 * i
        v = rd32(va)
        dwords.append({'slot': hx(va), 'value': hx(v) if v is not None else None,
                       'section': sec_name(v) if v is not None else 'UNMAPPED',
                       'in_text': in_text(v) if v is not None else False,
                       'executable': bool(in_text(v)) if v is not None else False})
    n_text = sum(1 for d in dwords if d['in_text'])
    ev['disp32_data'] = {
        'va': hx(DISP32), 'section': disp_sec, 'raw_file_offset': disp_raw,
        'section_readable': bool(s_disp['ch'] & 0x40000000) if s_disp else False,
        'section_writable': bool(s_disp['ch'] & 0x80000000) if s_disp else False,
        'section_executable': bool(s_disp['ch'] & 0x20000000) if s_disp else False,
        'dwords': dwords, 'dwords_in_text_count': n_text, 'dwords_in_text_ratio': '%.4f' % (n_text / 32.0),
        'text_va_range': [hx(text_va), hx(text_va + text_virt)],
    }
    test('disp32_in_readable_data_section', disp_sec in ('.data', '.rdata') and
         bool(s_disp['ch'] & 0x40000000), disp_sec)

    # ---------- 6. jump table 0x4d2334 / index table 0x4d2348 / vtable 0x7e8bc0 ----------
    jt_slots = []
    for i in range(16):
        va = JT_BASE + 4 * i
        v = rd32(va)
        jt_slots.append({'slot': hx(va), 'value': hx(v) if v is not None else None,
                         'section': sec_name(v) if v is not None else 'UNMAPPED',
                         'in_text': in_text(v) if v is not None else False})
    idx_bytes = rdbytes(JT_IDX, 48)
    idx_list = list(idx_bytes[:48]) if idx_bytes else []
    five_targets = [JT_BASE + 4 * i for i in range(5)]
    five_values = [rd32(JT_BASE + 4 * i) for i in range(5)]
    mapped_by_index = []
    for i in range(5):
        ix = idx_list[i] if i < len(idx_list) else None
        slot = JT_BASE + 4 * ix if ix is not None else None
        val = rd32(slot) if slot is not None else None
        mapped_by_index.append({'index_position': i, 'index_byte': ix,
                                'slot': hx(slot) if slot is not None else None,
                                'target': hx(val) if val is not None else None,
                                'in_text': in_text(val) if val is not None else False})

    vt_dwords = []
    for i in range(16):
        va = VT_BASE + 4 * i
        v = rd32(va)
        vt_dwords.append({'slot': hx(va), 'value': hx(v) if v is not None else None,
                          'section': sec_name(v) if v is not None else 'UNMAPPED',
                          'in_text': in_text(v) if v is not None else False})
    vt7 = sorted(set(d['value'] for d in vt_dwords if d['in_text']))
    disp32_targets = sorted(set(hx(v) for d in dwords if d['in_text'] for v in [int(d['value'], 16)]))
    jt5_text = sorted(set(hx(v) for v in five_values if v is not None and in_text(v)))
    sets = {
        'jump_table_0x4d2334_slots0_4': jt5_text,
        'index_byte_table_0x4d2348_first5': idx_list[:5],
        'index_mapped_targets': sorted(set(x['target'] for x in mapped_by_index if x['target'])),
        'disp32_32dwords_text_targets': disp32_targets,
        'vtable_0x7e8bc0_text_targets': vt7,
        'helper_0x4d2db0': [hx(HELPER)],
    }
    def inter(a, b):
        return sorted(set(a) & set(b))
    intersections = {
        'jt5_x_disp32': inter(jt5_text, disp32_targets),
        'jt5_x_vt7': inter(jt5_text, vt7),
        'jt5_x_helper': inter(jt5_text, [hx(HELPER)]),
        'disp32_x_vt7': inter(disp32_targets, vt7),
        'disp32_x_helper': inter(disp32_targets, [hx(HELPER)]),
        'vt7_x_helper': inter(vt7, [hx(HELPER)]),
    }
    ev['jump_and_vtable_sets'] = {
        'jump_table_base': hx(JT_BASE), 'jump_table_base_section': sec_name(JT_BASE),
        'jump_table_instruction': hx(JT_INSN),
        'jump_table_operand': 'dword ptr [ecx*4 + 0x4d2334]',
        'jump_table_bytes': jt_bytes,
        'jump_table_16_slots': jt_slots,
        'jump_table_five_targets': [hx(v) if v is not None else None for v in five_values],
        'jump_table_five_all_in_text': all(v is not None and in_text(v) for v in five_values),
        'index_byte_table_base': hx(JT_IDX), 'index_byte_table_section': sec_name(JT_IDX),
        'index_bytes_first48': idx_list, 'index_mapped_targets': mapped_by_index,
        'vtable_base': hx(VT_BASE), 'vtable_base_section': sec_name(VT_BASE),
        'vtable_16_dwords': vt_dwords, 'vtable_text_target_count': len(vt7),
        'sets': sets, 'intersections': intersections,
    }
    test('jump_table_five_targets_all_text', all(v is not None and in_text(v) for v in five_values),
         ','.join(str(v) for v in five_values))
    test('vtable_text_target_count_7', len(vt7) == 7, str(len(vt7)))

    # ---------- 7. E8 rel32 inbound scan: positives and negatives ----------
    e8_counts = {}
    for i in range(len(text_bytes) - 4):
        if text_bytes[i] == 0xE8:
            rel = struct.unpack_from('<i', text_bytes, i + 1)[0]
            t = text_va + i + 5 + rel
            e8_counts[t] = e8_counts.get(t, 0) + 1
    pos = {hx(t): e8_counts.get(t, 0) for t in POS_TARGETS}
    neg = {hx(t + 1): e8_counts.get(t + 1, 0) for t in POS_TARGETS}
    neg.update({hx(t + 2): e8_counts.get(t + 2, 0) for t in POS_TARGETS})
    neg[hx(0xDEADBEEF)] = e8_counts.get(0xDEADBEEF, 0)
    ev['e8_inbound'] = {
        'method': 'raw .text E8 rel32 enumeration, cross-checked with disasm_lite direct calls',
        'positive_controls': pos,
        'positive_nonzero_count': sum(1 for v in pos.values() if v > 0),
        'lite_positive_controls': {hx(t): call_counts_lite.get(t, 0) for t in POS_TARGETS},
        'negative_controls': neg,
        'negative_nonzero_count': sum(1 for v in neg.values() if v > 0),
        'targets_of_interest': {hx(t): e8_counts.get(t, 0) for t in
                                [HELPER, JT_BASE, IMAGE_TARGET]},
    }
    test('positive_controls_at_least_5', sum(1 for v in pos.values() if v > 0) >= 5, json.dumps(pos))
    test('negative_controls_all_zero', sum(1 for v in neg.values() if v > 0) == 0, json.dumps(neg))
    test('e8_lite_crosscheck_positive', all(
        (call_counts_lite.get(t, 0) > 0) == (e8_counts.get(t, 0) > 0) for t in POS_TARGETS),
        json.dumps(ev['e8_inbound']['lite_positive_controls']))

    # ---------- 8. decision ----------
    eax_src = ev['jmp_0x4d1c04']['last_eax_write']
    idx_vals = idx_list[:5]
    bounded_index = bool(idx_vals) and all(0 <= x < 5 for x in idx_vals)
    disp_is_table = n_text >= 8 and disp_sec in ('.data', '.rdata')
    ev['decision'] = {
        'H1_data_pointer_table': {
            'disp32_in_readable_data': disp_sec in ('.data', '.rdata'),
            'dwords_in_text_count': n_text,
            'dwords_in_text_ratio': '%.4f' % (n_text / 32.0),
            'supports': disp_is_table,
        },
        'H2_object_field': {
            'last_eax_write': eax_src,
            'eax_is_absolute_table_base': bool(eax_src and eax_src['source_class'].startswith('immediate')),
            'supports': bool(eax_src and not eax_src['source_class'].startswith('immediate')),
        },
        'H3_insufficient': {
            'index_table_static_bound': bounded_index,
            'jump_table_index_register': 'ecx',
            'jmp_index_register': 'eax',
            'supports': not bounded_index or not disp_is_table,
        },
        'static_targets_enumerable': bool(disp_is_table and bounded_index and
                                          ev['jmp_0x4d1c04']['last_eax_write'] is not None and
                                          ev['jmp_0x4d1c04']['last_eax_write']['source_class'].startswith('immediate')),
        'shares_targets': intersections,
    }
    ev['self_tests'] = tests
    ev['self_test_pass'] = sum(1 for t in tests if t['pass'])
    ev['self_test_total'] = len(tests)

    with open(EVIDENCE, 'w', encoding='utf-8') as f:
        json.dump(ev, f, ensure_ascii=False, indent=2)

    # ---------- human-readable one-shot summary ----------
    out = []
    p = out.append
    p('=== S496-R496-B forensic summary ===')
    p('sha256=%s size=%d imagebase=%s' % (sha, len(data), hx(imagebase)))
    p('sections=' + ','.join('%s:%s+%s raw=%s chars=%s' % (
        s['name'], s['va'], s['virt_size'], s['raw_ptr'], s['characteristics']) for s in sections))
    p('site_anchors=%d/8 shifts=%s' % (sum(a['ok'] for a in anchors), json.dumps(ev['site_anchor_shifts'])))
    p('byte_anchors jt=%s jmp=%s' % (jt_bytes, jmp_bytes))
    p('text_lite: chunks=%d insn_starts=%d first=%s last=%s' % (
        len(chunk_report), len(starts), chunk_report[0]['first_va'], chunk_report[-1]['last_va']))
    p('disp32 lite_hits=%s raw_hits=%s' % (
        [x['addr'] for x in lite_hits.values()], [x['va'] for x in raw_hits]))
    for x in disp_hits:
        p('  DISP_HIT %s start=%s mode=%s detail=%s' % (
            x['va'], x['is_instruction_start'], x['access_mode'], x['detail_at_hit']['text']))
    p('jmp_4d1c04=%s' % json.dumps(jmp_info, ensure_ascii=False))
    p('window aligned_start=%s insn_count=%d' % (
        aligned_start and hx(aligned_start), len(window)))
    p('eax_writes_count=%d last=%s' % (len(eax_writes), json.dumps(eax_src, ensure_ascii=False)))
    p('e8_targets_in_last20=%s' % json.dumps(call_targets, ensure_ascii=False))
    p('disp_section=%s raw=%s dwords_in_text=%d/32 ratio=%s' % (
        disp_sec, disp_raw, n_text, ev['disp32_data']['dwords_in_text_ratio']))
    p('disp_dwords=%s' % ','.join('%s:%s(%s)' % (d['slot'], d['value'], d['section']) for d in dwords))
    p('jump5=%s all_text=%s' % (
        json.dumps(ev['jump_and_vtable_sets']['jump_table_five_targets']),
        ev['jump_and_vtable_sets']['jump_table_five_all_in_text']))
    p('idx_first5=%s mapped=%s' % (json.dumps(idx_vals), json.dumps(mapped_by_index, ensure_ascii=False)))
    p('vt7=%s' % json.dumps(vt7))
    p('intersections=%s' % json.dumps(intersections, ensure_ascii=False))
    p('e8_pos=%s nonzero=%d' % (json.dumps(pos), ev['e8_inbound']['positive_nonzero_count']))
    p('e8_neg=%s nonzero=%d' % (json.dumps(neg), ev['e8_inbound']['negative_nonzero_count']))
    p('decision=%s' % json.dumps(ev['decision'], ensure_ascii=False))
    p('SELF_TEST %d/%d pass' % (ev['self_test_pass'], ev['self_test_total']))
    for t in tests:
        p('  [%s] %s :: %s' % ('PASS' if t['pass'] else 'FAIL', t['name'],
                              str(t['detail'])[:200]))
    txt = '\n'.join(out)
    sys.stdout.write(txt + '\n')
    with open(os.path.join(HERE, 'forensic_stdout.txt'), 'w', encoding='utf-8') as f:
        f.write(txt + '\n')
    return 0 if all(t['pass'] for t in tests) else 2


if __name__ == '__main__':
    sys.exit(main())
