#!/usr/bin/env python3
import os
import json
import hashlib
import struct
import re
import datetime

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
OUTDIR = os.path.join(ROOT, '_r498', 'cardB')
os.makedirs(OUTDIR, exist_ok=True)

JMP_VA = 0x4d19bd
TABLE_VA = 0x4d2334
IDX_VA = 0x4d2348
CASE_VAS = [0x4d1c4a, 0x4d19c4, 0x4d1ad9]
WATCH = [0x4d1c4a, 0x4d19c4, 0x4d1ad9, 0x4d2331, 0x4d19bd, 0xdeadbeef]
PAT = bytes.fromhex('ff248d34234d00')


def rd(pe, va, n):
    d = pe.get_data(va - pe.OPTIONAL_HEADER.ImageBase, n)
    return bytes(d) if d is not None and len(d) >= n else None


def is_hex_imm(s):
    return bool(re.fullmatch(r'0x[0-9a-fA-F]+', s.strip()))


def find_function_starts(pe, ib, tdata, tva, jmp_va, back=4096):
    start_va = jmp_va - back
    data = rd(pe, start_va, back + 32)
    if data is None:
        return []
    cands = []
    i = 0
    while i < len(data):
        if data[i] == 0xCC:
            j = i
            while j < len(data) and data[j] == 0xCC:
                j += 1
            if j < len(data):
                cands.append((start_va + j, 'int3_padding', j - i))
            i = j
        else:
            i += 1
    pats = [
        (b'\x53', 'push ebx'),
        (b'\x56', 'push esi'),
        (b'\x57', 'push edi'),
        (b'\x55', 'push ebp'),
        (b'\x83\xec', 'sub esp,imm8'),
        (b'\x81\xec', 'sub esp,imm32'),
        (b'\x8b\x7d', 'mov edi,[ebp+disp8]'),
        (b'\x8b\x55', 'mov edx,[ebp+disp8]'),
        (b'\x8b\x4d', 'mov ecx,[ebp+disp8]'),
        (b'\x8b\x7c', 'mov edi,[esp+disp8]'),
        (b'\x8b\x54', 'mov edx,[esp+disp8]'),
        (b'\x8b\x4c', 'mov ecx,[esp+disp8]'),
    ]
    for pat, desc in pats:
        pos = data.find(pat)
        while pos != -1:
            cands.append((start_va + pos, desc, 1))
            pos = data.find(pat, pos + 1)
    seen = set()
    uniq = []
    for va, desc, n in sorted(cands, key=lambda x: -x[0]):
        if va in seen:
            continue
        seen.add(va)
        uniq.append((va, desc, n))
    uniq = uniq[:48]
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = False
    results = []
    for va, desc, n in uniq:
        off = va - tva
        if off < 0 or off >= len(tdata):
            continue
        span = jmp_va - va + 32
        if span <= 0:
            continue
        chunk = tdata[off:off + span]
        try:
            insns = list(md.disasm_lite(chunk, va))
        except Exception:
            continue
        hit = None
        for a, sz, m, o in insns:
            if a == jmp_va:
                hit = (m, o, sz)
                break
        if hit is None or hit[0] != 'jmp':
            continue
        pro = []
        for a, sz, m, o in insns[:14]:
            if m in ('push', 'sub', 'mov', 'lea') and any(k in o for k in ('ebx', 'esi', 'edi', 'esp', 'edx', 'ecx', 'ebp')):
                pro.append(m + ' ' + o)
        results.append({
            'candidate_va': hex(va),
            'distance': jmp_va - va,
            'trigger': desc,
            'int3_len': n,
            'validated_linear_path_to_jmp': True,
            'jmp_at_target': hit[0] + ' ' + hit[1],
            'prologue_first14': pro[:10],
            'decoded_insns': len(insns),
        })
    results.sort(key=lambda r: (r['trigger'] != 'int3_padding', r['distance']))
    return results


def main():
    ev = {}
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    ev['run'] = {'script': os.path.join(OUTDIR, 'forensic.py'), 'utc': now, 'role': 'R498-B executor hy4'}

    with open(EXE, 'rb') as f:
        raw = f.read()
    ev['file'] = {
        'path': EXE,
        'size': len(raw),
        'sha256': hashlib.sha256(raw).hexdigest(),
    }
    pe = pefile.PE(data=raw, fast_load=False)
    ib = pe.OPTIONAL_HEADER.ImageBase
    ev['pe'] = {
        'image_base': hex(ib),
        'sections': [
            {
                'name': s.Name.rstrip(b'\x00').decode('latin1'),
                'va': hex(ib + s.VirtualAddress),
                'vsize': s.Misc_VirtualSize,
                'raw_ptr': s.PointerToRawData,
                'raw_size': s.SizeOfRawData,
            }
            for s in pe.sections
        ],
    }

    a7 = rd(pe, JMP_VA, 7)
    a1 = rd(pe, JMP_VA + 1, 7)
    a2 = rd(pe, JMP_VA + 2, 7)
    ev['anchor'] = {
        'va': hex(JMP_VA),
        'expected': PAT.hex(),
        'actual': a7.hex() if a7 else None,
        'match': a7 == PAT,
        'plus1_va': hex(JMP_VA + 1),
        'plus1_actual': a1.hex() if a1 else None,
        'plus1_match': a1 == PAT,
        'plus2_va': hex(JMP_VA + 2),
        'plus2_actual': a2.hex() if a2 else None,
        'plus2_match': a2 == PAT,
    }

    tb = rd(pe, TABLE_VA, 20)
    dws = list(struct.unpack('<5I', tb)) if tb else []
    idx = rd(pe, IDX_VA, 5)
    ev['jump_table'] = {
        'va': hex(TABLE_VA),
        'bytes': tb.hex() if tb else None,
        'dwords': [hex(x) for x in dws],
        'distinct': len(set(dws)),
        'nonzero': sum(1 for x in dws if x != 0),
    }
    tail_pre = rd(pe, 0x4d2300, 0x31)
    ev['tail_pre_bytes'] = tail_pre.hex() if tail_pre else None
    ev['index_table'] = {
        'va': hex(IDX_VA),
        'bytes': idx.hex() if idx else None,
        'values': list(idx) if idx else None,
    }

    md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
    md_detail.detail = True
    md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
    md_lite.detail = False

    blocks = {}
    for t in CASE_VAS:
        code = rd(pe, t, 2048)
        rec = {
            'va': hex(t),
            'window_bytes': len(code) if code else 0,
            'decoded': 0,
            'rets': [],
            'jmp_targets': [],
            'jcc_targets': [],
            'e8_targets': [],
            'first_ret': None,
            'stop_reason': '',
        }
        if code:
            n = 0
            first = None
            try:
                for insn in md_detail.disasm(code, t):
                    n += 1
                    if insn.mnemonic.startswith('ret'):
                        e = {
                            'index': n,
                            'va': hex(insn.address),
                            'offset': insn.address - t,
                            'bytes': insn.bytes.hex(),
                            'mnemonic': insn.mnemonic,
                            'op_str': insn.op_str,
                        }
                        rec['rets'].append(e)
                        if first is None:
                            first = e
                    elif insn.mnemonic == 'jmp' or insn.mnemonic.startswith('loop'):
                        for op in insn.operands:
                            if op.type == X86_OP_IMM:
                                rec['jmp_targets'].append({'index': n, 'va': hex(insn.address), 'target': hex(op.imm)})
                    elif insn.mnemonic.startswith('j'):
                        for op in insn.operands:
                            if op.type == X86_OP_IMM:
                                rec['jcc_targets'].append({'index': n, 'va': hex(insn.address), 'target': hex(op.imm)})
                    if insn.mnemonic == 'call':
                        for op in insn.operands:
                            if op.type == X86_OP_IMM:
                                rec['e8_targets'].append({'index': n, 'va': hex(insn.address), 'target': hex(op.imm)})
                    if n >= 1500:
                        rec['stop_reason'] = 'instruction_limit_1500'
                        break
            except Exception as ex:
                rec['stop_reason'] = type(ex).__name__ + ':' + str(ex)
            rec['decoded'] = n
            rec['first_ret'] = first
        blocks[hex(t)] = rec
    ev['case_blocks'] = blocks

    text_sec = None
    for s in pe.sections:
        if s.Name.rstrip(b'\x00') == b'.text':
            text_sec = s
            break
    tva = ib + text_sec.VirtualAddress
    tdata = raw[text_sec.PointerToRawData:text_sec.PointerToRawData + text_sec.SizeOfRawData]
    ev['text_section'] = {'va': hex(tva), 'size': len(tdata), 'chunk_size': 65536}

    lite_call_in = {hex(x): 0 for x in WATCH}
    raw_e8_in = {hex(x): 0 for x in WATCH}
    jcc_targets = set()
    jmp_targets_set = set()
    converge = []
    inbound_edges = {hex(x): [] for x in CASE_VAS}
    insn_count = 0
    boundary_alert = []
    for off in range(0, len(tdata), 65536):
        chunk = tdata[off:off + 65536]
        try:
            stream = list(md_lite.disasm_lite(chunk, tva + off))
        except Exception:
            continue
        for idx, (a, sz, m, o) in enumerate(stream):
            if a + sz > tva + off + 65536 and idx + 1 < len(stream):
                boundary_alert.append({'insn_va': hex(a), 'size': sz, 'chunk_end': hex(tva + off + 65536)})
                continue
            insn_count += 1
            direct = is_hex_imm(o)
            tt = int(o, 16) if direct else None
            if m == 'call' and direct:
                if tt in lite_call_in:
                    lite_call_in[hex(tt)] += 1
                if hex(tt) in inbound_edges:
                    inbound_edges[hex(tt)].append({'insn_va': hex(a), 'kind': 'call'})
            if m == 'jmp' or m.startswith('loop'):
                if direct:
                    jmp_targets_set.add(tt)
                    if 0x4d2300 <= tt <= 0x4d2331:
                        converge.append({'insn_va': hex(a), 'mnemonic': m, 'target': hex(tt)})
                    if hex(tt) in inbound_edges:
                        inbound_edges[hex(tt)].append({'insn_va': hex(a), 'kind': 'jmp'})
            elif m.startswith('j'):
                if direct:
                    jcc_targets.add(tt)
                    if 0x4d2300 <= tt <= 0x4d2331:
                        converge.append({'insn_va': hex(a), 'mnemonic': m, 'target': hex(tt)})
                    if hex(tt) in inbound_edges:
                        inbound_edges[hex(tt)].append({'insn_va': hex(a), 'kind': 'jcc'})
    ev['chunk_boundary'] = {'alert_count': len(boundary_alert), 'alerts': boundary_alert[:8]}

    for i in range(len(tdata) - 4):
        if tdata[i] == 0xE8:
            disp = int.from_bytes(tdata[i + 1:i + 5], 'little', signed=True)
            tt = tva + i + 5 + disp
            if tt in raw_e8_in:
                raw_e8_in[hex(tt)] += 1
                if hex(tt) in inbound_edges:
                    inbound_edges[hex(tt)].append({'insn_va': hex(tva + i), 'kind': 'e8_raw'})
    ev['inbound_edge_note'] = 'Capstone disasm_lite op_str drops SIB disp32 for jmp dword ptr [ecx*4 + 0x4d2334]; raw E8 byte scan used as authoritative direct-call inbound count.'

    ev['inbound'] = {
        'watch': [hex(x) for x in WATCH],
        'lite_call_count': lite_call_in,
        'raw_e8_byte_scan_count': raw_e8_in,
        'lite_insn_count': insn_count,
        'chunk_boundary': ev.get('chunk_boundary', {}),
        'case_inbound_edges': inbound_edges,
    }
    ev['convergence'] = {
        'range': ['0x4d2300', '0x4d2331'],
        'count': len(converge),
        'items': converge,
    }

    pre = {}
    for t in CASE_VAS:
        lo, hi = t - 64, t - 1
        lands = sorted(x for x in (jcc_targets | jmp_targets_set) if lo <= x <= hi)
        pre[hex(t)] = {
            'window': [hex(lo), hex(hi)],
            'landings_in_window': [hex(x) for x in lands],
            'landing_count': len(lands),
            'exact_jcc_landing': t in jcc_targets,
            'exact_jmp_landing': t in jmp_targets_set,
        }
    ev['case_pre_window'] = pre

    tail = rd(pe, 0x4d2331, 16)
    ev['tail'] = {
        'ret_va': '0x4d2331',
        'bytes16': tail.hex() if tail else None,
        'first_byte': tail[0] if tail else None,
        'following_bytes': tail[1:].hex() if tail else None,
    }

    fstarts = find_function_starts(pe, ib, tdata, tva, JMP_VA)
    ev['function_start_candidates'] = fstarts
    if fstarts:
        cva = int(fstarts[0]['candidate_va'], 16)
        hi = cva + 0x3000
        ev['five_target_coverage'] = {
            'candidate': fstarts[0]['candidate_va'],
            'scan_hi': hex(hi),
            'five': [hex(x) for x in dws],
            'in_range': [hex(x) for x in dws if cva <= x <= hi],
            'count': sum(1 for x in dws if cva <= x <= hi),
        }
    else:
        ev['five_target_coverage'] = {'candidate': None, 'five': [hex(x) for x in dws], 'count': 0}

    pos = {
        'jump_table_unique_nonzero': ev['jump_table']['distinct'] == 5 and ev['jump_table']['nonzero'] == 5,
        'ret_byte_c3': ev['tail']['first_byte'] == 0xc3,
        'convergence_ge_1': len(converge) >= 1,
    }
    ev['positive_controls'] = pos
    ev['negative_controls'] = {
        'plus1_match': ev['anchor']['plus1_match'],
        'plus2_match': ev['anchor']['plus2_match'],
        'deadbeef_dword_in_table': dws.count(0xdeadbeef),
        'deadbeef_raw_dword_in_table': (tb or b'').count(struct.pack('<I', 0xdeadbeef)),
        'deadbeef_inbound_lite': lite_call_in['0xdeadbeef'],
        'deadbeef_inbound_raw': raw_e8_in['0xdeadbeef'],
    }

    with open(os.path.join(OUTDIR, 'evidence.json'), 'w', encoding='utf-8') as f:
        json.dump(ev, f, indent=2, ensure_ascii=False)
        f.write('\n')

    digest = {
        'sha256': ev['file']['sha256'],
        'size': ev['file']['size'],
        'image_base': ev['pe']['image_base'],
        'anchor_match': ev['anchor']['match'],
        'plus1_match': ev['anchor']['plus1_match'],
        'plus2_match': ev['anchor']['plus2_match'],
        'table_dwords': ev['jump_table']['dwords'],
        'index_bytes': ev['index_table']['bytes'],
        'case_blocks': {
            k: {
                'decoded': v['decoded'],
                'window_bytes': v['window_bytes'],
                'ret_count': len(v['rets']),
                'first_ret': v['first_ret'],
                'all_rets': v['rets'],
                'jmp_count': len(v['jmp_targets']),
                'jcc_count': len(v['jcc_targets']),
                'e8_count': len(v['e8_targets']),
                'jmp_sample': v['jmp_targets'][:12],
                'jcc_sample': v['jcc_targets'][:12],
                'e8_sample': v['e8_targets'][:12],
                'stop_reason': v['stop_reason'],
            }
            for k, v in blocks.items()
        },
        'inbound_lite': lite_call_in,
        'inbound_raw': raw_e8_in,
        'lite_insn_count': insn_count,
        'chunk_boundary': ev.get('chunk_boundary', {}),
        'convergence_count': len(converge),
        'convergence_items': converge[:24],
        'tail_bytes16': ev['tail']['bytes16'],
        'tail_pre_bytes': ev.get('tail_pre_bytes'),
        'case_pre_window': pre,
        'case_inbound_edges': {k: v[:24] for k, v in inbound_edges.items()},
        'function_start_candidates': fstarts[:10],
        'five_coverage': ev['five_target_coverage'],
        'positive': pos,
        'negative': ev['negative_controls'],
    }
    print(json.dumps(digest, indent=2, ensure_ascii=False))
    print('DONE evidence.json written')


if __name__ == '__main__':
    main()
