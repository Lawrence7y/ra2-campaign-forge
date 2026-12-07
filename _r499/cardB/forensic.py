#!/usr/bin/env python3
"""S499-R499-B one-shot static forensic probe.

Writes evidence.json and prints a complete summary in one run.
No gamemd.exe execution, no dynamic injection. Detail disassembly is limited
to two narrow ranges; whole .text uses 64KB disasm_lite chunks.
"""
import datetime
import hashlib
import json
import os
import re
import struct

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_REG

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
OUTDIR = os.path.join(ROOT, '_r499', 'cardB')
os.makedirs(OUTDIR, exist_ok=True)

FUNC_LO = 0x4d18ed
JMP_VA = 0x4d19bd
RET_VA = 0x4d2331
TABLE_VA = 0x4d2334
IDX_VA = 0x4d2348
FILL_VA = 0x4d2332
WRITE_VA = 0x4d255c
EXPECTED_TARGETS = [0x4d1c4a, 0x4d19c4, 0x4d2208, 0x4d1ad9, 0x4d2311]
EXPECTED_IDX = bytes([0x00, 0x04, 0x04, 0x04, 0x04])
PAT = bytes.fromhex('ff248d34234d00')
WATCH = [FUNC_LO, 0x4d18bc, JMP_VA, WRITE_VA, RET_VA, 0xdeadbeef]
CHUNK = 65536


def rd(pe, va, n):
    d = pe.get_data(va - pe.OPTIONAL_HEADER.ImageBase, n)
    return bytes(d) if d is not None and len(d) >= n else None


def hx(x):
    return hex(x) if isinstance(x, int) else x


def is_hex_imm(s):
    return bool(re.fullmatch(r'0x[0-9a-fA-F]+', s.strip()))


def decode_detail(data, start, limit):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    out = []
    try:
        for insn in md.disasm(data, start):
            rec = {
                'va': insn.address,
                'size': insn.size,
                'bytes': insn.bytes.hex(),
                'mnemonic': insn.mnemonic,
                'op_str': insn.op_str,
                'imm': None,
                'reg': None,
                'mem': None,
            }
            for op in insn.operands:
                if op.type == X86_OP_IMM:
                    rec['imm'] = op.imm
                elif op.type == X86_OP_REG:
                    rec['reg'] = insn.reg_name(op.reg)
                elif hasattr(op, 'mem'):
                    m = op.mem
                    rec['mem'] = {
                        'base': insn.reg_name(m.base) if m.base else None,
                        'index': insn.reg_name(m.index) if m.index else None,
                        'scale': m.scale,
                        'disp': m.disp,
                    }
            out.append(rec)
            if len(out) >= limit:
                break
    except Exception as ex:
        return out, type(ex).__name__ + ':' + str(ex)
    return out, ''


def main():
    ev = {'run': {
        'script': os.path.join(OUTDIR, 'forensic.py'),
        'utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'role': 'S499-R499-B executor hy4',
        'note': 'single-run evidence + self-tests; no dynamic execution',
    }}
    with open(EXE, 'rb') as f:
        raw = f.read()
    ev['file'] = {
        'path': EXE,
        'sha256': hashlib.sha256(raw).hexdigest(),
        'size': len(raw),
    }
    pe = pefile.PE(data=raw, fast_load=False)
    ib = pe.OPTIONAL_HEADER.ImageBase
    ev['pe'] = {
        'image_base': hx(ib),
        'address_of_entry_point': hx(ib + pe.OPTIONAL_HEADER.AddressOfEntryPoint),
        'section_alignment': pe.OPTIONAL_HEADER.SectionAlignment,
        'sections': [{
            'name': s.Name.rstrip(b'\x00').decode('latin1'),
            'va': hx(ib + s.VirtualAddress),
            'virtual_size': s.Misc_VirtualSize,
            'raw_ptr': s.PointerToRawData,
            'raw_size': s.SizeOfRawData,
        } for s in pe.sections],
    }

    text_sec = next((s for s in pe.sections if s.Name.rstrip(b'\x00') == b'.text'), None)
    if text_sec is None:
        raise RuntimeError('no .text section')
    tva = ib + text_sec.VirtualAddress
    tdata = raw[text_sec.PointerToRawData:text_sec.PointerToRawData + text_sec.SizeOfRawData]
    ev['text_section'] = {'va': hx(tva), 'size': len(tdata), 'chunk_size': CHUNK}

    # --- Work item 1: byte anchors ---
    a7 = rd(pe, JMP_VA, 7)
    a1 = rd(pe, JMP_VA + 1, 7)
    a2 = rd(pe, JMP_VA + 2, 7)
    ret10 = rd(pe, RET_VA, 10)
    fill2 = rd(pe, FILL_VA, 2)
    tbl20 = rd(pe, TABLE_VA, 20)
    idx5 = rd(pe, IDX_VA, 5)
    post20 = rd(pe, RET_VA + 1, 20)
    dws = list(struct.unpack('<5I', tbl20)) if tbl20 else []
    ev['anchors'] = {
        'jmp_indirect': {
            'va': hx(JMP_VA), 'expected': PAT.hex(),
            'actual': a7.hex() if a7 else None, 'match': a7 == PAT,
            'plus1_va': hx(JMP_VA + 1), 'plus1_actual': a1.hex() if a1 else None,
            'plus1_match': a1 == PAT,
            'plus2_va': hx(JMP_VA + 2), 'plus2_actual': a2.hex() if a2 else None,
            'plus2_match': a2 == PAT,
        },
        'ret': {
            'va': hx(RET_VA), 'bytes10': ret10.hex() if ret10 else None,
            'first_byte': ret10[0] if ret10 else None,
            'is_c3': bool(ret10 and ret10[0] == 0xc3),
        },
        'post_ret_fill': {
            'va': hx(FILL_VA), 'bytes2': fill2.hex() if fill2 else None,
            'is_8bff': fill2 == bytes([0x8b, 0xff]),
            'next20': post20.hex() if post20 else None,
        },
        'jump_table': {
            'va': hx(TABLE_VA), 'bytes': tbl20.hex() if tbl20 else None,
            'dwords': [hx(x) for x in dws],
            'expected': [hx(x) for x in EXPECTED_TARGETS],
            'match_expected': dws == EXPECTED_TARGETS,
            'distinct': len(set(dws)), 'nonzero': sum(1 for x in dws if x != 0),
        },
        'index_table': {
            'va': hx(IDX_VA), 'bytes': idx5.hex() if idx5 else None,
            'values': list(idx5) if idx5 else None,
            'expected': EXPECTED_IDX.hex(),
            'match_expected': idx5 == EXPECTED_IDX,
        },
        'deadbeef_in_jump_table': sum(1 for x in dws if x == 0xdeadbeef),
        'deadbeef_raw_dword_in_table': (tbl20 or b'').count(struct.pack('<I', 0xdeadbeef)),
    }

    # --- Work item 2: linear detail decode of the whole candidate function ---
    span = RET_VA - FUNC_LO + 1
    code = rd(pe, FUNC_LO, span)
    ev['linear_decode'] = {
        'range': [hx(FUNC_LO), hx(RET_VA)],
        'bytes': len(code) if code else 0,
        'limit': 4000,
    }
    rets = []
    jmps = []
    jccs = []
    e8s = []
    insns = []
    stop_reason = ''
    if code:
        insns, stop_reason = decode_detail(code, FUNC_LO, 4000)
        for r in insns:
            if r['mnemonic'].startswith('ret'):
                rets.append(r)
            elif r['mnemonic'] == 'jmp' or r['mnemonic'].startswith('loop'):
                if r['imm'] is not None:
                    jmps.append(r)
            elif r['mnemonic'].startswith('j'):
                if r['imm'] is not None:
                    jccs.append(r)
            if r['mnemonic'] == 'call' and r['imm'] is not None:
                e8s.append(r)
    ev['linear_decode'].update({
        'decoded': len(insns),
        'stop_reason': stop_reason,
        'ret_count': len(rets),
        'ret_addresses': [hx(r['va']) for r in rets],
        'first_ret': hx(rets[0]['va']) if rets else None,
        'first_ret_is_tail': bool(rets and rets[0]['va'] == RET_VA),
        'jmp_direct_count': len(jmps),
        'jcc_direct_count': len(jccs),
        'e8_direct_count': len(e8s),
        'e8_targets': [hx(r['imm']) for r in e8s],
        'e8_targets_in_range': [hx(r['imm']) for r in e8s if FUNC_LO <= r['imm'] <= RET_VA],
        'e8_targets_out_of_range': [hx(r['imm']) for r in e8s if not (FUNC_LO <= r['imm'] <= RET_VA)],
        'all_branches': [
            {'va': hx(r['va']), 'mnemonic': r['mnemonic'], 'target': hx(r['imm']), 'in_range': FUNC_LO <= r['imm'] <= RET_VA}
            for r in (jmps + jccs)
        ],
        'direct_branches_in_range_count': sum(1 for r in (jmps + jccs) if FUNC_LO <= r['imm'] <= RET_VA),
        'direct_branches_out_of_range_count': sum(1 for r in (jmps + jccs) if not (FUNC_LO <= r['imm'] <= RET_VA)),
        'branch_targets_distinct_in_range': len({r['imm'] for r in (jmps + jccs) if FUNC_LO <= r['imm'] <= RET_VA}),
    })

    # --- Work item 4: whole .text 64KB lite scan plus raw E8 scan ---
    md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
    md_lite.detail = False
    lite_insn_count = 0
    boundary_alert = []
    lite_call_in = {hx(x): 0 for x in WATCH}
    lite_call_sources = {hx(x): [] for x in WATCH}
    lite_jmp_sources = {hx(x): [] for x in WATCH}
    lite_jcc_sources = {hx(x): [] for x in WATCH}
    jump_landing_sources = {hx(x): [] for x in WATCH}
    landing_pre64 = {hx(x): 0 for x in WATCH}
    watchset = set(WATCH)
    for off in range(0, len(tdata), CHUNK):
        chunk_end = tva + off + CHUNK
        stream = md_lite.disasm_lite(tdata[off:off + CHUNK], tva + off)
        prev = None
        for idx, (a, sz, m, o) in enumerate(stream):
            if prev is not None:
                pa, psz, pm, po = prev
                if pa + psz != a:
                    boundary_alert.append({'from': hx(pa), 'to': hx(a), 'gap': a - (pa + psz)})
            prev = (a, sz, m, o)
            if a + sz > chunk_end:
                boundary_alert.append({'va': hx(a), 'size': sz, 'chunk_end': hx(chunk_end)})
                continue
            lite_insn_count += 1
            direct = is_hex_imm(o)
            tt = int(o, 16) if direct else None
            if tt is not None and m.startswith('j') and FUNC_LO - 64 <= tt <= FUNC_LO - 1:
                landing_pre64[hx(FUNC_LO)] += 1
            if tt is not None and m.startswith('j') and FUNC_LO <= tt <= RET_VA and hx(tt) in landing_pre64:
                landing_pre64[hx(tt)] += 1
            if m == 'call' and tt in watchset:
                lite_call_in[hx(tt)] += 1
                if len(lite_call_sources[hx(tt)]) < 8:
                    lite_call_sources[hx(tt)].append(hx(a))
            if (m == 'jmp' or m.startswith('loop')) and tt in watchset:
                if len(lite_jmp_sources[hx(tt)]) < 8:
                    lite_jmp_sources[hx(tt)].append(hx(a))
                if len(jump_landing_sources[hx(tt)]) < 8:
                    jump_landing_sources[hx(tt)].append(hx(a))
            elif m.startswith('j') and tt in watchset:
                if len(lite_jcc_sources[hx(tt)]) < 8:
                    lite_jcc_sources[hx(tt)].append(hx(a))
                if len(jump_landing_sources[hx(tt)]) < 8:
                    jump_landing_sources[hx(tt)].append(hx(a))

    raw_e8_in = {hx(x): 0 for x in WATCH}
    raw_e8_sources = {hx(x): [] for x in WATCH}
    for i in range(len(tdata) - 4):
        if tdata[i] == 0xE8:
            disp = int.from_bytes(tdata[i + 1:i + 5], 'little', signed=True)
            tt = tva + i + 5 + disp
            if tt in watchset:
                raw_e8_in[hx(tt)] += 1
                if len(raw_e8_sources[hx(tt)]) < 8:
                    raw_e8_sources[hx(tt)].append(hx(tva + i))
    ev['inbound'] = {
        'method': '64KB disasm_lite stream + raw E8 byte scan; detail used only on narrow ranges',
        'lite_insn_count': lite_insn_count,
        'lite_chunk_boundary_anomalies': len(boundary_alert),
        'lite_chunk_boundary_sample': boundary_alert[:8],
        'e8_call': {
            'lite_count': lite_call_in,
            'raw_count': raw_e8_in,
            'lite_sources_first8': lite_call_sources,
            'raw_sources_first8': raw_e8_sources,
        },
        'jmp_landing_sources_first8': lite_jmp_sources,
        'jcc_landing_sources_first8': lite_jcc_sources,
        'jcc_or_jmp_landing_sources_first8': jump_landing_sources,
        'landing_counts_in_function_range': landing_pre64,
        'note': 'disasm_lite op_str can omit SIB disp32 in indirect jmp; raw E8 scan is authoritative for direct call inbound counts.',
    }

    # --- Work item 3: jump table targets and index semantics ---
    all_targets_in = all(FUNC_LO <= x <= RET_VA for x in dws)
    table_rec = {
        'five_targets': [hx(x) for x in dws],
        'five_targets_match_expected': dws == EXPECTED_TARGETS,
        'all_in_function_range': all_targets_in,
        'in_range_count': sum(1 for x in dws if FUNC_LO <= x <= RET_VA),
        'out_of_range_count': sum(1 for x in dws if not (FUNC_LO <= x <= RET_VA)),
        'index_bytes_match': idx5 == EXPECTED_IDX,
        'index_values': list(idx5) if idx5 else None,
    }
    cmp_sub_insns = []
    if insns:
        for i, r in enumerate(insns):
            if r['mnemonic'] in ('cmp', 'sub') and r['imm'] is not None:
                if r['imm'] in (6, 0x1e):
                    cmp_sub_insns.append({
                        'va': hx(r['va']), 'mnemonic': r['mnemonic'],
                        'op_str': r['op_str'], 'imm': hx(r['imm']),
                        'index_in_decode': i,
                    })
            if r['va'] == JMP_VA:
                table_rec['dispatch_insn'] = {
                    'va': hx(r['va']), 'bytes': r['bytes'],
                    'mnemonic': r['mnemonic'], 'op_str': r['op_str'], 'mem': r['mem'],
                }
                table_rec['dispatch_decode_index'] = i
    table_rec['eax_minus6_cmp_1e_observations'] = cmp_sub_insns[:16]
    table_rec['eax_minus6_cmp_1e_count'] = len(cmp_sub_insns)
    table_rec['index_semantics'] = (
        'five index bytes 00 04 04 04 04 select dword offsets 0,16,16,16,16 into '
        'the 0x4d2334 table; cmp/sub immediates 6 and 0x1e were searched in the '
        'linear decode and are reported verbatim rather than assumed.'
    )
    ev['jump_table_semantics'] = table_rec

    # --- Work item 5: 0x4d255c sequential decode and neighborhood ---
    wcode = rd(pe, WRITE_VA, 64)
    wdec, wstop = decode_detail(wcode, WRITE_VA, 64) if wcode else ([], 'no_bytes')
    wrecords = []
    for r in wdec:
        if r['mem'] and r['mem'].get('disp') is not None:
            wrecords.append({
                'va': hx(r['va']), 'mnemonic': r['mnemonic'], 'op_str': r['op_str'],
                'disp': r['mem']['disp'], 'imm': hx(r['imm']) if r['imm'] is not None else None,
            })
    disp_sites = {}
    for d in (0, 4, 8, 0xc):
        hits = [r for r in wrecords if r['disp'] == d and r['imm'] is not None]
        disp_sites['0x%x' % d] = hits[:4]
    back = rd(pe, WRITE_VA - 512, 512 + 64)
    pre_insns, pre_stop = decode_detail(back, WRITE_VA - 512, 1000) if back else ([], 'no_bytes')
    prologue_candidates = []
    for i, r in enumerate(pre_insns):
        if r['va'] >= WRITE_VA:
            break
        if r['mnemonic'] in ('push', 'sub') and r['va'] <= WRITE_VA:
            if r['mnemonic'] == 'push' or (r['mnemonic'] == 'sub' and r['mem'] is None):
                prologue_candidates.append({
                    'va': hx(r['va']), 'distance': WRITE_VA - r['va'],
                    'mnemonic': r['mnemonic'], 'op_str': r['op_str'],
                })
    prologue_triples = []
    for i in range(len(pre_insns) - 2):
        a, b, c = pre_insns[i:i + 3]
        if all(x['mnemonic'] == 'push' for x in (a, b, c)) and c['va'] < WRITE_VA:
            prologue_triples.append([hx(x['va']) for x in (a, b, c)])
    rets_before = [hx(r['va']) for r in pre_insns if r['mnemonic'].startswith('ret') and r['va'] < WRITE_VA]
    after = rd(pe, WRITE_VA + 64, 2048)
    after_insns, after_stop = decode_detail(after, WRITE_VA + 64, 1000) if after else ([], 'no_bytes')
    rets_after = [hx(r['va']) for r in after_insns if r['mnemonic'].startswith('ret')]
    ev['neighbor_write_site'] = {
        'va': hx(WRITE_VA),
        'decoded_64_bytes': [
            {'va': hx(r['va']), 'bytes': r['bytes'], 'mnemonic': r['mnemonic'], 'op_str': r['op_str']}
            for r in wdec
        ],
        'decode_stop': wstop,
        'disp_constant_sites': disp_sites,
        'preceding_512_byte_decode': {
            'count': len(pre_insns), 'stop': pre_stop,
            'push_or_sub_candidates_last12': prologue_candidates[-12:],
            'push_push_push_triples': prologue_triples[-6:],
            'rets_before': rets_before[-8:],
        },
        'following_2048_byte_decode': {
            'count': len(after_insns), 'stop': after_stop,
            'rets_after': rets_after[:8],
        },
    }

    # --- Work item 6: positive and negative controls ---
    pos = {
        'ret_c3': bool(ret10 and ret10[0] == 0xc3),
        'five_targets_all_in_range': all_targets_in,
        'index_bytes_match': idx5 == EXPECTED_IDX,
        'jmp_indirect_anchor_match': a7 == PAT,
        'jump_table_match_expected': dws == EXPECTED_TARGETS,
        'detail_decode_reached_ret': bool(rets and rets[0]['va'] == RET_VA),
    }
    neg = {
        'anchor_plus1_match': a1 == PAT,
        'anchor_plus2_match': a2 == PAT,
        'deadbeef_e8_lite': lite_call_in['0xdeadbeef'],
        'deadbeef_e8_raw': raw_e8_in['0xdeadbeef'],
        'deadbeef_jump_table_dword': ev['anchors']['deadbeef_in_jump_table'],
        'deadbeef_raw_dword_in_table': ev['anchors']['deadbeef_raw_dword_in_table'],
    }
    ev['controls'] = {'positive': pos, 'negative_expect_zero': neg}

    # --- Hypothesis adjudication from measured values only ---
    first_ret = rets[0]['va'] if rets else None
    h1 = (
        a7 == PAT and dws == EXPECTED_TARGETS and all_targets_in
        and first_ret == RET_VA and len(rets) == 1
        and bool(fill2 == bytes([0x8b, 0xff]))
    )
    direct_write_edges = (
        lite_call_in[hx(WRITE_VA)] or raw_e8_in[hx(WRITE_VA)]
        or len(lite_jmp_sources[hx(WRITE_VA)]) or len(lite_jcc_sources[hx(WRITE_VA)])
    )
    # A call from inside the candidate function into 0x4d255c would be a direct
    # E8 whose source VA lies in the decoded candidate range.
    e8_to_write_from_host = [
        hx(r['va']) for r in e8s if r['imm'] == WRITE_VA and FUNC_LO <= r['va'] <= RET_VA
    ]
    if h1 and not direct_write_edges and not e8_to_write_from_host:
        verdict = 'H1 单宿主函数获得本机静态支持'
    elif len(rets) > 1 or not all_targets_in or e8_to_write_from_host:
        verdict = 'H2 多宿主函数获得支持'
    else:
        verdict = 'H3 静态不可判定'
    ev['hypotheses'] = {
        'H1': {
            'claim': '三个 case 属于以 0x4d18ed 为入口、0x4d2331 为 ret 的单一宿主函数',
            'supported': h1,
            'evidence': {
                'single_ret_in_linear_decode': len(rets) == 1,
                'first_ret': hx(first_ret) if first_ret is not None else None,
                'five_targets_all_in_range': all_targets_in,
                'post_ret_fill_8bff': fill2 == bytes([0x8b, 0xff]),
                'ret_followed_by_table_data': bool(post20 and post20[:8].hex() == '8bff4a1c4d00c419'),
            },
        },
        'H2': {
            'claim': '三 case 分属多宿主或仅共享尾块，0x4d255c 与宿主有直接控制流边',
            'supported': bool(len(rets) > 1 or e8_to_write_from_host or direct_write_edges),
            'evidence': {
                'ret_count_in_linear_decode': len(rets),
                'direct_edges_from_host_to_write_site': e8_to_write_from_host,
                'direct_inbound_to_write_site_anywhere': {
                    'lite_e8': lite_call_in[hx(WRITE_VA)],
                    'raw_e8': raw_e8_in[hx(WRITE_VA)],
                    'jmp': len(lite_jmp_sources[hx(WRITE_VA)]),
                    'jcc': len(lite_jcc_sources[hx(WRITE_VA)]),
                },
            },
        },
        'H3': {
            'claim': '线性扫描失步或表目标越界，无法唯一归属',
            'supported': bool(stop_reason or not all_targets_in),
            'evidence': {'linear_stop_reason': stop_reason, 'out_of_range_targets': sum(1 for x in dws if not (FUNC_LO <= x <= RET_VA))},
        },
        'verdict': verdict,
        'missing': [
            '本机静态边界只能证明线性连续性与分支落点，无法替代调试器/Ghidra 的真实函数帧恢复',
            '0x4d255c 最近 prologue 仅给出字节模式候选，未证明其绝对函数入口',
            '间接 jmp 表的运行时索引来源及其与 0x4d255c 安装器的调用上下文仍需动态证据',
        ],
    }

    with open(os.path.join(OUTDIR, 'evidence.json'), 'w', encoding='utf-8') as f:
        json.dump(ev, f, indent=2, ensure_ascii=False)
        f.write('\n')

    # --- Complete one-shot summary on stdout ---
    d = {
        'file': ev['file'], 'image_base': ev['pe']['image_base'],
        'sections': ev['pe']['sections'], 'text': ev['text_section'],
        'anchors': ev['anchors'],
        'linear_decode_summary': {k: v for k, v in ev['linear_decode'].items() if k != 'all_branches'},
        'all_branches': ev['linear_decode']['all_branches'],
        'jump_table_semantics': ev['jump_table_semantics'],
        'inbound': ev['inbound'],
        'neighbor_write_site': ev['neighbor_write_site'],
        'controls': ev['controls'], 'hypotheses': ev['hypotheses'],
        'evidence_path': os.path.join(OUTDIR, 'evidence.json'),
    }
    print(json.dumps(d, indent=2, ensure_ascii=False))
    print('DONE one-shot evidence.json written')


if __name__ == '__main__':
    main()
