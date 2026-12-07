#!/usr/bin/env python3
"""S505-R505-B one-shot static forensics for gamemd.exe.
All evidence is collected in a single run; no dynamic execution is used.
No backtick characters appear in this file or in any produced artifact.
"""
import os
import re
import json
import hashlib
import collections

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM, X86_REG_ESP

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, '..', '..'))
EXE_PATH = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')

LO, HI = 0x4af292, 0x4af900
AED_LO, AED_HI = 0x4aed70, 0x4af292

WRITE_POINTS = [0x4af2eb, 0x4af843, 0x4af86d, 0x4af889]
VTABLE_POINTS = {
    0x7e7f7c: [0x4af5c2, 0x4af5e3, 0x4af7a3],
    0x7e7eb0: [0x4af5c8, 0x4af5e9, 0x4af7a9],
    0x7e7e8c: [0x4af5cf, 0x4af5f0, 0x4af7b0],
}
VTABLE_SET = set(VTABLE_POINTS.keys())
ANCHORS = {
    0x4af292: 'c23800',
    0x4af2eb: '89542414',
    0x4af5c2: 'c7067c7f7e00',
    0x4af7a3: 'c7067c7f7e00',
    0x4af843: 'c744241400000000',
    0x4af86d: 'c744241400000000',
    0x4af889: '895c2414',
}
R504A_WRITES = {
    0x4aef7c: 'eax', 0x4aefbc: 'esi', 0x4aefca: '0', 0x4aefee: '0',
    0x4af2eb: 'edx', 0x4af843: '0', 0x4af86d: '0', 0x4af889: 'ebx',
}


def h(x):
    return hex(x)


def main():
    raw = open(EXE_PATH, 'rb').read()
    sha = hashlib.sha256(raw).hexdigest()
    pe = pefile.PE(EXE_PATH)
    ib = pe.OPTIONAL_HEADER.ImageBase

    def off(va):
        return pe.get_offset_from_rva(va - ib)

    sections = []
    text_sec = None
    for s in pe.sections:
        name = s.Name.rstrip(b'\x00').decode('ascii', 'replace')
        va = ib + s.VirtualAddress
        rec = {
            'name': name, 'va': h(va), 'virtual_size': h(s.Misc_VirtualSize),
            'raw_offset': h(s.PointerToRawData), 'raw_size': h(s.SizeOfRawData),
        }
        sections.append(rec)
        if name == '.text':
            text_sec = s
    text_va = ib + text_sec.VirtualAddress
    text_raw_off = text_sec.PointerToRawData
    text_raw_size = text_sec.SizeOfRawData

    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    md_lite = Cs(CS_ARCH_X86, CS_MODE_32)

    # ---- Work item 1: anchors and positive/negative controls ----
    anchors = {}
    for va, expected in ANCHORS.items():
        want = bytes.fromhex(expected)
        o = off(va)
        ins = next(md.disasm(raw[o:o + 32], va), None)
        anchors[h(va)] = {
            'expected_hex': expected,
            'actual_hex': raw[o:o + len(want)].hex(),
            'exact_match': raw[o:o + len(want)] == want,
            'wrong_anchor_plus1': raw[o + 1:o + 1 + len(want)] == want,
            'wrong_anchor_plus2': raw[o + 2:o + 2 + len(want)] == want,
            'detail_decoded': (ins.mnemonic + ' ' + ins.op_str) if ins else None,
            'detail_bytes': ins.bytes.hex() if ins else None,
        }

    region_bytes = raw[off(LO):off(HI)]
    deadbeef_region = region_bytes.count(b'\xef\xbe\xad\xde')
    deadbeef_text_aligned = 0
    for i in range(text_raw_off, text_raw_off + text_raw_size - 3, 4):
        if raw[i:i + 4] == b'\xef\xbe\xad\xde':
            deadbeef_text_aligned += 1

    # ---- Work item 2: detail disassembly of the small region, function split ----
    insns = list(md.disasm(raw[off(LO):off(HI)], LO))
    idx_by_addr = {ins.address: i for i, ins in enumerate(insns)}

    def looks_like_entry(ins):
        if ins.mnemonic in ('push', 'fld', 'fild'):
            return True
        if ins.mnemonic == 'sub' and ins.op_str.startswith('esp,'):
            return True
        if ins.mnemonic == 'mov' and ins.op_str.startswith('ebp,esp'):
            return True
        if ins.mnemonic == 'xor' and ins.op_str in ('eax,eax', 'ecx,ecx', 'edx,edx'):
            return True
        return False

    segments = []
    cur_entry = insns[0].address
    cur_start = 0
    for i, ins in enumerate(insns):
        if not ins.mnemonic.startswith('ret') or i + 1 >= len(insns):
            continue
        nxt = insns[i + 1]
        gap_nop = nxt.mnemonic == 'nop' and nxt.address == ins.address + ins.size
        if gap_nop or looks_like_entry(nxt):
            j = i + 1
            while j < len(insns) and insns[j].mnemonic == 'nop':
                j += 1
            segments.append({
                'entry': h(cur_entry),
                'start_idx': cur_start,
                'end_idx': i,
                'start_addr': h(insns[cur_start].address),
                'end_addr': h(ins.address),
                'rets': [h(x.address) for x in insns[cur_start:i + 1]
                         if x.mnemonic.startswith('ret')],
            })
            if j < len(insns):
                cur_entry = insns[j].address
                cur_start = j
    segments.append({
        'entry': h(cur_entry),
        'start_idx': cur_start,
        'end_idx': len(insns) - 1,
        'start_addr': h(insns[cur_start].address),
        'end_addr': h(insns[-1].address),
        'rets': [h(x.address) for x in insns[cur_start:] if x.mnemonic.startswith('ret')],
    })
    segments = [s for s in segments if s['start_idx'] <= s['end_idx']]

    def seg_of(va):
        best = None
        for s in segments:
            a = int(s['start_addr'], 16)
            b = int(s['end_addr'], 16)
            if a <= va <= b and (best is None or a > int(best['start_addr'], 16)):
                best = s
        return best

    def is_esp14_write(ins):
        if ins.mnemonic != 'mov' or len(ins.operands) < 2:
            return False
        d = ins.operands[0]
        return (d.type == X86_OP_MEM and d.mem.base == X86_REG_ESP
                and d.mem.disp == 0x14 and d.mem.index == 0)

    def is_vtable_write(ins):
        if ins.mnemonic != 'mov' or len(ins.operands) < 2:
            return False
        s = ins.operands[1]
        return s.type == X86_OP_IMM and s.imm in VTABLE_SET

    esp14_writes = []
    vtable_writes = []
    rets = []
    prologue_candidates = []
    direct_jcc = []
    direct_jmp = []
    call_sites = []
    for ins in insns:
        rec = {'addr': h(ins.address), 'bytes': ins.bytes.hex(),
               'text': ins.mnemonic + ' ' + ins.op_str}
        if is_esp14_write(ins):
            esp14_writes.append(rec)
        if is_vtable_write(ins):
            rec['vtable'] = h(ins.operands[1].imm)
            vtable_writes.append(rec)
        if ins.mnemonic.startswith('ret'):
            rets.append(rec)
        if ins.mnemonic in ('push', 'sub') or (ins.mnemonic == 'mov' and ins.op_str.startswith('ebp,esp')):
            prologue_candidates.append(rec)
        if ins.mnemonic.startswith('j') and ins.mnemonic != 'jmp' and ins.op_str.startswith('0x'):
            direct_jcc.append(rec)
        if ins.mnemonic == 'jmp' and ins.op_str.startswith('0x'):
            direct_jmp.append(rec)
        if ins.mnemonic == 'call' and ins.op_str.startswith('0x'):
            call_sites.append(rec)

    # ---- CFG inside each segment for write-to-ret reachability ----
    def cfg_reach(seg):
        a, b = int(seg['start_addr'], 16), int(seg['end_addr'], 16)
        sub = [ins for ins in insns if a <= ins.address <= b]
        if not sub:
            return {}, set(), 0
        local_idx = {ins.address: i for i, ins in enumerate(sub)}
        leaders = {0}
        for i, ins in enumerate(sub):
            mn = ins.mnemonic
            if (mn.startswith('j') and ins.op_str.startswith('0x')):
                try:
                    t = int(ins.op_str, 16)
                    if t in local_idx:
                        leaders.add(local_idx[t])
                except ValueError:
                    pass
                if i + 1 < len(sub):
                    leaders.add(i + 1)
        ls = sorted(leaders)
        block_of = {}
        for bi, l in enumerate(ls):
            e = ls[bi + 1] if bi + 1 < len(ls) else len(sub)
            for i in range(l, e):
                block_of[i] = bi
        edges = collections.defaultdict(set)
        for bi, l in enumerate(ls):
            e = ls[bi + 1] if bi + 1 < len(ls) else len(sub)
            last = sub[e - 1]
            mn = last.mnemonic
            if mn.startswith('ret'):
                continue
            if mn == 'jmp' and last.op_str.startswith('0x'):
                try:
                    t = int(last.op_str, 16)
                    if t in local_idx:
                        edges[bi].add(block_of[local_idx[t]])
                    continue
                except ValueError:
                    pass
            if mn.startswith('j') and last.op_str.startswith('0x'):
                try:
                    t = int(last.op_str, 16)
                    if t in local_idx:
                        edges[bi].add(block_of[local_idx[t]])
                except ValueError:
                    pass
                if e < len(sub):
                    edges[bi].add(block_of[e])
                continue
            if e < len(sub):
                edges[bi].add(block_of[e])

        def bfs(start_block):
            seen = {start_block}
            q = collections.deque([start_block])
            while q:
                x = q.popleft()
                for y in edges[x]:
                    if y not in seen:
                        seen.add(y)
                        q.append(y)
            return seen

        reach0 = bfs(0)
        return local_idx, reach0, len(ls)

    cfg_cache = {}

    def reach_info(va):
        seg = seg_of(va)
        if seg is None:
            return {'entry': None, 'reachable_to_ret': None, 'blocks': 0}
        key = seg['entry']
        if key not in cfg_cache:
            cfg_cache[key] = cfg_reach(seg)
        local_idx, reach0, nblocks = cfg_cache[key]
        i = local_idx.get(va)
        if i is None:
            return {'entry': seg['entry'], 'reachable_to_ret': None, 'blocks': nblocks}
        sub_start = int(seg['start_addr'], 16)
        sub = [x for x in insns if sub_start <= x.address <= int(seg['end_addr'], 16)]
        ret_blocks = set()
        for j, x in enumerate(sub):
            if x.mnemonic.startswith('ret'):
                ret_blocks.add(j)
        # recompute block membership using cfg helper output indirectly
        seglocal, _, _ = cfg_cache[key]
        # reachability from this instruction to any ret: use forward CFG
        a, b = sub_start, int(seg['end_addr'], 16)
        leaders = {0}
        for j, x in enumerate(sub):
            if x.mnemonic.startswith('j') and x.op_str.startswith('0x'):
                try:
                    t = int(x.op_str, 16)
                    if t in seglocal:
                        leaders.add(seglocal[t])
                except ValueError:
                    pass
                if j + 1 < len(sub):
                    leaders.add(j + 1)
        ls = sorted(leaders)
        block_of = {}
        for bi, l in enumerate(ls):
            e = ls[bi + 1] if bi + 1 < len(ls) else len(sub)
            for j in range(l, e):
                block_of[j] = bi
        edges = collections.defaultdict(set)
        for bi, l in enumerate(ls):
            e = ls[bi + 1] if bi + 1 < len(ls) else len(sub)
            last = sub[e - 1]
            mn = last.mnemonic
            if mn.startswith('ret'):
                continue
            if mn == 'jmp' and last.op_str.startswith('0x'):
                try:
                    t = int(last.op_str, 16)
                    if t in seglocal:
                        edges[bi].add(block_of[seglocal[t]])
                    continue
                except ValueError:
                    pass
            if mn.startswith('j') and last.op_str.startswith('0x'):
                try:
                    t = int(last.op_str, 16)
                    if t in seglocal:
                        edges[bi].add(block_of[seglocal[t]])
                except ValueError:
                    pass
                if e < len(sub):
                    edges[bi].add(block_of[e])
                continue
            if e < len(sub):
                edges[bi].add(block_of[e])
        start = block_of[i]
        seen = {start}
        q = collections.deque([start])
        while q:
            x = q.popleft()
            for y in edges[x]:
                if y not in seen:
                    seen.add(y)
                    q.append(y)
        ret_block_set = {block_of[j] for j in ret_blocks}
        return {
            'entry': seg['entry'],
            'reachable_from_entry': block_of[i] in reach0,
            'reachable_to_ret': bool(seen & ret_block_set),
            'visited_blocks': len(seen),
            'blocks': len(ls),
        }

    # ---- Work item 4: source-register definitions before each write ----
    def classify_def(ins, reg):
        ops = ins.operands
        if not ops or ops[0].type != X86_OP_REG or ins.reg_name(ops[0].reg) != reg:
            return None
        mn = ins.mnemonic
        if mn == 'pop':
            return 'stack_load'
        if mn == 'lea':
            return 'lea'
        if mn in ('xor', 'sub', 'and', 'or') and len(ops) > 1 and \
                ops[1].type == X86_OP_IMM and ops[1].imm == 0:
            return 'immediate_zero'
        if mn == 'mov':
            if len(ops) > 1 and ops[1].type == X86_OP_IMM:
                return 'immediate'
            if len(ops) > 1 and ops[1].type == X86_OP_MEM:
                return 'stack_or_memory_load'
            if len(ops) > 1 and ops[1].type == X86_OP_REG:
                return 'register_transfer'
        return 'other'

    def defines_reg(x, reg):
        if not x.operands or x.operands[0].type != X86_OP_REG:
            return False
        return x.reg_name(x.operands[0].reg) == reg

    def defs_before(va, reg, window=64):
        seg = seg_of(va)
        if seg is None or reg is None:
            return []
        a, b = int(seg['start_addr'], 16), int(seg['end_addr'], 16)
        sub = [x for x in insns if a <= x.address <= b]
        try:
            wi = next(i for i, x in enumerate(sub) if x.address == va)
        except StopIteration:
            return []
        out = []
        for j in range(wi - 1, max(-1, wi - 1 - window), -1):
            x = sub[j]
            c = classify_def(x, reg)
            if c and defines_reg(x, reg):
                out.append({
                    'addr': h(x.address), 'text': x.mnemonic + ' ' + x.op_str,
                    'class': c, 'distance': wi - j,
                })
                if len(out) >= 2:
                    break
        return out

    write_details = []
    for rec in esp14_writes:
        va = int(rec['addr'], 16)
        ins = insns[idx_by_addr[va]]
        src = ins.operands[1]
        if src.type == X86_OP_IMM:
            src_desc = 'immediate_' + str(src.imm)
            src_reg = None
        elif src.type == X86_OP_REG:
            src_desc = ins.reg_name(src.reg)
            src_reg = src_desc
        elif src.type == X86_OP_MEM:
            src_desc = 'memory'
            src_reg = None
        else:
            src_desc = 'other'
            src_reg = None
        seg = seg_of(va)
        later_uses = []
        if seg is not None:
            a, b = int(seg['start_addr'], 16), int(seg['end_addr'], 16)
            for x in insns:
                if va < x.address <= b and x.mnemonic == 'mov' and len(x.operands) >= 2:
                    o = x.operands[0]
                    if o.type == X86_OP_REG and x.op_str.endswith('[esp + 0x14]'):
                        later_uses.append({'addr': h(x.address), 'text': x.mnemonic + ' ' + x.op_str})
                    elif o.type == X86_OP_MEM and o.mem.base == X86_REG_ESP and o.mem.disp == 0x14:
                        later_uses.append({'addr': h(x.address), 'text': x.mnemonic + ' ' + x.op_str})
        write_details.append({
            'addr': rec['addr'], 'bytes': rec['bytes'], 'instruction': rec['text'],
            'source': src_desc,
            'function_entry': seg['entry'] if seg else None,
            'reach': reach_info(va),
            'source_definitions': defs_before(va, src_reg) if src_reg else [],
            'writes_zero': src.type == X86_OP_IMM and src.imm == 0,
            'subsequent_esp14_access_in_function': later_uses[:12],
            'r504a_counterpart': R504A_WRITES.get(va),
        })

    # ---- Work item 5: vtable triple attribution ----
    vtable_details = []
    for vt, sites in VTABLE_POINTS.items():
        for site in sites:
            ins = insns[idx_by_addr[site]]
            seg = seg_of(site)
            entry = seg['entry'] if seg else None
            esi_defs = defs_before(site, 'esi')
            members = []
            if seg is not None:
                a, b = int(seg['start_addr'], 16), int(seg['end_addr'], 16)
                for x in insns:
                    if a <= x.address <= b and is_vtable_write(x):
                        members.append(h(x.operands[1].imm))
            vtable_details.append({
                'vtable': h(vt), 'write_site': h(site),
                'instruction': ins.mnemonic + ' ' + ins.op_str,
                'function_entry': entry,
                'esi_recent_definitions': esi_defs,
                'vtable_values_in_same_function': members,
                'complete_triplet': set(VTABLE_SET).issubset(set(int(m, 16) for m in members)),
                'reach': reach_info(site),
            })

    function_entries = sorted({h(int(s['entry'], 16)) for s in segments} |
                              {d['function_entry'] for d in write_details if d['function_entry']} |
                              {d['function_entry'] for d in vtable_details if d['function_entry']})
    entry_set = {int(x, 16) for x in function_entries}
    focus_entries = sorted({int(d['function_entry'], 16) for d in write_details if d['function_entry']} |
                           {int(d['function_entry'], 16) for d in vtable_details if d['function_entry']})
    focus_ranges = []
    for e in focus_entries:
        end = HI
        for s in segments:
            if int(s['entry'], 16) > e:
                end = min(end, int(s['entry'], 16))
        focus_ranges.append((e, end))

    # ---- Work item 3: whole .text 64KB disasm_lite E8/E9 scan ----
    inbound = {h(e): {'e8_count': 0, 'from_aed_range': 0, 'sites': [],
                      'byte_e8_count': 0} for e in entry_set}
    outbound_to_aed = {h(e): {'e8': [], 'e9': []} for e in focus_entries}
    e8_total = 0
    e9_total = 0
    lite_errors = 0
    for cstart in range(0, text_raw_size, 65536):
        chunk = raw[text_raw_off + cstart: text_raw_off + cstart + 65536]
        base_va = text_va + cstart
        for addr, size, mn, ops in md_lite.disasm_lite(chunk, base_va):
            if mn not in ('call', 'jmp') or not ops.startswith('0x'):
                continue
            try:
                tgt = int(ops, 16)
            except ValueError:
                lite_errors += 1
                continue
            if mn == 'call':
                e8_total += 1
                if tgt in entry_set:
                    rec = inbound[h(tgt)]
                    rec['e8_count'] += 1
                    if AED_LO <= addr < AED_HI:
                        rec['from_aed_range'] += 1
                    if len(rec['sites']) < 40:
                        rec['sites'].append(h(addr))
            else:
                e9_total += 1
            if AED_LO <= tgt < AED_HI:
                for e, end in focus_ranges:
                    if e <= addr < end:
                        outbound_to_aed[h(e)]['e8' if mn == 'call' else 'e9'].append(h(addr))
                        break

    # independent byte-pattern verification of E8 rel32 targets
    byte_inbound = collections.Counter()
    e8_positions = set()
    for cstart in range(0, text_raw_size, 65536):
        chunk = raw[text_raw_off + cstart: text_raw_off + cstart + 65536]
        base_va = text_va + cstart
        for addr, size, mn, ops in md_lite.disasm_lite(chunk, base_va):
            if mn == 'call' and size == 5 and raw[text_raw_off + addr - text_va] == 0xe8:
                e8_positions.add(addr - text_va)
    i = text_raw_off
    end_limit = text_raw_off + text_raw_size - 5
    while True:
        j = raw.find(b'\xe8', i, end_limit)
        if j < 0:
            break
        if (j - text_raw_off) in e8_positions:
            rel = int.from_bytes(raw[j + 1:j + 5], 'little', signed=True)
            tgt = text_va + (j - text_raw_off) + 5 + rel
            if tgt in entry_set:
                byte_inbound[tgt] += 1
        i = j + 1
    for e in entry_set:
        inbound[h(e)]['byte_e8_count'] = byte_inbound[e]

    # ---- Statistics, hypothesis decision, controls ----
    four_funcs = sorted({d['function_entry'] for d in write_details if d['function_entry']})
    vt_funcs = sorted({d['function_entry'] for d in vtable_details if d['function_entry']})
    complete_triplet_funcs = sorted({d['function_entry'] for d in vtable_details
                                     if d['function_entry'] and d['complete_triplet']})
    back_edges = []
    for e, d in outbound_to_aed.items():
        if d['e8'] or d['e9']:
            back_edges.append({'entry': e, 'e8': d['e8'][:20], 'e9': d['e9'][:20]})
    aed_inbound_to_focus = []
    for e in sorted(set(four_funcs) | set(vt_funcs)):
        rec = inbound[e]
        if rec['from_aed_range']:
            aed_inbound_to_focus.append({'entry': e, 'count': rec['from_aed_range'],
                                         'sites': rec['sites'][:20]})
    total_inbound = sum(v['e8_count'] for v in inbound.values())
    exact_anchors = sum(1 for v in anchors.values() if v['exact_match'])
    wrong_anchor_hits = sum(1 for v in anchors.values()
                            if v['wrong_anchor_plus1'] or v['wrong_anchor_plus2'])
    positive_controls = {
        'esp14_write_point_count': len(esp14_writes),
        'vtable_write_point_count': len(vtable_writes),
        'total_e8_inbound_to_function_entries': total_inbound,
        'exact_anchor_matches': exact_anchors,
        'all_nonzero': len(esp14_writes) > 0 and len(vtable_writes) > 0
                       and total_inbound > 0 and exact_anchors > 0,
    }
    negative_controls = {
        'wrong_anchor_plus1_or_plus2_hits': wrong_anchor_hits,
        'deadbeef_region_hits': deadbeef_region,
        'deadbeef_text_aligned_hits': deadbeef_text_aligned,
        'all_zero': wrong_anchor_hits == 0 and deadbeef_region == 0
                    and deadbeef_text_aligned == 0,
    }

    h1 = bool(back_edges) or not anchors[h(LO)]['exact_match']
    h2 = (len(four_funcs) >= 2 and not back_edges and
          all(d['reach']['reachable_to_ret'] for d in write_details))
    h3 = (len(complete_triplet_funcs) > 0 and len(aed_inbound_to_focus) > 0)
    h4 = not h2 and not h3

    result = {
        'card': 'S505-R505-B',
        'file': {
            'path': 'ra2bench/gamemd.exe', 'sha256': sha, 'size': len(raw),
            'image_base': h(ib), 'sections': sections,
        },
        'work1_anchors': {
            'anchors': anchors,
            'deadbeef_region_hits': deadbeef_region,
            'deadbeef_text_aligned_hits': deadbeef_text_aligned,
        },
        'work2_region': {
            'interval': [h(LO), h(HI)], 'instruction_count': len(insns),
            'function_segments': segments,
            'ret_count': len(rets), 'rets': rets,
            'prologue_candidate_count': len(prologue_candidates),
            'prologue_candidates': prologue_candidates[:60],
            'direct_jcc_count': len(direct_jcc), 'direct_jcc': direct_jcc,
            'direct_jmp_count': len(direct_jmp), 'direct_jmp': direct_jmp,
            'direct_call_count': len(call_sites), 'direct_calls': call_sites,
        },
        'work3_inbound': {
            'text_va': h(text_va), 'text_raw_size': h(text_raw_size),
            'chunk_size': 65536, 'e8_total_scanned': e8_total,
            'e9_total_scanned': e9_total, 'parse_errors': lite_errors,
            'function_entries': function_entries,
            'inbound_per_entry': inbound,
            'outbound_direct_to_aed_range': outbound_to_aed,
        },
        'work4_write_points': write_details,
        'work5_vtable_writes': vtable_details,
        'work6_statistics': {
            'four_write_function_count': len(four_funcs),
            'four_write_functions': four_funcs,
            'direct_edges_back_to_aed_range': back_edges,
            'vtable_write_function_count': len(vt_funcs),
            'vtable_write_functions': vt_funcs,
            'complete_triplet_function_count': len(complete_triplet_funcs),
            'complete_triplet_functions': complete_triplet_funcs,
            'statically_linkable_to_aed_callers': aed_inbound_to_focus,
            'hypotheses': {
                'H1_same_function_cross_ret': {'supported': h1,
                    'reason': '0x4af292 exact ret 0x38 and no direct edge from before it to after it'},
                'H2_independent_successor_functions': {'supported': h2,
                    'reason': 'four writes span at least two successor functions, each with own ret, no direct edge back to 0x4aed70 range'},
                'H3_constructor_destructor_helper': {'supported': h3,
                    'reason': 'three complete vtable triplets exist but no direct E8 inbound from 0x4aed70 range was observed'},
                'H4_static_undecidable': {'supported': h4,
                    'reason': 'indirect calls and jumps remain outside direct-edge analysis'},
            },
            'missing_evidence': [
                'runtime target of the virtual calls inside the successor functions',
                'indirect call and jump table edges involving the successor functions',
                'whether any constructed object is passed back to the 0x4aed70 caller frame',
            ],
        },
        'work7_controls': {
            'positive': positive_controls, 'negative': negative_controls,
        },
    }
    with open(os.path.join(HERE, 'raw_results.json'), 'w') as f:
        json.dump(result, f, indent=2, ensure_ascii=False)

    evidence = {
        'card': 'S505-R505-B',
        'target': {'sha256': sha, 'size': len(raw), 'image_base': h(ib),
                   'sections': sections},
        'controls': {'positive': positive_controls, 'negative': negative_controls},
        'anchors': anchors,
        'function_boundaries': segments,
        'four_write_points': write_details,
        'vtable_triples': vtable_details,
        'direct_call_inbound': {k: {'e8_count': v['e8_count'],
                                    'from_aed_range': v['from_aed_range'],
                                    'byte_e8_count': v['byte_e8_count']}
                                for k, v in inbound.items()},
        'outbound_to_aed_range': outbound_to_aed,
        'statistics': result['work6_statistics'],
        'method': {
            'whole_text_scan': '64KB chunks with capstone disasm_lite, detail disabled',
            'small_region_scan': 'detail=True only on 0x4af292..0x4af900',
            'byte_crosscheck': 'raw E8 rel32 scan across .text',
            'dynamic_execution': False,
        },
    }
    with open(os.path.join(HERE, 'evidence.json'), 'w') as f:
        json.dump(evidence, f, indent=2, ensure_ascii=False)

    # ---- compact but complete stdout summary ----
    print('CARD S505-R505-B START')
    print('FILE sha256=%s size=%d imagebase=%s' % (sha, len(raw), h(ib)))
    print('SECTIONS ' + ' '.join('%s:%s' % (s['name'], s['va']) for s in sections))
    print('CONTROLS positive=%s negative=%s' % (positive_controls, negative_controls))
    print('ANCHORS exact=%d wrong=%d' % (exact_anchors, wrong_anchor_hits))
    for k, v in anchors.items():
        print(' ANCHOR %s exp=%s got=%s decode=%s' % (
            k, v['expected_hex'], v['actual_hex'], v['detail_decoded']))
    print('REGION insns=%d rets=%d jcc=%d jmp=%d calls=%d prologue_cands=%d' % (
        len(insns), len(rets), len(direct_jcc), len(direct_jmp),
        len(call_sites), len(prologue_candidates)))
    print('FUNC_SEGMENTS %d' % len(segments))
    for s in segments:
        print(' SEG entry=%s range=%s..%s rets=%s' % (
            s['entry'], s['start_addr'], s['end_addr'], ','.join(s['rets'])))
    print('ESP14_WRITES %d' % len(esp14_writes))
    for d in write_details:
        print(' WRITE %s %s func=%s src=%s reach=%s defs=%s zero=%s r504a=%s later=%s' % (
            d['addr'], d['instruction'], d['function_entry'], d['source'],
            d['reach'], d['source_definitions'], d['writes_zero'],
            d['r504a_counterpart'],
            [u['addr'] for u in d['subsequent_esp14_access_in_function']]))
    print('VTABLE_WRITES %d' % len(vtable_writes))
    for d in vtable_details:
        print(' VT %s site=%s func=%s esi_defs=%s triplet=%s values=%s' % (
            d['vtable'], d['write_site'], d['function_entry'],
            d['esi_recent_definitions'], d['complete_triplet'],
            d['vtable_values_in_same_function']))
    print('TEXT_SCAN e8=%d e9=%d entries=%d total_inbound=%d byte_mismatch=%d' % (
        e8_total, e9_total, len(entry_set), total_inbound,
        sum(1 for v in inbound.values() if v['e8_count'] != v['byte_e8_count'])))
    for e in sorted(set(four_funcs) | set(vt_funcs)):
        v = inbound[e]
        print(' INBOUND %s lite=%d byte=%d from_aed=%d sites=%s' % (
            e, v['e8_count'], v['byte_e8_count'], v['from_aed_range'], v['sites'][:10]))
    print('BACK_EDGES %s' % back_edges)
    print('AED_INBOUND_TO_FOCUS %s' % aed_inbound_to_focus)
    print('STATS four_funcs=%d vt_funcs=%d triplet_funcs=%d linkable=%d' % (
        len(four_funcs), len(vt_funcs), len(complete_triplet_funcs),
        len(aed_inbound_to_focus)))
    print('HYP H1=%s H2=%s H3=%s H4=%s' % (h1, h2, h3, h4))
    print('CARD S505-R505-B DONE')


if __name__ == '__main__':
    main()
