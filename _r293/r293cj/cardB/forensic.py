#!/usr/bin/env python3
# R293CJ Card B: single-run, read-only static forensics.
# Q2: compare slot2 bodies at 0x5d8590 / 0x5d8730 and enumerate writes of
# 0x7eed20 / 0x7eed40 to globals 0xabfda0 / 0xabfda8.
# Discipline: capstone detail=True only on small windows; full .text scan uses
# disasm_lite(detail=False) / linear byte patterns. No process execution.
import hashlib
import json
import os
import re
import struct
import sys
import time
from collections import deque

import capstone
import pefile
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

BIN = 'ra2bench/gamemd.exe'
SYM = 'out/reverse/symbols.json'
OUT = '_r293/r293cj/cardB'
EVID = os.path.join(OUT, 'EVIDENCE_R293CJ_B.md')
SUMM = os.path.join(OUT, 'summary.json')

ENTRIES = [0x5D8590, 0x5D8730]
LABELS = ['A_base_0x5d8590', 'B_dyn_0x5d8730']
WINDOW = 0x200          # detail=True window; <= 64 KiB red line
GLOBALS = (0xABFDA0, 0xABFDA8)
GPTRS = (0x7EED20, 0x7EED40)
FAKE_GLOBAL = 0xABFDFC
FAKE_VPTR = 0x7EEE78
BRANCH_MNEMONICS = {
    'call', 'jmp', 'je', 'jne', 'jz', 'jnz', 'ja', 'jae', 'jb', 'jbe',
    'jg', 'jge', 'jl', 'jle', 'jc', 'jnc', 'jo', 'jno', 'js', 'jns',
    'jp', 'jnp', 'jpe', 'jpo', 'loop', 'loope', 'loopne', 'jecxz',
}
NORM_WINDOW = 0x200  # label direct branch targets relative to function entry


def hx(v):
    return '0x%x' % v


def main():
    t0 = time.time()
    os.makedirs(OUT, exist_ok=True)
    lines = []

    def emit(s=''):
        lines.append(str(s))

    raw = open(BIN, 'rb').read()
    sym_raw = open(SYM, 'rb').read()
    exe_sha = hashlib.sha256(raw).hexdigest()
    sym_sha = hashlib.sha256(sym_raw).hexdigest()
    sym = json.loads(sym_raw.decode('utf-8', errors='replace'))
    pe = pefile.PE(BIN, fast_load=False)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    sections = list(pe.sections)
    text = next(s for s in sections if s.Name.rstrip(b'\0') == b'.text')
    text_start = image_base + text.VirtualAddress
    text_size = min(text.Misc_VirtualSize, text.SizeOfRawData)
    text_blob = raw[text.PointerToRawData:text.PointerToRawData + text_size]
    rdata = next(s for s in sections if s.Name.rstrip(b'\0') == b'.rdata')

    def va_off(va):
        rva = va - image_base
        for s in sections:
            if s.VirtualAddress <= rva < s.VirtualAddress + s.Misc_VirtualSize:
                return s.PointerToRawData + rva - s.VirtualAddress
        return None

    def read_va(va, n):
        off = va_off(va)
        if off is None:
            return b''
        return raw[off:off + n]

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    md.skipdata = False
    md_lite = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md_lite.detail = False
    md_lite.skipdata = True

    emit('R293CJ CARD B — SINGLE-RUN STATIC FORENSICS')
    emit('binary=%s sha256=%s size=%d' % (BIN, exe_sha, len(raw)))
    emit('symbols=%s sha256=%s' % (SYM, sym_sha))
    emit('image_base=%s .text VA=%s size=%d raw_off=%s; .rdata VA=%s' % (
        hx(image_base), hx(text_start), text_size, hx(text.PointerToRawData),
        hx(image_base + rdata.VirtualAddress)))
    emit('capstone=%s pefile=%s; detail=True only on %d-byte windows; full .text via disasm_lite/byte scan' % (
        capstone.__version__, pefile.__version__, WINDOW))
    emit('')

    # ---------------- B1: raw bytes, decode through first ret, normalized diff ----------------
    emit('=== B1: SLOT2 BODIES RAW BYTES + INSTRUCTION DIFF ===')
    bodies = []
    for label, entry in zip(LABELS, ENTRIES):
        chunk = read_va(entry, WINDOW)
        off = va_off(entry)
        emit('%s entry=%s file_off=%s window_bytes=%d first16=%s' % (
            label, hx(entry), hx(off), len(chunk), chunk[:16].hex(' ')))
        insns = []
        for insn in md.disasm(chunk, entry):
            insns.append(insn)
            if insn.mnemonic.startswith('ret'):
                break
        if not insns or not insns[-1].mnemonic.startswith('ret'):
            emit('  WARNING: no ret found within %s; no extrapolation' % hx(WINDOW))
            ret_insn = None
        else:
            ret_insn = insns[-1]
        bodies.append(dict(label=label, entry=entry, chunk=chunk, insns=insns, ret=ret_insn))
        emit('  decoded %d instructions, span %s..%s (%d bytes), ret=%s opcode=%s text=%s' % (
            len(insns), hx(entry), hx(insns[-1].address + insns[-1].size) if insns else hx(entry),
            sum(i.size for i in insns),
            hx(ret_insn.address) if ret_insn else 'none',
            ret_insn.bytes.hex() if ret_insn else 'none',
            (ret_insn.mnemonic + ' ' + ret_insn.op_str).strip() if ret_insn else 'none'))

    def normalize(insn, entry, span):
        ops = insn.op_str
        if insn.mnemonic in BRANCH_MNEMONICS:
            m = re.fullmatch(r'0x([0-9a-fA-F]+)', ops.strip())
            if m:
                t = int(m.group(1), 16)
                if entry <= t < entry + NORM_WINDOW:
                    ops = 'L+%d' % (t - entry)
        return '%s %s' % (insn.mnemonic, ops.strip())

    streams = []
    for b in bodies:
        span = sum(i.size for i in b['insns'])
        streams.append([normalize(i, b['entry'], span) for i in b['insns']])
        emit('%s normalized_stream:' % b['label'])
        for i, s in zip(b['insns'], streams[-1]):
            emit('  %s  %-24s %s' % (hx(i.address), i.bytes.hex(), s))

    raw_equal = bodies[0]['chunk'] == bodies[1]['chunk']
    n_cmp = max(len(streams[0]), len(streams[1]))
    norm_diffs = []
    first_divergence = None
    for i in range(n_cmp):
        a = streams[0][i] if i < len(streams[0]) else '<missing>'
        b = streams[1][i] if i < len(streams[1]) else '<missing>'
        if a != b:
            addr_a = bodies[0]['insns'][i].address if i < len(streams[0]) else None
            addr_b = bodies[1]['insns'][i].address if i < len(streams[1]) else None
            norm_diffs.append(dict(index=i, addr_a=addr_a, addr_b=addr_b, a=a, b=b))
            if first_divergence is None:
                first_divergence = dict(index=i, addr_a=hx(addr_a) if addr_a else None, addr_b=hx(addr_b) if addr_b else None, a=a, b=b)
    bodies_equal = (len(norm_diffs) == 0)
    raw_first_diff = None
    for i, (x, y) in enumerate(zip(bodies[0]['chunk'], bodies[1]['chunk'])):
        if x != y:
            raw_first_diff = dict(offset=i, addr_a=hx(ENTRIES[0] + i), addr_b=hx(ENTRIES[1] + i),
                                  byte_a='0x%02x' % x, byte_b='0x%02x' % y)
            break
    emit('raw_window_equal=%s raw_first_difference=%s' % (
        raw_equal, json.dumps(raw_first_diff, sort_keys=True) if raw_first_diff else 'none'))
    emit('normalized_instruction_count A=%d B=%d differing=%d bodies_equal=%s' % (
        len(streams[0]), len(streams[1]), len(norm_diffs), bodies_equal))
    emit('first_normalized_divergence=%s' % (
        json.dumps(first_divergence, sort_keys=True) if first_divergence else 'none'))
    for d in norm_diffs[:32]:
        emit('  DIFF idx=%d A@%s=%s B@%s=%s' % (
            d['index'], hx(d['addr_a']) if d['addr_a'] else 'n/a', d['a'],
            hx(d['addr_b']) if d['addr_b'] else 'n/a', d['b']))
    if len(norm_diffs) > 32:
        emit('  ... %d more diffs omitted in display (all counted)' % (len(norm_diffs) - 32))
    emit('')

    # ---------------- B2: direct E8 call targets ----------------
    emit('=== B2: DIRECT E8 CALL TARGET SETS ===')
    call_sets = []
    for b in bodies:
        calls = []
        for i in b['insns']:
            if i.mnemonic == 'call' and i.bytes and i.bytes[0] == 0xE8 and i.operands and i.operands[0].type == X86_OP_IMM:
                calls.append(dict(addr=hx(i.address), target=hx(i.operands[0].imm), bytes=i.bytes.hex()))
        call_sets.append(set(c['target'] for c in calls))
        emit('%s calls=%d targets=%s' % (b['label'], len(calls),
                                        ','.join(c['target'] for c in calls) if calls else 'none'))
        for c in calls:
            emit('  CALL %s E8 -> %s bytes=%s' % (c['addr'], c['target'], c['bytes']))
    calls_equal = call_sets[0] == call_sets[1]
    emit('call_target_sets_equal=%s only_A=%s only_B=%s' % (
        calls_equal, sorted(call_sets[0] - call_sets[1]), sorted(call_sets[1] - call_sets[0])))
    emit('')

    # ---------------- B3: [esi+off] displacement sets ----------------
    emit('=== B3: FIELD DISPLACEMENTS [esi+off] ===')
    field_sets = []
    expected = {0x4, 0x8, 0xC, 0xD, 0x10}
    for b in bodies:
        reads, writes, alloff = set(), set(), set()
        for i in b['insns']:
            for idx, op in enumerate(i.operands):
                if op.type == X86_OP_MEM and op.mem.base and i.reg_name(op.mem.base) == 'esi':
                    off = int(op.mem.disp) & 0xFFFFFFFF
                    alloff.add(off)
                    if idx == 0 and i.mnemonic.startswith('mov'):
                        writes.add(off)
                    elif idx > 0:
                        reads.add(off)
                    emit('  %s %s [esi%s0x%x] %s' % (
                        hx(i.address), i.mnemonic, '+' if off < 0x80000000 else '-',
                        off if off < 0x80000000 else (-off & 0xFFFFFFFF), i.op_str))
        field_sets.append(alloff)
        emit('%s offsets_all=%s reads=%s writes=%s expected_present=%s' % (
            b['label'], sorted(hx(x) for x in alloff), sorted(hx(x) for x in reads),
            sorted(hx(x) for x in writes), sorted(hx(x) for x in (alloff & expected))))
    field_offsets_equal = (field_sets[0] == field_sets[1])
    emit('field_offset_sets_equal=%s expected_set=%s A_missing=%s B_missing=%s' % (
        field_offsets_equal, sorted(hx(x) for x in expected),
        sorted(hx(x) for x in (expected - field_sets[0])),
        sorted(hx(x) for x in (expected - field_sets[1]))))
    emit('')

    # ---------------- B4: c7 05 direct writes + mov-imm/store chains ----------------
    emit('=== B4: STATIC WRITE SITES OF VPTRS TO GLOBALS ===')
    direct_hits = []
    fake_direct = []
    for pos in range(len(text_blob) - 9):
        if text_blob[pos] != 0xC7 or text_blob[pos + 1] != 0x05:
            continue
        addr, imm = struct.unpack_from('<II', text_blob, pos + 2)
        va = text_start + pos
        by = text_blob[pos:pos + 10].hex()
        rec = dict(addr=hx(va), encoding='c705', dst=hx(addr), imm=hx(imm), bytes=by)
        if addr in GLOBALS and imm in GPTRS:
            direct_hits.append(rec)
        if addr == FAKE_GLOBAL or imm == FAKE_VPTR:
            fake_direct.append(rec)
    for r in direct_hits:
        emit('DIRECT_C705 %s dst=%s imm=%s bytes=%s' % (r['addr'], r['dst'], r['imm'], r['bytes']))
    emit('direct_c705_hits=%d fake_direct_hits=%d' % (len(direct_hits), len(fake_direct)))
    for r in fake_direct:
        emit('  FAKE %s' % json.dumps(r, sort_keys=True))

    glob_re = re.compile(r'\[(?:ds:)?0x(?:abfda0|abfda8)\]', re.I)
    fake_glob_re = re.compile(r'\[(?:ds:)?0xabfdfc\]', re.I)
    reg_re = re.compile(r'^(?:eax|ebx|ecx|edx|esi|edi|ebp|esp|ax|bx|cx|dx|si|di|bp|sp)$', re.I)

    def parse_mov(ops):
        if ',' not in ops:
            return None
        dst, src = [x.strip().lower() for x in ops.split(',', 1)]
        return dst, src

    def imm_val(s):
        s = s.strip().lower()
        if s.startswith('0x'):
            try:
                return int(s, 16)
            except ValueError:
                return None
        return None

    chain_hits = []
    fake_chain = []
    recent = deque(maxlen=8)
    n_lite = 0
    for a, sz, m, ops in md_lite.disasm_lite(text_blob, text_start):
        n_lite += 1
        dstsrc = parse_mov(ops) if m == 'mov' else None
        if dstsrc:
            dst, src = dstsrc
            target_here = glob_re.search(dst) or fake_glob_re.search(dst)
            if target_here and reg_re.match(src):
                for pa, pm, pops, pcount in recent:
                    p = parse_mov(pops) if pm == 'mov' else None
                    if not p:
                        continue
                    pdst, psrc = p
                    v = imm_val(psrc)
                    if not reg_re.match(pdst) or v is None:
                        continue
                    load_bytes = read_va(pa, 8).hex()
                    store_bytes = read_va(a, 8).hex()
                    rec = dict(load=hx(pa), load_op='mov %s,%s' % (pdst, psrc),
                               load_bytes=load_bytes, store=hx(a), store_op='mov %s,%s' % (dst, src),
                               store_bytes=store_bytes, gap_instructions=n_lite - pcount)
                    if v in GPTRS and glob_re.search(dst):
                        chain_hits.append(rec)
                    if v == FAKE_VPTR and fake_glob_re.search(dst):
                        fake_chain.append(rec)
        recent.append((a, m, ops, n_lite))
    seen = set()
    for r in chain_hits:
        key = (r['load'], r['store'])
        if key in seen:
            continue
        seen.add(key)
        emit('CHAIN_MOV %s %s (%s) -> within8 -> %s %s (%s)' % (
            r['load'], r['load_op'], r['load_bytes'], r['store'], r['store_op'], r['store_bytes']))
    emit('lite_instructions=%d chain_pair_hits=%d fake_chain_hits=%d' % (
        n_lite, len(seen), len(fake_chain)))
    for r in fake_chain:
        emit('  FAKE_CHAIN %s' % json.dumps(r, sort_keys=True))
    write_sites = sorted(set(r['addr'] for r in direct_hits) | set(r['store'] for r in chain_hits),
                         key=lambda x: int(x, 16))
    emit('all_write_site_addresses=%s' % ','.join(write_sites))
    emit('')

    # ---------------- B5: positive/negative controls ----------------
    emit('=== B5: CONTROLS ===')
    pos_addr = '0x5D5AF1'
    pos_detected = any(r['addr'].lower() == pos_addr.lower() and r['dst'].lower() == '0xabfda0' and r['imm'].lower() == '0x7eed20'
                       for r in direct_hits)
    pos_bytes = read_va(0x5D5AF1, 10).hex()
    emit('positive_control known_write=%s bytes=%s detected_by_B4=%s' % (
        pos_addr, pos_bytes, pos_detected))
    emit('negative_control fake_global=%s fake_vptr=%s direct=%d chain=%d' % (
        hx(FAKE_GLOBAL), hx(FAKE_VPTR), len(fake_direct), len(fake_chain)))
    controls_pass = bool(pos_detected and not fake_direct and not fake_chain)
    emit('controls_pass=%s' % controls_pass)
    emit('')

    # ---------------- B6: symbols + raw .rdata vtable slot2 ----------------
    emit('=== B6: SYMBOLS.JSON VTables AND RAW SLOT2 DWORD ===')
    classes = sym['classes']
    vtable_report = []
    for vt in GPTRS:
        key = '%08X' % vt
        match = [(k, v) for k, v in classes.items()
                 if str(v.get('vtable_va', '')).upper() == key]
        if not match:
            emit('vtable=%s NOT FOUND in symbols.json' % hx(vt))
            continue
        name, obj = match[0]
        vf = obj['vfuncs']
        slot2 = int(vf[2], 16) if len(vf) > 2 else None
        raw_dword = struct.unpack_from('<I', read_va(vt + 8, 4), 0)[0]
        ok = (slot2 is not None and raw_dword == slot2)
        vtable_report.append(dict(vtable=hx(vt), name=name, slot2=hx(slot2) if slot2 else None,
                                  raw_dword=hx(raw_dword), match=ok))
        emit('vtable=%s class=%s vfunc_count=%d slot2=%s raw_rdata_[vt+8]=%s match=%s' % (
            hx(vt), name, len(vf), hx(slot2), hx(raw_dword), ok))
    emit('')

    # ---------------- B7: hashes and final JSON ----------------
    emit('=== B7: HASHES ===')
    emit('sha256.gamemd=%s' % exe_sha)
    emit('sha256.symbols=%s' % sym_sha)

    verdict = 'H1' if (bodies_equal and field_offsets_equal) else 'H2'
    summary = dict(
        Q2='slot2 bodies at 0x5d8590/0x5d8730 and vptr writes to 0xabfda0/0xabfda8',
        verdict=verdict,
        bodies_equal=bodies_equal,
        first_divergence=first_divergence,
        field_offsets_equal=field_offsets_equal,
        write_sites=write_sites,
        controls_pass=controls_pass,
        sha256=dict(gamemd=exe_sha, symbols=sym_sha),
        detail=dict(
            raw_window_equal=raw_equal, raw_first_difference=raw_first_diff,
            normalized_diff_count=len(norm_diffs),
            ret_addresses=[hx(b['ret'].address) if b['ret'] else None for b in bodies],
            ret_opcodes=[b['ret'].bytes.hex() if b['ret'] else None for b in bodies],
            call_sets_equal=calls_equal,
            call_targets=[sorted(call_sets[0]), sorted(call_sets[1])],
            field_offsets=[sorted(hx(x) for x in s) for s in field_sets],
            direct_writes=direct_hits, chain_writes=chain_hits,
            vtable_report=vtable_report,
            positive_control_detected=pos_detected,
            fake_direct_hits=len(fake_direct), fake_chain_hits=len(fake_chain),
            elapsed_sec=round(time.time() - t0, 3),
        ),
    )
    emit('')
    emit('SUMMARY_JSON=' + json.dumps(summary, ensure_ascii=False, sort_keys=True))

    text_out = '\n'.join(lines) + '\n'
    with open(EVID, 'w', encoding='utf-8') as f:
        f.write(text_out)
    with open(SUMM, 'w', encoding='utf-8') as f:
        json.dump(summary, f, ensure_ascii=False, indent=2, sort_keys=True)
        f.write('\n')
    sys.stdout.write(text_out)
    return 0


if __name__ == '__main__':
    sys.exit(main())
