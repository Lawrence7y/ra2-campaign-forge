import hashlib
import os
import re
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

TSV = '/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
PEFILE = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
OUT = '/home/t628/projects/ra2-campaign-forge/_r301i/cardA/result.txt'
EXPECTED_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECTED_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
IMAGE_BASE = 0x400000
T_TARGETS = (0x7d1059, 0x7d33d5)
FAKE_ENTRIES = (0x7d105a, 0x7d33d6)
TRACK_CALL_TARGETS = (0x7c9430, 0x7c9442, 0x7c946e, 0x7d1059, 0x7d33d5, 0x7d105a, 0x7d33d6)
TOKEN_VALUES = (0xb782c4, 0xb782c8, 0xb782c5, 0xb782c9)
TOKEN_RE = re.compile(r'0x(b782c4|b782c8|b782c5|b782c9)\b')
WRITE_FIRST_OPS = {
    'mov', 'add', 'sub', 'and', 'or', 'xor', 'inc', 'dec', 'neg', 'not',
    'shl', 'shr', 'sar', 'rol', 'ror', 'adc', 'sbb', 'imul', 'xchg', 'pop', 'lea'
}

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

def classify(mnem, operands, tok):
    parts = operands.split(',')
    idx = None
    for i, part in enumerate(parts):
        if '0x' + tok in part:
            idx = i
            break
    if idx is None:
        return 'unknown'
    if idx == 0 and mnem in WRITE_FIRST_OPS:
        return 'write (destination operand of ' + mnem + ')'
    if idx == 0:
        return 'read (first source operand of ' + mnem + ')'
    return 'read (source operand ' + str(idx) + ' of ' + mnem + ')'

def compute_e8_target(addr, byte_hex):
    if not (byte_hex.startswith('e8') and len(byte_hex) >= 10):
        return None
    rel = int.from_bytes(bytes.fromhex(byte_hex[2:10]), 'little', signed=True)
    return (addr + 5 + rel) & 0xffffffff

def section_for_va(pe, va):
    rva = va - IMAGE_BASE
    assert rva >= 0
    for s in pe.sections:
        start = s.VirtualAddress
        raw_end = start + s.SizeOfRawData
        if start <= rva < raw_end:
            delta = rva - start
            assert delta + 48 <= s.SizeOfRawData, '48-byte window crosses raw section end'
            return s, s.PointerToRawData + delta, delta
    raise AssertionError('VA not inside a raw-backed PE section: ' + hex(va))

def main():
    tsv_hash = sha256_file(TSV)
    pe_hash = sha256_file(PEFILE)
    assert tsv_hash == EXPECTED_TSV, 'TSV hash mismatch'
    assert pe_hash == EXPECTED_PE, 'PE hash mismatch'
    pe_size = os.path.getsize(PEFILE)
    pe = pefile.PE(PEFILE)
    assert pe.OPTIONAL_HEADER.ImageBase == IMAGE_BASE

    out = open(OUT, 'w', encoding='utf-8', newline='\n')
    out.write('R301I_CARD_A_EVIDENCE\n')
    out.write('REQUESTED_TURNS 80\n')
    out.write('ACTUAL_TURNS harness authoritative count not exposed to this script\n')
    out.write('TSV_SHA256 ' + tsv_hash + '\n')
    out.write('PE_SHA256 ' + pe_hash + '\n')
    out.write('IMAGE_BASE 0x%x\n' % IMAGE_BASE)
    out.write('PE_SIZE %d\n' % pe_size)
    out.write('SECTION_COUNT %d\n' % len(pe.sections))
    for s in pe.sections:
        out.write('SECTION %s VA 0x%x RVA 0x%x FILEOFF 0x%x RAWSIZE 0x%x\n' % (
            s.Name.rstrip(b'\x00').decode('latin1'),
            IMAGE_BASE + s.VirtualAddress,
            s.VirtualAddress,
            s.PointerToRawData,
            s.SizeOfRawData
        ))

    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = False
    pe_windows = {}
    for va in T_TARGETS:
        s, off, delta = section_for_va(pe, va)
        with open(PEFILE, 'rb') as f:
            f.seek(off)
            window = f.read(48)
        assert len(window) == 48
        assert off + 48 <= pe_size
        pe_windows[va] = window.hex()
        out.write('PE_WINDOW VA 0x%x SECTION %s FILEOFF 0x%x DELTA 0x%x BYTES %s\n' % (
            va, s.Name.rstrip(b'\x00').decode('latin1'), off, delta, window.hex()
        ))
        for insn in md.disasm(window, va):
            out.write('PE_DECODE 0x%x %s %s %s\n' % (
                insn.address, insn.bytes.hex(), insn.mnemonic, insn.op_str
            ))

    census = {}
    for t in TOKEN_VALUES:
        census['%x' % t] = []
    edges = {}
    for t in TRACK_CALL_TARGETS:
        edges[t] = []
    target_rows = {}
    cand_a = []
    cand_b = []
    last_ret = {t: None for t in T_TARGETS}
    total_rows = 0

    with open(TSV, 'r', encoding='latin1') as f:
        for line_no, line in enumerate(f, 1):
            total_rows += 1
            parts = line.rstrip('\n').split('\t')
            if len(parts) < 4:
                continue
            try:
                addr = int(parts[0], 16)
            except ValueError:
                continue
            bhex = parts[1]
            mnem = parts[2]
            ops = parts[3]
            row = (line_no, addr, bhex, mnem, ops)

            for tok in TOKEN_RE.findall(ops):
                census[tok].append(row)

            if mnem == 'call':
                target = compute_e8_target(addr, bhex)
                if target in edges:
                    edges[target].append(row)

            if mnem == 'ret' or mnem.startswith('ret '):
                for t in T_TARGETS:
                    if addr < t:
                        last_ret[t] = addr

            for t in T_TARGETS:
                if addr == t:
                    target_rows[t] = row

            if 0x7d0e00 <= addr <= 0x7d1080:
                cand_a.append(row)
            if 0x7d3200 <= addr <= 0x7d3400:
                cand_b.append(row)

    out.write('TSV_ROWS %d\n' % total_rows)
    assert total_rows == 1392706, 'TSV row count mismatch'

    out.write('CENSUS_SECTION\n')
    for t in TOKEN_VALUES:
        key = '%x' % t
        hits = census[key]
        out.write('TOKEN 0x%s COUNT %d ADDRESSES %s\n' % (
            key, len(hits), ' '.join('0x%x' % r[1] for r in hits)
        ))
        for r in hits:
            cls = classify(r[3], r[4], key)
            out.write('TOKEN_HIT 0x%s LINE %d ADDR 0x%x BYTES %s MNEM %s OPS %s CLASS %s\n' % (
                key, r[0], r[1], r[2], r[3], r[4], cls
            ))

    out.write('E8_INEDGE_SECTION\n')
    for t in TRACK_CALL_TARGETS:
        hits = edges[t]
        out.write('E8_TARGET 0x%x COUNT %d ADDRESSES %s\n' % (
            t, len(hits), ' '.join('0x%x' % r[1] for r in hits)
        ))
        for r in hits:
            out.write('E8_EDGE 0x%x LINE %d ADDR 0x%x BYTES %s OPS %s\n' % (
                t, r[0], r[1], r[2], r[4]
            ))

    def first_ret_after(cand, t):
        for r in cand:
            if r[1] >= t and (r[3] == 'ret' or r[3].startswith('ret ')):
                return r[1]
        raise AssertionError('no ret after target ' + hex(t))

    def print_rows(tag, rows):
        out.write('%s_ROWS %d\n' % (tag, len(rows)))
        out.write('%s_BYTES %d\n' % (tag, sum(len(r[2]) // 2 for r in rows)))
        out.write('%s_ADDR_RANGE 0x%x..0x%x\n' % (tag, rows[0][1], rows[-1][1]))
        for r in rows:
            out.write('%s_ROW LINE %d ADDR 0x%x BYTES %s MNEM %s OPS %s\n' % (
                tag, r[0], r[1], r[2], r[3], r[4]
            ))

    def print_token_hits(tag, rows):
        counts = {}
        for t in TOKEN_VALUES:
            counts['%x' % t] = 0
        for r in rows:
            for tok in TOKEN_RE.findall(r[4]):
                counts[tok] += 1
                cls = classify(r[3], r[4], tok)
                out.write('%s_TOKEN_HIT 0x%s LINE %d ADDR 0x%x BYTES %s MNEM %s OPS %s CLASS %s\n' % (
                    tag, tok, r[0], r[1], r[2], r[3], r[4], cls
                ))
        for t in TOKEN_VALUES:
            key = '%x' % t
            out.write('%s_TOKEN_COUNT 0x%s %d\n' % (tag, key, counts[key]))
        writes = 0
        for r in rows:
            for tok in TOKEN_RE.findall(r[4]):
                if classify(r[3], r[4], tok).startswith('write'):
                    writes += 1
        out.write('%s_WRITE_BACK_COUNT %d\n' % (tag, writes))

    def print_e8_in_body(tag, rows):
        counts = {0x7c9430: 0, 0x7c9442: 0, 0x7c946e: 0}
        all_direct = 0
        for r in rows:
            if r[3] != 'call':
                continue
            target = compute_e8_target(r[1], r[2])
            if target is None:
                continue
            all_direct += 1
            marker = 'NO'
            if target in counts:
                counts[target] += 1
                marker = 'YES'
            out.write('%s_E8 LINE %d ADDR 0x%x BYTES %s RAW_TARGET 0x%x ALLOCATION_CHAIN %s\n' % (
                tag, r[0], r[1], r[2], target, marker
            ))
        out.write('%s_E8_TOTAL %d\n' % (tag, all_direct))
        out.write('%s_E8_TO_0x7c9430 %d\n' % (tag, counts[0x7c9430]))
        out.write('%s_E8_TO_0x7c9442 %d\n' % (tag, counts[0x7c9442]))
        out.write('%s_E8_TO_0x7c946e %d\n' % (tag, counts[0x7c946e]))

    specs = [
        ('A', T_TARGETS[0], 0x7d1030, cand_a),
        ('B', T_TARGETS[1], 0x7d32b0, cand_b),
    ]
    for label, target, win_start, cand in specs:
        end = first_ret_after(cand, target)
        prior = last_ret[target]
        assert prior is not None, 'missing prior ret for ' + hex(target)
        win_rows = [r for r in cand if win_start <= r[1] <= end]
        body_rows = [r for r in cand if prior < r[1] <= end]
        out.write('MANDATED_WINDOW_%s TARGET 0x%x START 0x%x FIRST_RET 0x%x PRIOR_RET 0x%x\n' % (
            label, target, win_start, end, prior
        ))
        print_rows('MANDATED_WINDOW_' + label, win_rows)
        print_token_hits('MANDATED_WINDOW_' + label, win_rows)
        print_e8_in_body('MANDATED_WINDOW_' + label, win_rows)
        out.write('STRICT_BODY_%s PROLOGUE 0x%x FIRST_RET 0x%x PRIOR_RET 0x%x\n' % (
            label, body_rows[0][1], end, prior
        ))
        print_rows('STRICT_BODY_' + label, body_rows)
        print_token_hits('STRICT_BODY_' + label, body_rows)
        print_e8_in_body('STRICT_BODY_' + label, body_rows)

    for t in T_TARGETS:
        row = target_rows[t]
        assert row[2] == '833dc482b70000', 'target TSV bytes mismatch'
        assert pe_windows[t].startswith(row[2]), 'PE window prefix mismatch'
        out.write('TARGET_DECODE_OK 0x%x BYTES %s MNEM %s OPS %s\n' % (
            t, row[2], row[3], row[4]
        ))

    for addr in (0x7c9430, 0x7d1059, 0x7d33d5):
        hit = any(r[1] == addr for r in census['b782c4'])
        assert hit, 'positive control missing at ' + hex(addr)
        out.write('POSITIVE_CONTROL 0x%x PRESENT\n' % addr)
    for key in ('b782c5', 'b782c9'):
        assert len(census[key]) == 0, 'fake token hit ' + key
        out.write('NEGATIVE_TOKEN_CONTROL 0x%s ZERO\n' % key)
    for t in (0x7d1059, 0x7d33d5):
        assert len(edges[t]) == 0
        out.write('EDGE_CONTROL_REAL 0x%x COUNT 0\n' % t)
    for t in FAKE_ENTRIES:
        assert len(edges[t]) == 0
        out.write('EDGE_CONTROL_FAKE 0x%x COUNT 0\n' % t)
    out.write('E8_CONTEXT_0x7c9430 %d\n' % len(edges[0x7c9430]))
    out.write('E8_CONTEXT_0x7c9442 %d\n' % len(edges[0x7c9442]))
    out.write('E8_CONTEXT_0x7c946e %d\n' % len(edges[0x7c946e]))
    out.write('VERDICT_INPUT_READY\n')
    out.close()

    with open(OUT, 'rb') as f:
        data = f.read()
    assert b'\r' not in data, 'CR byte found'
    assert b'\x60' not in data, 'backtick found'
    print('result.txt bytes', len(data), 'CR', data.count(b'\r'), 'backticks', data.count(b'\x60'))
    print('wrote', OUT)

if __name__ == '__main__':
    main()
