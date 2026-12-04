#!/usr/bin/env python3
# S302 Card B: one streaming pass over insn.tsv + bounded PE seeks.
import hashlib
import os
import re
import struct

BASE = '/home/t628/projects/ra2-campaign-forge'
TSV = BASE + '/_r281_lead/insn.tsv'
PE = BASE + '/ra2bench/gamemd.exe'
OUT = BASE + '/_r302/cardB/result.txt'
EXPECTED_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECTED_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
IMAGE_BASE = 0x400000
REAL = ('0x7e12a8', '0x7e12b0')
FAKE = ('0x7e12a9', '0x7e12b1')
CONTEXT = 12


def classify(mnemonic, operands):
    m = re.match(r'^\s*(\S+)', mnemonic)
    op = operands.strip()
    if m and m.group(1).lower() == 'call' and re.match(
            r'^dword ptr \[0x7e12(?:a8|b0)\]$', op, re.I):
        return 'call_indirect_destination'
    if m and m.group(1).lower() == 'jmp' and re.match(
            r'^dword ptr \[0x7e12(?:a8|b0)\]$', op, re.I):
        return 'indirect_jump_destination'
    # Position 0 is the destination of a writing instruction; later positions are reads.
    if re.match(r'^(mov|add|sub|xor|or|and|inc|dec|shl|shr|lea|cmp|test|movzx|movsx|not|neg|imul|push)\b', op, re.I):
        pass
    # Use the mnemonic-side classification above; operands token is a memory dereference.
    return 'data_read_or_other_reference'


def pe_rva_offset(pe_data, rva):
    e_lfanew = struct.unpack_from('<I', pe_data, 0x3c)[0]
    assert pe_data[e_lfanew:e_lfanew + 4] == b'PE\0\0'
    coff = e_lfanew + 4
    nsec = struct.unpack_from('<H', pe_data, coff + 2)[0]
    opt_size = struct.unpack_from('<H', pe_data, coff + 16)[0]
    opt = coff + 20
    section_align = struct.unpack_from('<I', pe_data, opt + 32)[0]
    assert section_align == 0x1000, section_align
    sec = opt + opt_size
    for i in range(nsec):
        base = sec + 40 * i
        vsize, vaddr, rawsize, rawptr = struct.unpack_from('<IIII', pe_data, base + 8)
        if vaddr <= rva < vaddr + max(vsize, rawsize):
            return rawptr + (rva - vaddr)
    raise ValueError('unmapped RVA ' + hex(rva))


def main():
    tsv_sha = hashlib.sha256()
    nrows = 0
    rows = []                # all rows, kept only for bounded context windows
    hits = []                # (line_no, addr, bytes, mnemonic, operands, tokens, cls)
    fake_hits = {t: [] for t in FAKE}
    ret_lines = []
    exact_operand_re = re.compile(
        r'(?<![0-9a-fA-F])0x7e12(a8|b0|a9|b1)(?![0-9a-fA-F])')

    with open(TSV, 'rb') as f:
        for line_no, raw in enumerate(f, 1):
            nrows = line_no
            tsv_sha.update(raw)
            line = raw.decode('utf-8').rstrip('\n').rstrip('\r')
            rows.append(line)
            parts = line.split('\t')
            if len(parts) < 4:
                continue
            addr, bts, mnem, ops = parts[0], parts[1], parts[2], '\t'.join(parts[3:])
            found = exact_operand_re.findall(ops)
            token_list = []
            for tail in found:
                tok = '0x7e12' + tail
                token_list.append(tok)
                if tok in FAKE:
                    fake_hits[tok].append(line_no)
            if token_list:
                cls = classify(mnem, ops)
                hits.append((line_no, addr, bts, mnem, ops, tuple(token_list), cls))
            if parts[2].lower() == 'ret':
                ret_lines.append(line_no)

    pe_sha = hashlib.sha256()
    with open(PE, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            pe_sha.update(chunk)
    pe_sha_hex = pe_sha.hexdigest()
    tsv_sha_hex = tsv_sha.hexdigest()
    with open(PE, 'rb') as f:
        pe_data = f.read()

    L = []
    add = L.append
    add('S302-CARD-B-RESULT')
    add('Question: census and byte identity of globals 0x7e12a8 and 0x7e12b0.')
    add('H1: each global exactly one decoded read, call dword ptr inside 0x7d10c2, zero writers/others, fake operands zero hits.')
    add('H2: any additional read, writer, reference outside 0x7d10c2, or fake operand hit.')
    add('Corpus: ' + TSV)
    add('PE: ' + PE)
    add('TSV sha256: ' + tsv_sha_hex + ' expected ' + EXPECTED_TSV +
        ' match=' + str(tsv_sha_hex == EXPECTED_TSV))
    add('PE sha256: ' + pe_sha_hex + ' expected ' + EXPECTED_PE +
        ' match=' + str(pe_sha_hex == EXPECTED_PE))
    add('TSV rows: ' + str(nrows) + ' expected 1392706 match=' + str(nrows == 1392706))
    add('ImageBase: ' + hex(IMAGE_BASE))
    add('')
    add('=== REFERENCE CENSUS ===')
    for tok in REAL + FAKE:
        n = sum(1 for h in hits if tok in h[5])
        if tok in FAKE:
            n = len(fake_hits[tok])
        add('token ' + tok + ' decoded_reference_rows=' + str(n))
    add('total_rows_with_real_or_fake_token=' + str(len(hits)))
    add('')
    add('=== ALL HITS WITH CLASSIFICATION ===')
    for ln, addr, bts, mnem, ops, toks, cls in hits:
        add('line=' + str(ln) + ' address=0x' + addr + ' bytes=' + bts +
            ' mnemonic=' + mnem + ' operands=' + ops + ' tokens=' +
            ','.join(toks) + ' classification=' + cls)
    add('')
    add('=== RET-BOUNDED BODY ===')
    # Body boundaries use the nearest decoded ret before and after each hit.
    for ln, addr, bts, mnem, ops, toks, cls in hits:
        before = [x for x in ret_lines if x < ln]
        after = [x for x in ret_lines if x > ln]
        pr = before[-1] if before else None
        nr = after[0] if after else None
        pa = rows[pr - 1].split('\t')[0] if pr else 'NONE'
        na = rows[nr - 1].split('\t')[0] if nr else 'NONE'
        add('address=0x' + addr + ' nearest_preceding_ret_line=' + str(pr) +
            ' ret_addr=0x' + pa + ' nearest_following_ret_line=' + str(nr) +
            ' ret_addr=0x' + na)
    # Derive each hit body from nearest decoded ret lines; a hit belongs to the
    # function beginning at 0x7d10c2 if that address lies between its bounds.
    FUNC_START = 0x7d10c2
    func_lines = []
    for h in hits:
        ln = h[0]
        before = [x for x in ret_lines if x < ln]
        after = [x for x in ret_lines if x > ln]
        pr = before[-1] if before else None
        nr = after[0] if after else None
        body_lo = int(rows[pr - 1].split('\t')[0], 16) if pr else 0
        body_hi = int(rows[nr - 1].split('\t')[0], 16) if nr else 1 << 40
        if body_lo <= FUNC_START <= body_hi:
            func_lines.append(h)
    all_in_func = len(func_lines) == len(hits)
    add('all_hits_in_function_starting_0x7d10c2=' + str(all_in_func))
    add('hits_outside_0x7d10c2_body=' + str(len(hits) - len(func_lines)))
    add('')
    add('=== CONTEXT WINDOWS (12 before, 12 after) ===')
    for ln, addr, bts, mnem, ops, toks, cls in hits:
        add('--- context for address=0x' + addr + ' line=' + str(ln) +
            ' role=' + cls)
        for j in range(max(1, ln - CONTEXT), ln):
            add('  B ' + rows[j - 1])
        add('  H ' + rows[ln - 1])
        for j in range(ln + 1, min(nrows, ln + CONTEXT) + 1):
            add('  A ' + rows[j - 1])
    add('')
    add('=== BOUNDED PE BYTE SEEKS ===')
    for ln, addr, bts, mnem, ops, toks, cls in hits:
        rva = int(addr, 16) - IMAGE_BASE
        off = pe_rva_offset(pe_data, rva)
        eight = pe_data[off:off + 8]
        plus = pe_data[off + 1:off + 9]
        exp = bytes.fromhex(bts) if len(bts) <= 16 else b''
        add('address=0x' + addr + ' file_offset=' + hex(off) +
            ' aligned8=' + eight.hex() + ' plus_one8=' + plus.hex() +
            ' differ=' + str(eight != plus) +
            ' tsv_bytes=' + bts.lower() + ' pe_prefix_matches_tsv=' +
            str(eight.startswith(exp)) +
            ' indirect_encoding_ff15=' + str(eight[:2] == b'\xff\x15') +
            ' indirect_encoding_ff25=' + str(eight[:2] == b'\xff\x25'))
    add('')
    add('=== CONTROLS ===')
    pos = {(h[1], h[4]) for h in hits}
    add('positive_control_0x7d1104_present=' +
        str(any(h[1] == '7d1104' and h[6] == 'call_indirect_destination' for h in hits)))
    add('positive_control_0x7d1120_present=' +
        str(any(h[1] == '7d1120' and h[6] == 'call_indirect_destination' for h in hits)))
    for tok in FAKE:
        add('negative_control_fake_' + tok + '_hits=' + str(len(fake_hits[tok])))
    add('')
    add('=== VERDICT ===')
    verdict = 'H2' if (len(hits) > 2 or any(fake_hits[t] for t in FAKE) or
                       not all_in_func or
                       any(h[6] != 'call_indirect_destination' for h in hits)) else 'H1'
    add('verdict=' + verdict)
    add('reason: decoded reference census, body membership, classification and byte identity above.')
    text = '\n'.join(L) + '\n'
    assert '\r' not in text and chr(96) not in text
    with open(OUT, 'wb') as f:
        f.write(text.encode('utf-8'))
    rh = hashlib.sha256(text.encode('utf-8')).hexdigest()
    print('RESULT_WRITTEN', OUT)
    print('result_sha256', rh)
    print('result_bytes', len(text.encode('utf-8')))
    print('result_lines', len(L))
    print('CR_count', text.count('\r'), 'backtick_count', text.count(chr(96)))
    print('row_count', nrows, 'hit_count', len(hits), 'verdict', verdict)


if __name__ == '__main__':
    main()
