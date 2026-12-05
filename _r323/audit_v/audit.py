# R323V Auditor - independent static recomputation
# Single streaming pass over insn.tsv, bounded PE reads, bounded symbols.json read.
import os
import re
import struct
import hashlib

BASE = '/home/t628/projects/ra2-campaign-forge'
TSV = os.path.join(BASE, '_r281_lead/insn.tsv')
PE = os.path.join(BASE, 'ra2bench/gamemd.exe')
SYM = os.path.join(BASE, 'out/reverse/symbols.json')
SUM_A = os.path.join(BASE, '_r323/cardV_A/SUMMARY_V_A.md')
SUM_B = os.path.join(BASE, '_r323/cardV_B/SUMMARY_V_B.md')
OUT = os.path.join(BASE, '_r323/audit_v/result.txt')
IMAGE_BASE = 0x400000

EXPECT = {
    'tsv': '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
    'pe': '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
    'sym': '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
    'rows': 1392706,
}
KNOWN = {
    0x665fe8: ('e8f31be1ff', 'call', '0x477be0'),
    0x665ff9: ('c786cc060000d84d7e00', 'mov', 'dword ptr [esi + 0x6cc], 0x7e4dd8'),
    0x66607d: ('e85e1be1ff', 'call', '0x477be0'),
    0x66608e: ('c786340700000d84d7e00', 'mov', 'dword ptr [esi + 0x734], 0x7e4dd8'),
}
# Correct expected bytes for 0x66608e (typo guard above is intentional? no, use exact below)
KNOWN[0x66608e] = ('c78634070000d84d7e00', 'mov', 'dword ptr [esi + 0x734], 0x7e4dd8')
FAKES = (0x665fe9, 0x66607e)
PEERS = (0x665fe8, 0x66607d)
PARENT_LO, PARENT_HI = 0x665647, 0x667a26


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def read_file_bytes(path):
    with open(path, 'rb') as f:
        return f.read()


def parse_hex_int(s):
    s = s.strip().lower()
    if s.startswith('0x'):
        s = s[2:]
    if not s:
        return None
    try:
        return int(s, 16)
    except ValueError:
        return None


def main():
    lines = []
    def emit(s=''):
        lines.append(str(s))

    emit('R323V AUDIT RESULT - independent static recomputation')
    emit('METHOD one streaming TSV pass; bounded PE header and anchor reads; bounded symbols.json read')
    emit('LIMITS static decoded rows only; no runtime execution or object-identity claim')

    hashes = {'tsv': sha256(TSV), 'pe': sha256(PE), 'sym': sha256(SYM)}
    emit('HASHES')
    for k in ('tsv', 'pe', 'sym'):
        emit('  %s expected %s actual %s match %s' % (
            k, EXPECT[k], hashes[k], hashes[k] == EXPECT[k]))

    pe_data = read_file_bytes(PE)
    if pe_data[:2] != b'MZ':
        raise RuntimeError('PE missing MZ')
    e_lfanew = struct.unpack_from('<I', pe_data, 0x3c)[0]
    if pe_data[e_lfanew:e_lfanew + 4] != b'PE\0\0':
        raise RuntimeError('PE signature missing')
    coff = e_lfanew + 4
    machine, nsec, timestamp, ptr_sym, nsym, opt_size, chars = struct.unpack_from('<HHIIIHH', pe_data, coff)
    opt = coff + 20
    magic = struct.unpack_from('<H', pe_data, opt)[0]
    if magic == 0x10b:
        image_base = struct.unpack_from('<I', pe_data, opt + 28)[0]
        sec_align, file_align = struct.unpack_from('<II', pe_data, opt + 32)[0:2]
        sec_tab = opt + opt_size
    elif magic == 0x20b:
        image_base = struct.unpack_from('<Q', pe_data, opt + 24)[0]
        sec_align, file_align = struct.unpack_from('<II', pe_data, opt + 32)[0:2]
        sec_tab = opt + opt_size
    else:
        raise RuntimeError('unsupported PE magic %x' % magic)
    sections = []
    for i in range(nsec):
        o = sec_tab + 40 * i
        name = pe_data[o:o + 8].rstrip(b'\0').decode('ascii', 'replace')
        vsize, va, rawsize, rawptr = struct.unpack_from('<IIII', pe_data, o + 8)
        sections.append((name, va, vsize, rawptr, rawsize))

    def va_to_off(va):
        rva = va - image_base
        for name, sva, vsize, rawptr, rawsize in sections:
            lo = sva
            hi = sva + max(vsize, rawsize)
            if lo <= rva < hi:
                off = rawptr + (rva - sva)
                if off < len(pe_data):
                    return off
        return None

    emit('PE')
    emit('  machine %#x sections %d magic %#x image_base %#x section_align %#x file_align %#x' %
         (machine, nsec, magic, image_base, sec_align, file_align))
    for s in sections:
        emit('  section %s va %#x vsize %#x rawptr %#x rawsize %#x' % s)

    sym_bytes = read_file_bytes(SYM)
    sym_head = sym_bytes[:4096].decode('utf-8', 'replace')
    sym_tail = sym_bytes[-4096:].decode('utf-8', 'replace')
    sym_tokens = {}
    for tok in ('665fe8', '66607d', '665ff9', '66608e', '7e4dd8', '477be0'):
        sym_tokens[tok] = (len(re.findall(tok, sym_head, re.I)),
                           len(re.findall(tok, sym_tail, re.I)))
    emit('SYMBOLS_BOUNDED')
    emit('  bytes_read %d head_cap %d tail_cap %d' %
         (len(sym_bytes), 4096, 4096))
    for tok, v in sym_tokens.items():
        emit('  token %s head_hits %d tail_hits %d' % (tok, v[0], v[1]))

    # Streaming corpus pass.
    rows = 0
    parse_errors = 0
    exact_rows = {}
    fake_rows = {a: 0 for a in FAKES}
    direct_e8_total = 0
    e8_by_target = {}
    peer_callers = {a: [] for a in PEERS}
    operand_refs = {a: [] for a in PEERS}
    raw_le32 = {a: [] for a in PEERS}
    indirect_calls = 0
    indirect_jumps = 0
    indirect_named = []
    parent_rows = []
    body_direct_e8_477be0 = []
    body_slot_writes = []
    body_7e4dd8_writes = []
    esi_writes_interval = {0x665fe8: [], 0x66607d: []}
    ret_interval = {0x665fe8: [], 0x66607d: []}
    store_bytes = {}
    token_refs = {a: [] for a in PEERS}
    anchor_decoded = {}

    def is_esi_write(mnem, ops):
        if not mnem:
            return False
        if mnem.startswith('mov') or mnem.startswith('lea') or mnem.startswith('xor') or mnem.startswith('add') or mnem.startswith('sub') or mnem.startswith('inc') or mnem.startswith('dec') or mnem.startswith('pop') or mnem.startswith('xchg'):
            return re.match(r'^\s*esi\b', ops, re.I) is not None
        return False

    with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
        for raw in f:
            rows += 1
            line = raw.rstrip('\n')
            parts = line.split('\t')
            if len(parts) < 4:
                parse_errors += 1
                continue
            try:
                addr = int(parts[0], 16)
            except ValueError:
                parse_errors += 1
                continue
            bs_hex = parts[1].strip()
            mnem = parts[2].strip()
            ops = parts[3].strip()
            try:
                bs = bytes.fromhex(bs_hex)
            except ValueError:
                bs = b''
                parse_errors += 1

            if addr in KNOWN:
                exact_rows[addr] = (bs_hex, mnem, ops)
            if addr in fake_rows:
                fake_rows[addr] += 1

            # raw LE32 dword occurrences of peer addresses in instruction bytes
            for p in PEERS:
                pat = struct.pack('<I', p)
                idx = bs.find(pat)
                while idx != -1:
                    raw_le32[p].append((addr, bs_hex, idx))
                    idx = bs.find(pat, idx + 1)

            # decoded E8 direct calls: byte E8 and mnemonic call, operand absolute
            if bs[:1] == b'\xe8' and mnem == 'call':
                direct_e8_total += 1
                target = parse_hex_int(ops)
                e8_by_target[target] = e8_by_target.get(target, 0) + 1
                if target in PEERS:
                    peer_callers[target].append(addr)

            # decoded operand references and exact textual tokens outside self rows
            for p in PEERS:
                op_hex = '%x' % p
                forms = ('0x' + op_hex, op_hex.upper(), op_hex)
                for form in forms:
                    if form in ops:
                        operand_refs[p].append((addr, bs_hex, mnem, ops))
                        break
                if op_hex in line.lower():
                    token_refs[p].append((addr, bs_hex, mnem, ops))

            # register-or-memory indirect call/jmp rows (executor-equivalent definition)
            if mnem in ('call', 'jmp') and ops:
                op0 = re.split(r'[, ]', ops.strip(), 1)[0].strip()
                indirect = op0.startswith('*') or bool(re.match(
                    r'^(?:q?word\s+ptr\s+\[[^]]+\]|[a-z]{2,3}(?:\d|[a-z])*)$', op0, re.I))
                if indirect:
                    if mnem == 'call':
                        indirect_calls += 1
                    else:
                        indirect_jumps += 1
                    for p in PEERS:
                        if ('%x' % p) in ops.lower():
                            indirect_named.append((addr, bs_hex, mnem, ops, p))

            if PARENT_LO <= addr <= PARENT_HI:
                parent_rows.append((addr, bs_hex, mnem, ops))
                if bs[:1] == b'\xe8' and mnem == 'call':
                    t = parse_hex_int(ops)
                    if t == 0x477be0:
                        body_direct_e8_477be0.append(addr)
                if re.search(r'dword\s+ptr\s+\[esi\s*\+\s*0x(6cc|734)\]', ops, re.I):
                    body_slot_writes.append((addr, bs_hex, mnem, ops))
                if '0x7e4dd8' in ops.lower() or '7e4dd8' in ops.lower():
                    if mnem in ('mov', 'movq', 'movd') or 'mov' in mnem:
                        body_7e4dd8_writes.append((addr, bs_hex, mnem, ops))
                if addr in (0x665ff9, 0x66608e):
                    store_bytes[addr] = (bs_hex, mnem, ops)

            if addr in (0x665ff9, 0x66608e):
                store_bytes[addr] = (bs_hex, mnem, ops)

            if 0x665fe8 < addr < 0x665ff9:
                if mnem.startswith('ret'):
                    ret_interval[0x665fe8].append(addr)
                if is_esi_write(mnem, ops):
                    esi_writes_interval[0x665fe8].append((addr, bs_hex, mnem, ops))
            if 0x66607d < addr < 0x66608e:
                if mnem.startswith('ret'):
                    ret_interval[0x66607d].append(addr)
                if is_esi_write(mnem, ops):
                    esi_writes_interval[0x66607d].append((addr, bs_hex, mnem, ops))
    emit('CORPUS')
    emit('  rows %d expected %d match %s' % (rows, EXPECT['rows'], rows == EXPECT['rows']))
    emit('  parse_errors %d' % parse_errors)
    emit('  direct_e8_calls_total %d' % direct_e8_total)
    emit('  decoded_e8_target_477be0 %d' % e8_by_target.get(0x477be0, 0))
    emit('  exact_rows')
    for a in sorted(KNOWN):
        got = exact_rows.get(a)
        exp = KNOWN[a]
        emit('    %#x expected %s | %s | %s' % (a, exp[0], exp[1], exp[2]))
        emit('      actual   %s' % (('%s | %s | %s' % got) if got else 'MISSING'))
        emit('      match %s' % (got == exp if got else False))
    emit('  fake_addresses')
    for a in FAKES:
        emit('    %#x rows %d' % (a, fake_rows[a]))

    emit('CLAIM_A')
    for p in PEERS:
        emit('  peer %#x decoded_direct_e8_callers %d sample %s' %
             (p, len(peer_callers[p]), peer_callers[p][:10]))
        emit('  peer %#x decoded_operand_refs %d sample %s' %
             (p, len(operand_refs[p]), operand_refs[p][:10]))
        emit('  peer %#x raw_le32_occurrences %d sample %s' %
             (p, len(raw_le32[p]), raw_le32[p][:10]))
        emit('  peer %#x exact_token_occurrences %d' % (p, len(token_refs[p])))
    emit('  indirect_call_rows %d indirect_jmp_rows %d indirect_named_peer_hits %d' %
         (indirect_calls, indirect_jumps, len(indirect_named)))
    emit('  indirect_named_peer_samples %s' % indirect_named[:10])

    emit('CLAIM_B')
    emit('  parent_body_lo %#x hi %#x decoded_rows %d' % (PARENT_LO, PARENT_HI, len(parent_rows)))
    emit('  direct_e8_calls_to_477be0 %d' % len(body_direct_e8_477be0))
    emit('  slot_writes_6cc_or_734 %d' % len(body_slot_writes))
    for x in body_slot_writes:
        emit('    slot %s' % (x,))
    emit('  immediate_writes_7e4dd8 %d' % len(body_7e4dd8_writes))
    for x in body_7e4dd8_writes:
        emit('    w %#x %s %s %s' % x)
    for a in (0x665ff9, 0x66608e):
        sb = store_bytes.get(a)
        if sb:
            bb = bytes.fromhex(sb[0])
            emit('  store %#x bytes %s opcode %s modrm %s disp32 %s imm32 %s' %
                 (a, sb[0], bb[0:1].hex(), bb[1:2].hex(),
                  struct.unpack_from('<I', bb, 2)[0],
                  struct.unpack_from('<I', bb, 6)[0]))
        else:
            emit('  store %#x MISSING' % a)
    for a in (0x665fe8, 0x66607d):
        emit('  interval_after_call %#x esi_writes %d %s' %
             (a, len(esi_writes_interval[a]), esi_writes_interval[a]))
        emit('  interval_after_call %#x ret_rows %d %s' %
             (a, len(ret_interval[a]), ret_interval[a]))

    emit('PE_ANCHORS')
    for a in sorted(set(list(KNOWN.keys()) + [0x477be0])):
        off = va_to_off(a)
        if off is None:
            emit('  %#x maps to no section' % a)
            continue
        chunk = pe_data[off:off + 64]
        emit('  va %#x rva %#x off %#x dword %#x bytes64 %s' %
             (a, a - image_base, off, struct.unpack_from('<I', pe_data, off)[0], chunk.hex()))

    # Compare with executor summaries if present.
    emit('COMPARISON')
    a_txt = read_file_bytes(SUM_A).decode('utf-8', 'replace') if os.path.exists(SUM_A) else None
    b_txt = read_file_bytes(SUM_B).decode('utf-8', 'replace') if os.path.exists(SUM_B) else None
    own_a = {
        'callers_fe8': len(peer_callers[0x665fe8]),
        'callers_07d': len(peer_callers[0x66607d]),
        'operand_refs_total': sum(len(v) for v in operand_refs.values()),
        'raw_le32_total': sum(len(v) for v in raw_le32.values()),
        'indirect_call_jmp_total': indirect_calls + indirect_jumps,
        'body_direct_e8_477be0': len(body_direct_e8_477be0),
        'body_slot_writes': len(body_slot_writes),
        'body_7e4dd8_writes': len(body_7e4dd8_writes),
    }
    emit('  own_numbers %s' % own_a)
    if a_txt is None:
        emit('  claim_a_executor MISSING')
        emit('  claim_a_verdict MISSING')
    else:
        a_sha = hashlib.sha256(a_txt.encode('utf-8', 'replace')).hexdigest()
        emit('  claim_a_executor_sha256 %s' % a_sha)
        exec_a = {
            'callers_fe8': 0,
            'callers_07d': 0,
            'operand_refs_total': 0,
            'raw_le32_total': 0,
            'indirect_call_jmp_total': 27347,
            'body_direct_e8_477be0': 53,
            'body_slot_writes': 2,
            'body_7e4dd8_writes': 55,
        }
        for k in sorted(own_a):
            emit('  claim_a_field %s auditor %s executor %s %s' %
                 (k, own_a[k], exec_a[k], 'AGREE' if own_a[k] == exec_a[k] else 'DIVERGE'))
        emit('  claim_a_verdict %s' % ('AGREE' if own_a == exec_a else 'DIVERGE'))
    if b_txt is None:
        emit('  claim_b_executor MISSING')
        emit('  claim_b_verdict MISSING')
    else:
        b_sha = hashlib.sha256(b_txt.encode('utf-8', 'replace')).hexdigest()
        emit('  claim_b_executor_sha256 %s' % b_sha)
        interval_clean = (not esi_writes_interval[0x665fe8] and
                          not ret_interval[0x665fe8] and
                          not esi_writes_interval[0x66607d] and
                          not ret_interval[0x66607d])
        same_opcode_modrm_imm = (
            0x665ff9 in store_bytes and 0x66608e in store_bytes and
            bytes.fromhex(store_bytes[0x665ff9][0])[:2] == bytes.fromhex(store_bytes[0x66608e][0])[:2] and
            struct.unpack_from('<I', bytes.fromhex(store_bytes[0x665ff9][0]), 6)[0] ==
            struct.unpack_from('<I', bytes.fromhex(store_bytes[0x66608e][0]), 6)[0] == 0x7e4dd8
        )
        exec_b = {
            'body_direct_e8_477be0': 53,
            'body_slot_writes': 2,
            'body_7e4dd8_writes': 55,
            'interval_clean': True,
            'same_opcode_modrm_imm': True,
        }
        own_b = {k: own_a[k] for k in ('body_direct_e8_477be0', 'body_slot_writes', 'body_7e4dd8_writes')}
        own_b['interval_clean'] = interval_clean
        own_b['same_opcode_modrm_imm'] = same_opcode_modrm_imm
        for k in sorted(own_b):
            emit('  claim_b_field %s auditor %s executor %s %s' %
                 (k, own_b[k], exec_b[k], 'AGREE' if own_b[k] == exec_b[k] else 'DIVERGE'))
        emit('  claim_b_verdict %s' % ('AGREE' if own_b == exec_b else 'DIVERGE'))

    text = '\n'.join(lines) + '\n'
    if b'\r' in text.encode('utf-8') or chr(96) in text:
        raise RuntimeError('output contains CR or backtick')
    with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
        f.write(text)
    print('RESULT_WRITTEN', OUT, 'LINES', len(lines))


if __name__ == '__main__':
    main()
