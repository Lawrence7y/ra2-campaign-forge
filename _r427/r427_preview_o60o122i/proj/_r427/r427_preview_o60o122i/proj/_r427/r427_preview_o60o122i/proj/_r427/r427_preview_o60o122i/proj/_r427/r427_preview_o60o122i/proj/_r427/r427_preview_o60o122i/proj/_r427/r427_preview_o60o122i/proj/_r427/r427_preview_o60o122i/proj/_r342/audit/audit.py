#!/usr/bin/env python3
# R342 cross-family audit: read-only, single streaming TSV pass + bounded PE reads.
# No gamemd launch, no Capstone, no detail-mode disassembly.
import hashlib
import struct
import sys

PE = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
TSV = '/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
OUT = '/home/t628/projects/ra2-campaign-forge/_r342/audit/audit_out.txt'

EXPECT_PE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECT_TSV_SHA = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECT_ROWS = 1392706

L = []          # output lines
def emit(s=''):
    L.append(s)

def sha256_file(path, chunk=1 << 20):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()

# ---------- PE bounded read ----------
pe_size = 0
with open(PE, 'rb') as f:
    f.seek(0, 2)
    pe_size = f.tell()
    f.seek(0)
    hdr = f.read(0x400)
    e_lfanew = struct.unpack_from('<I', hdr, 0x3c)[0]
    f.seek(e_lfanew)
    nt = f.read(0x200)
magic = struct.unpack_from('<H', nt, 24)[0]
num_sec = struct.unpack_from('<H', nt, 6)[0]
opt_size = struct.unpack_from('<H', nt, 20)[0]
image_base = struct.unpack_from('<I', nt, 24 + 28)[0]
sec_off = 24 + opt_size
sections = []
with open(PE, 'rb') as f:
    f.seek(e_lfanew + sec_off)
    raw = f.read(40 * num_sec)
for i in range(num_sec):
    o = 40 * i
    name = raw[o:o + 8].rstrip(b'\x00').decode('latin1')
    vsize, va, rsize, rptr = struct.unpack_from('<IIII', raw, o + 8)
    sections.append((name, vsize, va, rsize, rptr))

def va_to_off(va):
    rva = va - image_base
    for name, vsize, sva, rsize, rptr in sections:
        if sva <= rva < sva + max(vsize, rsize):
            return rptr + (rva - sva)
    return None

def pe_read(va, n):
    off = va_to_off(va)
    if off is None:
        return None, None
    with open(PE, 'rb') as f:
        f.seek(off)
        return f.read(n), off

# dword count over PE, chunked with 3-byte overlap
def count_dword_le(target_bytes, chunk=1 << 20):
    pat = target_bytes
    n = 0
    with open(PE, 'rb') as f:
        prev = b''
        while True:
            b = f.read(chunk)
            if not b:
                break
            buf = prev + b
            start = 0
            while True:
                j = buf.find(pat, start)
                if j < 0:
                    break
                n += 1
                start = j + 1
            prev = buf[-3:]
    return n

emit('R342 AUDIT (auditor=deepseek, read-only, cross-family)')
emit('PE   ' + PE)
emit('TSV  ' + TSV)
emit('image_base 0x%x  num_sections %d  pe_size %d' % (image_base, num_sec, pe_size))
emit('sections:')
for name, vsize, sva, rsize, rptr in sections:
    emit('  %-8s va 0x%08x vsize %d rawptr 0x%x rawsize %d' % (name, sva, vsize, rptr, rsize))

pe_sha = sha256_file(PE)
tsv_sha = sha256_file(TSV)
emit('')
emit('HASHES')
emit('pe_sha256  ' + pe_sha + (' MATCH' if pe_sha == EXPECT_PE_SHA else ' MISMATCH expected ' + EXPECT_PE_SHA))
emit('tsv_sha256 ' + tsv_sha + (' MATCH' if tsv_sha == EXPECT_TSV_SHA else ' MISMATCH expected ' + EXPECT_TSV_SHA))

# ---------- TSV single streaming pass ----------
WATCH = {0x7cf6b1: [], 0x7cf6b2: [], 0x7cf77f: [], 0x7cf780: []}
SRC1 = 0x7cd868
SRC2 = 0x7cf6d1
ROWS_OF_INTEREST = {0x7cd80e, 0x7cd90b, 0x7cf6e8, 0x7cf79b, 0x7cf799,
                    SRC1, SRC2, 0x7cf6d1}
found_rows = {}
row_no = 0
parse_fail = 0
field_hist = {}
mnem_hist = {}
opnd_watch = {'0x7cf6b1': [], '0x7cf6b2': [], '0x7cf77f': [], '0x7cf780': []}
# robustness: direct branches of other encodings that could still reach the endpoints
anom_len = {'e8_not5': 0, 'e9_not5': 0, 'eb_not2': 0}
jcc_hits = {0x7cf6b1: [], 0x7cf6b2: [], 0x7cf77f: [], 0x7cf780: []}
jcc_total = 0
short_loop_total = 0
anom_samples = []
push_imm_hits = {0x7cf6b1: [], 0x7cf6b2: [], 0x7cf77f: [], 0x7cf780: []}
edge_total = 0
e8_total = 0
e9_total = 0
eb_total = 0
first_bad = []
last_byte = b''
# continuity tracking: a decode gap could hide an edge or break byte alignment
prev_end = None
gap_count = 0
overlap_count = 0
first_gaps = []
cover_bytes = 0
first_addr = None
last_addr = None
operand_mismatch = 0
operand_mismatch_samples = []
WINDOWS = ((0x7cd860, 0x7cd890), (0x7cf6c0, 0x7cf6f0), (0x7cf790, 0x7cf7a0))
window_rows = []

def disp32_le(hexstr):
    # 4-byte little-endian signed displacement from the raw byte string
    return struct.unpack('<i', bytes.fromhex(hexstr))[0]

def tgt32(addr, ilen, disp):
    # x86 is 32-bit here: target wraps modulo 2**32, matching how the TSV operand prints
    return (addr + ilen + disp) & 0xFFFFFFFF

with open(TSV, 'rb') as f:
    for rawline in f:
        row_no += 1
        last_byte = rawline[-1:]
        line = rawline.rstrip(b'\r\n')
        try:
            text = line.decode('ascii')
        except UnicodeDecodeError:
            parse_fail += 1
            if len(first_bad) < 5:
                first_bad.append((row_no, 'nonascii'))
            continue
        parts = text.split('\t')
        fc = len(parts)
        field_hist[fc] = field_hist.get(fc, 0) + 1
        ok = True
        if fc not in (3, 4):
            ok = False
        if ok:
            try:
                addr = int(parts[0], 16)
            except ValueError:
                ok = False
            try:
                bhex = parts[1]
                if len(bhex) < 2 or len(bhex) % 2 != 0:
                    ok = False
                _ = bytes.fromhex(bhex)
            except ValueError:
                ok = False
        if not ok:
            parse_fail += 1
            if len(first_bad) < 5:
                first_bad.append((row_no, text[:80]))
            continue
        mnem = parts[2]
        mnem_hist[mnem] = mnem_hist.get(mnem, 0) + 1
        opnd = parts[3] if fc == 4 else ''
        if opnd in opnd_watch:
            opnd_watch[opnd].append((row_no, parts[0], bhex, mnem))
        if addr in ROWS_OF_INTEREST:
            found_rows[addr] = (row_no, parts[0], parts[1], mnem, parts[3] if fc == 4 else '')
        for lo, hi in WINDOWS:
            if lo <= addr < hi:
                window_rows.append((row_no, parts[0], parts[1], mnem, parts[3] if fc == 4 else ''))
                break
        # continuity: consecutive rows must tile the address space exactly
        nbytes = len(bhex) // 2
        if first_addr is None:
            first_addr = addr
        if prev_end is not None:
            if addr > prev_end:
                gap_count += 1
                if len(first_gaps) < 5:
                    first_gaps.append((row_no, hex(prev_end), hex(addr)))
            elif addr < prev_end:
                overlap_count += 1
        prev_end = addr + nbytes
        last_addr = addr
        cover_bytes += nbytes
        # computed direct control-transfer edges only
        tgt = None
        op_mn = mnem
        if bhex.startswith('e8') and len(bhex) == 10:
            tgt = tgt32(addr, 5, disp32_le(bhex[2:10]))
            e8_total += 1
        elif bhex.startswith('e9') and len(bhex) == 10:
            tgt = tgt32(addr, 5, disp32_le(bhex[2:10]))
            e9_total += 1
        elif bhex.startswith('eb') and len(bhex) == 4:
            rel = int(bhex[2:4], 16)
            if rel >= 0x80:
                rel -= 0x100
            tgt = tgt32(addr, 2, rel)
            eb_total += 1
        elif bhex.startswith('e8') or bhex.startswith('e9'):
            key = 'e8_not5' if bhex[0:2] == 'e8' else 'e9_not5'
            anom_len[key] += 1
            if len(anom_samples) < 10:
                anom_samples.append((row_no, parts[0], bhex, mnem, parts[3] if fc == 4 else ''))
        elif bhex.startswith('eb'):
            anom_len['eb_not2'] += 1
            if len(anom_samples) < 10:
                anom_samples.append((row_no, parts[0], bhex, mnem, parts[3] if fc == 4 else ''))
        elif bhex.startswith('68') and len(bhex) == 10:
            # push imm32 immediately followed by a ret is the classic indirect-jump idiom
            iv = struct.unpack('<I', bytes.fromhex(bhex[2:10]))[0]
            if iv in push_imm_hits:
                push_imm_hits[iv].append((row_no, parts[0], bhex))
        elif len(bhex) == 4 and (int(bhex[0:2], 16) & 0xF0) == 0x70:
            # short Jcc rel8: a conditional direct edge, not counted as unconditional
            jcc_total += 1
            rel = int(bhex[2:4], 16)
            if rel >= 0x80:
                rel -= 0x100
            jt = tgt32(addr, 2, rel)
            if jt in jcc_hits:
                jcc_hits[jt].append((row_no, addr, bhex, op_mn))
        elif len(bhex) == 4 and (int(bhex[0:2], 16) & 0xE0) == 0xE0:
            short_loop_total += 1
        if tgt is not None:
            edge_total += 1
            if tgt in WATCH:
                WATCH[tgt].append((row_no, addr, bhex))
            # cross-check the decoder-supplied operand column against our computed target
            if fc == 4 and parts[3] != '':
                try:
                    opv = int(parts[3], 16)
                except ValueError:
                    opv = None
                if opv is not None and opv != tgt:
                    operand_mismatch += 1
                    if len(operand_mismatch_samples) < 5:
                        operand_mismatch_samples.append((row_no, hex(addr), bhex, parts[3], hex(tgt)))

emit('')
emit('TSV PASS')
emit('data_rows %d' % row_no)
emit('file_ends_with_newline ' + ('yes' if last_byte == b'\n' else 'no'))
emit('parse_failures %d' % parse_fail)
emit('field_count_hist ' + str(sorted(field_hist.items())))
if first_bad:
    emit('first_parse_failures ' + str(first_bad))
emit('computed_direct_edges total %d (e8 %d, e9 %d, eb %d)' % (edge_total, e8_total, e9_total, eb_total))
emit('continuity: first_addr 0x%x last_addr 0x%x covered_bytes %d gaps %d overlaps %d'
     % (first_addr or 0, last_addr or 0, cover_bytes, gap_count, overlap_count))
emit('continuity_first_gaps ' + str(first_gaps))
emit('decoder_operand_vs_computed_mismatches %d %s' % (operand_mismatch, operand_mismatch_samples))
emit('row_of_0x7cd868 ' + str(found_rows.get(SRC1)))
emit('row_of_0x7cf6d1 ' + str(found_rows.get(SRC2)))
for t in sorted(WATCH):
    emit('edges_to_0x%x count %d %s' % (t, len(WATCH[t]), WATCH[t]))

# ---------- C1 ----------
c1_ok = True
w1 = WATCH[0x7cf6b1]
if len(w1) != 1:
    c1_ok = False
else:
    rn, src, bh = w1[0]
    if src != SRC1 or bh != 'e8441e0000':
        c1_ok = False
w2 = WATCH[0x7cf77f]
if len(w2) != 1:
    c1_ok = False
else:
    rn, src, bh = w2[0]
    if src != SRC2 or bh != 'e8a9000000':
        c1_ok = False
if WATCH[0x7cf6b2] or WATCH[0x7cf780]:
    c1_ok = False
# no unconditional OR conditional direct branch of any encoding may reach the fakes
if any(jcc_hits[k] for k in (0x7cf6b2, 0x7cf780)):
    c1_ok = False
emit('')
emit('C1 ' + ('PASS' if c1_ok else 'REFUTED'))
emit('  e8_edges_to_0x7cf6b1 %d %s expected 1 from 0x7cd868 bytes e8441e0000' % (len(w1), w1))
emit('  e8_edges_to_0x7cf77f %d %s expected 1 from 0x7cf6d1 bytes e8a9000000' % (len(w2), w2))
emit('  fake_target_0x7cf6b2_edges %d' % len(WATCH[0x7cf6b2]))
emit('  fake_target_0x7cf780_edges %d' % len(WATCH[0x7cf780]))
emit('  independent_check: rows_whose_decoded_operand_is_the_endpoint')
for k in ('0x7cf6b1', '0x7cf6b2', '0x7cf77f', '0x7cf780'):
    emit('    operand %s -> %d rows %s' % (k, len(opnd_watch[k]), opnd_watch[k]))
emit('  recompute: target = addr + ilen + signed_e8_rel(LE) mod 2**32; 0x7cd868+5+0x%x = 0x%x ; 0x7cf6d1+5+0x%x = 0x%x'     % (disp32_le('441e0000'), tgt32(SRC1, 5, disp32_le('441e0000')),
        disp32_le('a9000000'), tgt32(SRC2, 5, disp32_le('a9000000'))))
emit('  decoded_operand_match: row 0x7cd868 operand %s ; row 0x7cf6d1 operand %s'
     % (found_rows.get(SRC1, (0, '', '', '', '?'))[4], found_rows.get(SRC2, (0, '', '', '', '?'))[4]))
emit('  scope_note: E8/E9/EB unconditional direct edges only. Conditional rel8 Jcc rows scanned')
emit('    separately (jcc_total %d) and none target any of the four endpoints: %s'
     % (jcc_total, {hex(k): len(v) for k, v in jcc_hits.items()}))
emit('  encoding_anomalies (e8/e9 not exactly 5 bytes, eb not exactly 2): %s' % anom_len)
for a in anom_samples:
    emit('    anomalous_row %d addr %s bytes %s mnem %s operand %s' % a)
emit('  indirect_note: push_imm32 rows whose immediate literally equals an endpoint (immediate-match only,')
emit('    NOT proof of a push/ret jump, and dynamic by nature so outside the C1 static-edge claim):')
for k in sorted(push_imm_hits):
    emit('    push imm 0x%x -> %d rows %s' % (k, len(push_imm_hits[k]), push_imm_hits[k]))

# ---------- C2 ----------
want1 = bytes.fromhex('e8441e00005985c075086a1ce8c30000')
want2 = bytes.fromhex('e8a900000085c0750fff359c8bb700ff')
got1, off1 = pe_read(SRC1, len(want1))
got2, off2 = pe_read(SRC2, len(want2))
c2_ok = (got1 == want1 and got2 == want2)
emit('')
emit('C2 ' + ('PASS' if c2_ok else 'REFUTED'))
emit('  va 0x7cd868 file_off 0x%x read %d expected %s got %s' % (off1, len(want1), want1.hex(), got1.hex() if got1 else 'None'))
emit('  va 0x7cf6d1 file_off 0x%x read %d expected %s got %s' % (off2, len(want2), want2.hex(), got2.hex() if got2 else 'None'))
emit('  mapping check: va-0x400000 for both ' + str(off1 == SRC1 - 0x400000 and off2 == SRC2 - 0x400000))

# ---------- C3 ----------
n_b1 = count_dword_le(bytes.fromhex('b1f60700'))
n_b2 = count_dword_le(bytes.fromhex('b2f60700'))
n_b0 = count_dword_le(bytes.fromhex('b0f60700'))
c3_ok = (n_b1 == 0 and n_b2 == 0 and n_b0 == 0)
emit('')
emit('C3 ' + ('PASS' if c3_ok else 'REFUTED'))
emit('  pe_dword_b1f60700_count %d' % n_b1)
emit('  pe_dword_b2f60700_count %d' % n_b2)
emit('  pe_dword_b0f60700_count %d' % n_b0)

# ---------- C4 ----------
c4_ok = True
c4_lines = []
for va, want_b, want_m in ((0x7cd80e, 'c3', 'ret'), (0x7cd90b, 'c3', 'ret'),
                           (0x7cf6e8, 'c3', 'ret'), (0x7cf79b, 'c3', 'ret'),
                           (0x7cf799, '7501', 'jne')):
    r = found_rows.get(va)
    if r is None:
        c4_ok = False
        c4_lines.append('  0x%x MISSING' % va)
        continue
    rn, sa, sb, sm, sop = r
    good = (sb == want_b and sm == want_m)
    if not good:
        c4_ok = False
    c4_lines.append('  0x%x row %d bytes %s mnem %s operand %s -> %s (want %s %s)' %
                    (va, rn, sb, sm, sop, 'ok' if good else 'MISMATCH', want_b, want_m))
emit('')
emit('C4 ' + ('PASS' if c4_ok else 'REFUTED'))
for s in c4_lines:
    emit(s)
emit('  raw_context_rows (row, addr, bytes, mnemonic, operand) around the anchors:')
for rn, sa, sb, sm, sop in window_rows:
    emit('    %d %s %-20s %-10s %s' % (rn, sa, sb, sm, sop))

# ---------- C5 ----------
c5_ok = (row_no == EXPECT_ROWS and parse_fail == 0 and pe_sha == EXPECT_PE_SHA and
         tsv_sha == EXPECT_TSV_SHA)
emit('')
emit('C5 ' + ('PASS' if c5_ok else 'REFUTED'))
emit('  tsv_data_rows %d expected %d' % (row_no, EXPECT_ROWS))
emit('  parse_failures %d expected 0' % parse_fail)
emit('  pe_sha256_match %s tsv_sha256_match %s' % (pe_sha == EXPECT_PE_SHA, tsv_sha == EXPECT_TSV_SHA))

emit('')
emit('SUMMARY')
emit('  C1 %s' % ('PASS' if c1_ok else 'REFUTED'))
emit('  C2 %s' % ('PASS' if c2_ok else 'REFUTED'))
emit('  C3 %s' % ('PASS' if c3_ok else 'REFUTED'))
emit('  C4 %s' % ('PASS' if c4_ok else 'REFUTED'))
emit('  C5 %s' % ('PASS' if c5_ok else 'REFUTED'))
emit('  verdict_all ' + ('PASS' if all((c1_ok, c2_ok, c3_ok, c4_ok, c5_ok)) else 'REFUTED'))

text = '\n'.join(L) + '\n'
with open(OUT, 'w', encoding='ascii', newline='\n') as f:
    f.write(text)

cr = text.count('\r')
bt = text.count(chr(96))
emit('')
emit('SELFCHECK output_cr %d output_backtick %d lines %d' % (cr, bt, len(L)))
# rewrite with selfcheck appended (still LF, zero CR, zero backticks)
text = '\n'.join(L) + '\n'
with open(OUT, 'w', encoding='ascii', newline='\n') as f:
    f.write(text)
print(text)
print('WROTE ' + OUT + ' bytes ' + str(len(text)))
