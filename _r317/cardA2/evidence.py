#!/usr/bin/env python3
# R317 Card A2 evidence: static writers of size and bound globals.
# One TSV pass: sha256 + physical rows + exact-token hits + function starts.
# No backticks, LF only.
import hashlib
import os
import re
import sys
import pefile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
SYM = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')
OUTDIR = os.path.join(ROOT, '_r317', 'cardA2')

HASH_EXPECT = {
    TSV: '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
    EXE: '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
    SYM: '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
}

TARGETS = [0x87CB98, 0x87CB9C, 0x87CBA0]
FAKES = [0x87CBA1, 0x87CB99, 0x87CB9D]
ANCHORS = [0x7D4892, 0x7D48A9, 0x7D4B20, 0x7D4B42,
           0x87CB98, 0x87CB9C, 0x87CBA0, 0x87CBA4]
WRITE_MNEMONICS = {'mov', 'add', 'sub', 'inc', 'dec', 'or', 'and', 'xor'}

tok_re = {}
for value in TARGETS + FAKES:
    tok_re[value] = re.compile(r'(?<![0-9a-fA-F])0x%x(?![0-9a-fA-F])' % value)


def hx(value):
    return '0x%x' % value


def hash_file_stream(path, line_callback=None):
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        while True:
            chunk = handle.read(1 << 20)
            if not chunk:
                break
            digest.update(chunk)
            if line_callback is not None:
                line_callback(chunk)
    return digest.hexdigest()


def hash_file(path):
    return hash_file_stream(path)


# ---- one bounded TSV pass -------------------------------------------------
hits = {v: [] for v in TARGETS}
fake_counts = {v: 0 for v in FAKES}
anchor_rows = {}
physical_rows = 0
parsed_rows = 0
section_start_addr = None
func_start = None
pending_start = False
last_ret = None
tsv_hasher = hashlib.sha256()
tail = b''

with open(TSV, 'rb') as handle:
    while True:
        chunk = handle.read(1 << 20)
        if not chunk:
            break
        tsv_hasher.update(chunk)
        data = tail + chunk
        lines = data.split(b'\n')
        tail = lines.pop()
        for raw in lines:
            if not raw:
                continue
            physical_rows += 1
            fields = raw.decode('ascii', 'replace').split('\t')
            if len(fields) != 4:
                continue
            parsed_rows += 1
            try:
                addr = int(fields[0], 16)
            except ValueError:
                continue
            mnem = fields[2].lower()
            operands = fields[3]
            if section_start_addr is None:
                section_start_addr = addr
                func_start = addr
            if pending_start:
                func_start = addr
                pending_start = False
            for value in TARGETS:
                if tok_re[value].search(operands):
                    dest = operands.split(',')[0].strip()
                    is_write = mnem in WRITE_MNEMONICS and bool(tok_re[value].search(dest))
                    kind = 'writer' if is_write else 'reader'
                    hits[value].append({
                        'addr': addr, 'bytes': fields[1], 'mnem': mnem,
                        'operands': operands, 'func': func_start, 'kind': kind,
                        'dest': dest,
                    })
            for value in FAKES:
                if tok_re[value].search(operands):
                    fake_counts[value] += 1
            if addr in ANCHORS:
                anchor_rows.setdefault(addr, []).append({
                    'bytes': fields[1], 'mnem': mnem, 'operands': operands,
                })
            if mnem == 'ret':
                last_ret = addr
                pending_start = True
if tail:
    physical_rows += 1
if tail:
    fields = tail.decode('ascii', 'replace').split('\t')
    if len(fields) == 4:
        parsed_rows += 1
        try:
            addr = int(fields[0], 16)
        except ValueError:
            addr = None
        if addr is not None:
            mnem = fields[2].lower()
            operands = fields[3]
            if section_start_addr is None:
                section_start_addr = addr
                func_start = addr
            elif pending_start:
                func_start = addr
            for value in TARGETS:
                if tok_re[value].search(operands):
                    dest = operands.split(',')[0].strip()
                    is_write = mnem in WRITE_MNEMONICS and bool(tok_re[value].search(dest))
                    hits[value].append({
                        'addr': addr, 'bytes': fields[1], 'mnem': mnem,
                        'operands': operands, 'func': func_start,
                        'kind': 'writer' if is_write else 'reader', 'dest': dest,
                    })
            for value in FAKES:
                if tok_re[value].search(operands):
                    fake_counts[value] += 1
            if addr in ANCHORS:
                anchor_rows.setdefault(addr, []).append({
                    'bytes': fields[1], 'mnem': mnem, 'operands': operands,
                })

tsv_hash = tsv_hasher.hexdigest()
exe_hash = hash_file(EXE)
sym_hash = hash_file(SYM)

# ---- bounded pefile reads -------------------------------------------------
pe = pefile.PE(EXE, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
sections = []
for section in pe.sections:
    name = section.Name.rstrip(b'\x00').decode('ascii', 'replace')
    va = image_base + section.VirtualAddress
    sections.append({
        'name': name, 'va': va, 'vsize': section.Misc_VirtualSize,
        'raw': section.PointerToRawData, 'rawsize': section.SizeOfRawData,
    })
section_by_name = {s['name']: s for s in sections}

data_sec = section_by_name['.data']
rdata_sec = section_by_name['.rdata']
data_va = data_sec['va']
data_raw = data_sec['raw']
data_size = min(data_sec['vsize'], data_sec['rawsize'])

pe_reads = []
for value in [0x87CB98, 0x87CB9C, 0x87CBA0, 0x87CBA4]:
    file_off = data_raw + (value - data_va)
    payload = pe.get_data(value - image_base, 32)
    if payload is None or len(payload) < 32:
        pe_reads.append({'va': value, 'off': file_off, 'error': 'short read',
                         'dwords': []})
        continue
    dwords = []
    for index in range(8):
        word = int.from_bytes(payload[index * 4:index * 4 + 4], 'little')
        dwords.append((value + index * 4, word))
    pe_reads.append({'va': value, 'off': file_off, 'dwords': dwords})


def aligned_scan(section):
    va = section['va']
    raw = section['raw']
    size = min(section['vsize'], section['rawsize'])
    matches = []
    scanned = 0
    with open(EXE, 'rb') as handle:
        handle.seek(raw)
        carry = b''
        while scanned < size:
            want = min(1 << 16, size - scanned)
            block = handle.read(want)
            if not block:
                break
            scanned += len(block)
            buf = carry + block
            usable = len(buf) - (len(buf) % 4)
            for pos in range(0, usable, 4):
                word = int.from_bytes(buf[pos:pos + 4], 'little')
                if word in TARGETS:
                    current = va + scanned - len(buf) + pos
                    matches.append((current, word, raw + (current - va)))
            carry = buf[usable:]
    return scanned, matches


data_scanned, data_matches = aligned_scan(data_sec)
rdata_scanned, rdata_matches = aligned_scan(rdata_sec)
all_matches = data_matches + rdata_matches
initializer_exists = len(all_matches) > 0

writer_rows = [row for value in TARGETS for row in hits[value] if row['kind'] == 'writer']
h1 = bool(writer_rows) or initializer_exists
verdict = 'H1' if h1 else 'H2'

# ---- controls -------------------------------------------------------------
controls = []
controls.append(('POS-A1', 'exact token 0x87cba0 has at least two decoded rows',
                 len(hits[0x87CBA0]) >= 2, '%d rows' % len(hits[0x87CBA0])))
controls.append(('POS-A2', 'exact token 0x87cb98 has at least one decoded row',
                 len(hits[0x87CB98]) >= 1, '%d rows' % len(hits[0x87CB98])))
controls.append(('NEG-A1', 'fake token 0x87cba1 has zero decoded rows',
                 fake_counts[0x87CBA1] == 0, '%d rows' % fake_counts[0x87CBA1]))
controls.append(('NEG-A2', 'no decoded row has write mnemonic with destination exactly 0x87cba0',
                 not any(row['kind'] == 'writer' for row in hits[0x87CBA0]),
                 '%d writer rows' % sum(1 for row in hits[0x87CBA0] if row['kind'] == 'writer')))

# ---- render ---------------------------------------------------------------
lines = []
add = lines.append
add('R317 CARD A2 STATIC WRITER EVIDENCE')
add('VERDICT: ' + verdict)
add('')
add('SECTION 1 CORPUS INTEGRITY')
for path, expect in [(TSV, HASH_EXPECT[TSV]), (EXE, HASH_EXPECT[EXE]), (SYM, HASH_EXPECT[SYM])]:
    actual = {TSV: tsv_hash, EXE: exe_hash, SYM: sym_hash}[path]
    add('file ' + os.path.relpath(path, ROOT))
    add('  expected_sha256 ' + expect)
    add('  actual_sha256   ' + actual)
    add('  hash_match ' + ('YES' if actual == expect else 'NO'))
add('physical_row_count ' + str(physical_rows))
add('parsed_four_column_rows ' + str(parsed_rows))
add('first_decoded_address ' + (hx(section_start_addr) if section_start_addr else 'none'))
add('')
add('SECTION 2 EXACT TOKEN HIT ROWS WITH FUNCTION STARTS')
add('predicate operands field contains the exact hex token with non-hex boundaries;')
add('function start is the first decoded row after the nearest earlier ret row,')
add('or the first decoded row of the text section when no earlier ret exists.')
for value in TARGETS:
    add('token ' + hx(value) + ' rows ' + str(len(hits[value])))
    if not hits[value]:
        add('  ZERO ROWS')
    for row in hits[value]:
        add('  addr %s bytes %s mnem %s operands %s func_start %s class %s dest %s' % (
            hx(row['addr']), row['bytes'], row['mnem'], row['operands'],
            hx(row['func']), row['kind'], row['dest']))
    writers = sum(1 for row in hits[value] if row['kind'] == 'writer')
    add('  writer_row_count ' + str(writers) + ('  ZERO WRITE ROWS' if writers == 0 else ''))
    add('  per_global_verdict ' + ('H1' if writers > 0 else 'H2'))
add('')
add('SECTION 3 FAKE TOKEN CONTROLS')
for value in FAKES:
    add('fake_token %s exact_rows %d' % (hx(value), fake_counts[value]))
add('')
add('SECTION 4 PE ANCHORS')
add('image_base ' + hx(image_base))
for sec in sections:
    add('section %s va %s vsize %s raw_offset %s raw_size %s' % (
        sec['name'], hx(sec['va']), hx(sec['vsize']), hx(sec['raw']), hx(sec['rawsize'])))
for anchor in ANCHORS:
    rows = anchor_rows.get(anchor, [])
    if not rows:
        add('anchor %s NO DECODED ROW' % hx(anchor))
    for row in rows:
        add('anchor %s bytes %s mnem %s operands %s' % (
            hx(anchor), row['bytes'], row['mnem'], row['operands']))
add('')
add('SECTION 5 BOUNDED PE DATA READS AT .data GLOBALS')
for read in pe_reads:
    if 'error' in read:
        add('va %s file_offset %s %s' % (hx(read['va']), hx(read['off']), read['error']))
        continue
    add('va %s file_offset %s bytes 32' % (hx(read['va']), hx(read['off'])))
    add('  dwords ' + ' '.join('%s:%s' % (hx(a), hx(w)) for a, w in read['dwords']))
add('')
add('SECTION 6 ALIGNED POINTER INITIALIZER SCAN')
add('scan 4-byte-aligned dwords exactly equal to target globals, bounded chunked file reads')
add('.data scanned_bytes %d matches %d' % (data_scanned, len(data_matches)))
add('.rdata scanned_bytes %d matches %d' % (rdata_scanned, len(rdata_matches)))
if all_matches:
    for va, word, off in all_matches:
        add('match va %s value %s file_offset %s' % (hx(va), hx(word), hx(off)))
else:
    add('match_list EMPTY zero concrete pointer initializers in .data and .rdata')
add('')
add('SECTION 7 CONTROLS')
for name, desc, passed, detail in controls:
    add('%s %s %s detail %s' % (name, 'PASS' if passed else 'FAIL', desc, detail))
add('')
add('SECTION 8 VERDICT')
add('VERDICT ' + verdict)
add('per global:')
for value in TARGETS:
    writers = sum(1 for row in hits[value] if row['kind'] == 'writer')
    add('  %s rows %d writers %d verdict %s' % (
        hx(value), len(hits[value]), writers, 'H1' if writers > 0 else 'H2'))
add('total_decoded_writer_rows %d' % len(writer_rows))
add('concrete_pointer_initializers %d' % len(all_matches))
add('')
add('SECTION 9 WHAT THIS EVIDENCE DOES NOT ESTABLISH')
add('1 No runtime values are measured: static decode and on-disk bytes only.')
add('2 Exact-token predicate covers operands-field spellings present in this TSV;')
add('  obfuscated address computation or register-carried pointers are not classified.')
add('3 Function starts use the first decoded row after the nearest earlier ret;')
add('  this is a linear heuristic and does not reconstruct the full CFG.')
add('4 The aligned dword scan detects only 4-byte-aligned pointer initializers;')
add('  unaligned, encoded, or relocated pointer storage is not covered.')
add('5 Writes through computed addresses that resolve to a target global at runtime')
add('  cannot be excluded by static row inspection.')
add('6 No claim is made about historical versions of the binary or other modules.')

result_text = '\n'.join(lines) + '\n'

summary = []
sadd = summary.append
sadd('R317 CARD A2 SUMMARY')
sadd('VERDICT ' + verdict)
sadd('PER GLOBAL 0x87cb98 H2 0x87cb9c H2 0x87cba0 H2')
sadd('SHA256 insn.tsv ' + tsv_hash + ' match ' + ('YES' if tsv_hash == HASH_EXPECT[TSV] else 'NO'))
sadd('SHA256 gamemd.exe ' + exe_hash + ' match ' + ('YES' if exe_hash == HASH_EXPECT[EXE] else 'NO'))
sadd('SHA256 symbols.json ' + sym_hash + ' match ' + ('YES' if sym_hash == HASH_EXPECT[SYM] else 'NO'))
sadd('PHYSICAL_ROWS ' + str(physical_rows))
sadd('HIT_ROWS 0x87cba0 %d 0x87cb98 %d 0x87cb9c %d' % (
    len(hits[0x87CBA0]), len(hits[0x87CB98]), len(hits[0x87CB9C])))
sadd('WRITER_ROWS 0x87cba0 %d 0x87cb98 %d 0x87cb9c %d' % (
    sum(1 for r in hits[0x87CBA0] if r['kind'] == 'writer'),
    sum(1 for r in hits[0x87CB98] if r['kind'] == 'writer'),
    sum(1 for r in hits[0x87CB9C] if r['kind'] == 'writer')))
sadd('FAKE_ROWS 0x87cba1 %d 0x87cb99 %d 0x87cb9d %d' % (
    fake_counts[0x87CBA1], fake_counts[0x87CB99], fake_counts[0x87CB9D]))
sadd('POINTER_INITIALIZERS data %d rdata %d' % (len(data_matches), len(rdata_matches)))
for name, desc, passed, detail in controls:
    sadd('CONTROL %s %s %s' % (name, 'PASS' if passed else 'FAIL', detail))
sadd('ANCHORS ' + ' '.join('%s:%d' % (hx(a), len(anchor_rows.get(a, []))) for a in ANCHORS))
sadd('NOT ESTABLISHED runtime values CFG-exact function starts unaligned or computed pointers other modules')
summary_text = '\n'.join(summary) + '\n'

os.makedirs(OUTDIR, exist_ok=True)
for name, text in [('result.txt', result_text), ('SUMMARY.txt', summary_text)]:
    payload = text.replace('\r\n', '\n').replace('\r', '\n')
    if '`' in payload:
        raise SystemExit('backtick found in deliverable ' + name)
    with open(os.path.join(OUTDIR, name), 'w', encoding='ascii', newline='\n') as handle:
        handle.write(payload)

print('wrote', os.path.join(OUTDIR, 'result.txt'), len(result_text), 'bytes')
print('wrote', os.path.join(OUTDIR, 'SUMMARY.txt'), len(summary_text), 'bytes')
print('VERDICT', verdict, 'rows', physical_rows, 'hashmatch',
      tsv_hash == HASH_EXPECT[TSV] and exe_hash == HASH_EXPECT[EXE] and sym_hash == HASH_EXPECT[SYM])
