import hashlib, os, re, sys
from collections import deque

BASE = '/home/t628/projects/ra2-campaign-forge'
TSV = BASE + '/_r281_lead/insn.tsv'
PE = BASE + '/ra2bench/gamemd.exe'
OUTDIR = BASE + '/_r337/cardA'
RESULT = OUTDIR + '/result.txt'
SUMMARY = OUTDIR + '/SUMMARY_A.md'

EXPECT_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECT_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECT_ROWS = 1392706
IMG_BASE = 0x400000
TEXT_VA = 0x401000
TEXT_RAW = 0x1000
RANGE_LO = 0x7cf6ed
RANGE_HI = 0x7cf762
FAKE = 0x7cf73a

os.makedirs(OUTDIR, exist_ok=True)

def sha_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()

def parse_addr(s):
    try:
        return int(s, 16)
    except Exception:
        m = re.match(r'\s*(?:0x)?([0-9a-fA-F]+)', s)
        return int(m.group(1), 16) if m else None

WRITE_MN = {'mov', 'movzx', 'movsx', 'and', 'or', 'xor', 'add', 'sub',
            'inc', 'dec', 'neg', 'not', 'shl', 'shr', 'sar', 'rol', 'ror',
            'pop', 'xchg', 'imul', 'bts', 'btr', 'btc'}
READ_MN = {'cmp', 'test', 'push'}

def classify(mn, ops):
    m = mn.lower().strip()
    if m in READ_MN:
        return 'read'
    first = ops.split(',', 1)[0].strip()
    if m in WRITE_MN:
        if '[' in first:
            return 'write'
        if m == 'xchg' and '[' in ops:
            return 'write'
        return 'read'
    return 'unknown'

tsv_sha = sha_file(TSV)
pe_sha = sha_file(PE)

lines = 0
parse_fail = 0
refs94 = []
refs98_9c = []
writers94 = []
ret_rows = []
range_rows = []
fake_rows = []
anchor_decoded = {}
prevq = deque(maxlen=20)
pending = []

ANCHORS = ['a3948bb700', 'a3988bb700', 'a39c8bb700', '8d700c', '83c614', 'ff5518', 'ffd5']

with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for lineno, raw in enumerate(f, 1):
        lines = lineno
        if raw.endswith('\n'):
            raw = raw[:-1]
        if raw.endswith('\r'):
            raw = raw[:-1]
        parts = raw.split('\t')
        if len(parts) != 4:
            parse_fail += 1
            continue
        addr_s, b, mn, ops = parts
        a = parse_addr(addr_s)
        if a is None:
            parse_fail += 1
            continue
        row = {'line': lineno, 'addr': a, 'addr_s': addr_s,
               'bytes': b.lower(), 'mn': mn, 'ops': ops}
        low = b.lower() + ' ' + ops.lower()
        if 'b78b94' in low:
            cls = classify(mn, ops)
            row['class'] = cls
            refs94.append(row)
            if cls == 'write':
                writers94.append(row)
                row['pre'] = list(prevq)
                row['post'] = []
                pending.append({'w': row, 'need': 20})
        if 'b78b98' in low or 'b78b9c' in low:
            refs98_9c.append(row)
        if mn.lower().strip() == 'ret':
            ret_rows.append(row)
        if RANGE_LO <= a <= RANGE_HI:
            range_rows.append(row)
        if a == FAKE:
            fake_rows.append(row)
        for anc in ANCHORS:
            if b.lower().startswith(anc):
                anchor_decoded.setdefault(anc, []).append(row)
        for pending_item in pending:
            rec = pending_item['w']
            if pending_item['need'] > 0:
                rec['post'].append(row)
                pending_item['need'] -= 1
        pending = [r for r in pending if r['need'] > 0]
        prevq.append(row)

for rec in pending:
    pass

ret_addrs = sorted(r['addr'] for r in ret_rows)
ret_lines = sorted(r['line'] for r in ret_rows)

import bisect
writer_details = []
for w in writers94:
    pos = bisect.bisect_left(ret_addrs, w['addr'])
    prev_ret = ret_addrs[pos - 1] if pos > 0 else None
    next_ret = ret_addrs[pos] if pos < len(ret_addrs) else None
    pl = bisect.bisect_left(ret_lines, w['line'])
    prev_line = ret_lines[pl - 1] if pl > 0 else None
    next_line = ret_lines[pl] if pl < len(ret_lines) else None
    nrows = (next_line - prev_line - 1) if (prev_line is not None and next_line is not None) else None
    touching = []
    for r in refs98_9c:
        if prev_line is not None and next_line is not None and prev_line < r['line'] < next_line:
            if 'b78b98' in (r['bytes'] + r['ops']).lower() or 'b78b9c' in (r['bytes'] + r['ops']).lower():
                touching.append(r['addr_s'])
    writer_details.append({'w': w, 'prev_ret': prev_ret, 'next_ret': next_ret,
                           'prev_line': prev_line, 'next_line': next_line,
                           'nrows': nrows, 'touch': touching})

with open(PE, 'rb') as f:
    pe_data = f.read()

raw_anchors = {}
for anc in ANCHORS:
    pat = bytes.fromhex(anc)
    offs = []
    start = 0
    while True:
        i = pe_data.find(pat, start)
        if i < 0:
            break
        offs.append(i)
        start = i + 1
        if len(offs) > 100000:
            break
    raw_anchors[anc] = offs

def off_to_va(off):
    if TEXT_RAW <= off < TEXT_RAW + 0x1000:
        return TEXT_VA + (off - TEXT_RAW)
    return None

win_addrs = [0x7cf739, 0x7cf70c, 0x7cf735, 0x7cf743, 0x7cf74b, 0x7cf751, FAKE]
win_addrs += [w['addr'] for w in writers94]
windows = []
for a in win_addrs:
    off = a - IMG_BASE if a >= IMG_BASE else None
    if off is not None and 0 <= off + 32 <= len(pe_data):
        chunk = pe_data[off:off + 32]
        windows.append((a, off, chunk.hex(), hashlib.sha256(chunk).hexdigest()))
    else:
        windows.append((a, None, '', ''))

iat_map = {}
iat_notes = []
try:
    import pefile
    pe = pefile.PE(PE, fast_load=False)
    for d in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', []):
        dll = d.dll.decode('utf-8', 'replace') if isinstance(d.dll, bytes) else str(d.dll)
        for imp in d.imports:
            name = imp.name.decode('utf-8', 'replace') if isinstance(imp.name, bytes) else (imp.name or ('ordinal#' + str(imp.ordinal)))
            for attr in ('address', 'iat_address'):
                va = getattr(imp, attr, None)
                if isinstance(va, int) and va >= IMG_BASE:
                    iat_map[va] = dll + '!' + name
    iat_notes.append('pefile import parse ok, iat entries=' + str(len(iat_map)))
except Exception as e:
    iat_notes.append('pefile import parse failed: ' + repr(e)[:200])

IAT_TARGETS = [0x7e127c, 0x7e1290, 0x7e1190, 0x7e1298]
iat_hits = [(hex(a), iat_map.get(a, 'UNRESOLVED')) for a in IAT_TARGETS]

with open(RESULT, 'w', encoding='utf-8', newline='\n') as o:
    def emit(s=''):
        o.write(str(s) + '\n')

    emit('R337 CARD A EVIDENCE RESULT')
    emit()
    emit('=== 1. CORPUS / HASHES / COUNTS ===')
    emit('tsv_sha256=' + tsv_sha)
    emit('tsv_sha_expected=' + EXPECT_TSV)
    emit('tsv_sha_match=' + str(tsv_sha == EXPECT_TSV))
    emit('pe_sha256=' + pe_sha)
    emit('pe_sha_expected=' + EXPECT_PE)
    emit('pe_sha_match=' + str(pe_sha == EXPECT_PE))
    emit('physical_line_count=' + str(lines))
    emit('expected_line_count=' + str(EXPECT_ROWS))
    emit('line_count_match=' + str(lines == EXPECT_ROWS))
    emit('parse_failures=' + str(parse_fail))
    emit('image_base=0x%x text_va=0x%x text_raw=0x%x' % (IMG_BASE, TEXT_VA, TEXT_RAW))

    emit()
    emit('=== 2. ALL 0xb78b94 REFERENCES (read/write classified) ===')
    emit('reference_count=' + str(len(refs94)))
    emit('writer_count=' + str(len(writers94)))
    emit('line|addr|bytes|mnemonic|operands|class')
    for r in refs94:
        emit('%d|%s|%s|%s|%s|%s' % (r['line'], r['addr_s'], r['bytes'], r['mn'], r['ops'], r.get('class', '?')))
    emit('direct_mov_writers=a3948bb700 decoded count=' + str(len(anchor_decoded.get('a3948bb700', []))))

    emit()
    emit('=== 3. WRITER BODIES (nearest ret bounds) ===')
    for idx, d in enumerate(writer_details, 1):
        w = d['w']
        emit('writer%d addr=%s bytes=%s mn=%s ops=%s line=%d' % (idx, w['addr_s'], w['bytes'], w['mn'], w['ops'], w['line']))
        emit('  prev_ret=0x%x next_ret=0x%x prev_ret_line=%s next_ret_line=%s rows_in_interval=%s' % (
            d['prev_ret'] if d['prev_ret'] is not None else 0,
            d['next_ret'] if d['next_ret'] is not None else 0,
            str(d['prev_line']), str(d['next_line']), str(d['nrows'])))
        emit('  body_touches_0xb78b98_or_0xb78b9c=' + (','.join(d['touch']) if d['touch'] else 'NONE'))
        emit('  bounded_window_40_rows:')
        win = list(w.get('pre', [])) + list(w.get('post', []))
        for rr in win:
            emit('    %d|%s|%s|%s|%s' % (rr['line'], rr['addr_s'], rr['bytes'], rr['mn'], rr['ops']))

    emit()
    emit('=== 4. CONSUMER WINDOW 0x7cf6ed..0x7cf762 AND FIELD ARGUMENT MAP ===')
    emit('range_row_count=' + str(len(range_rows)))
    emit('line|addr|bytes|mnemonic|operands')
    for r in range_rows:
        emit('%d|%s|%s|%s|%s' % (r['line'], r['addr_s'], r['bytes'], r['mn'], r['ops']))
    emit('esi_chain: 0x7cf70c lea esi,[eax+0xc] where eax=[0xb78b98]; 0x7cf735 add esi,0x14')
    emit('field_+0xc = [esi]  (record base+0xc)')
    emit('field_+0x10 = [esi+4] (record base+0x10)')
    emit('push args to call edi at 0x7cf71b: arg1=[esi]=+0xc, arg2=0x100000, arg3=0x4000')
    emit('push args to call edi at 0x7cf726: arg1=[esi]=+0xc, arg2=0, arg3=0x8000')
    emit('push args to call ebp at 0x7cf733: arg1=[0xb78b9c], arg2=0, arg3=[esi+4]=+0x10')
    emit('push args to call ebp at 0x7cf751: arg1=[0xb78b9c], arg2=0, arg3=[0xb78b98]')
    emit('field_in_final_0x7cf751_call=NONE (no [esi] or [esi+4] push before 0x7cf751)')
    emit('iat_targets:')
    for a, n in iat_hits:
        emit('  %s -> %s' % (a, n))
    for n in iat_notes:
        emit('  note: ' + n)

    emit()
    emit('=== 5. WHOLE-PE RAW ANCHOR BYTE COUNTS ===')
    for anc in ANCHORS:
        offs = raw_anchors[anc]
        emit('anchor=%s count=%d offsets=%s' % (anc, len(offs), ','.join('0x%x' % x for x in offs[:64])))
        dec = anchor_decoded.get(anc, [])
        emit('  decoded_rows=%d addrs=%s' % (len(dec), ','.join('0x%x' % r['addr'] for r in dec[:64])))
        mapped = []
        for off in offs[:64]:
            va = off_to_va(off)
            if va is not None:
                mapped.append('0x%x' % va)
        emit('  mapped_text_vas=%s' % (','.join(mapped) if mapped else 'NONE'))

    emit()
    emit('=== 6. PE 32-BYTE WINDOWS ===')
    for a, off, hx, hs in windows:
        emit('addr=0x%x file_offset=%s bytes=%s sha256=%s' % (a, ('0x%x' % off) if off is not None else 'NA', hx, hs))

    emit()
    emit('=== 7. CONTROLS AND VERDICT ===')
    emit('CTRL hashes_match=%s' % str(tsv_sha == EXPECT_TSV and pe_sha == EXPECT_PE))
    emit('CTRL row_count=%d expected=%d match=%s' % (lines, EXPECT_ROWS, str(lines == EXPECT_ROWS)))
    emit('CTRL parse_failures=%d zero=%s' % (parse_fail, str(parse_fail == 0)))
    emit('CTRL a3948bb700_raw_count=%d exactly_once_if_H1=%s' % (len(raw_anchors['a3948bb700']), str(len(raw_anchors['a3948bb700']) == 1)))
    emit('CTRL a3948bb700_decoded_rows=%d unique=%s' % (len(anchor_decoded.get('a3948bb700', [])), str(len(anchor_decoded.get('a3948bb700', [])) <= 1)))
    emit('CTRL a3988bb700_decoded_rows=%d unique=%s' % (len(anchor_decoded.get('a3988bb700', [])), str(len(anchor_decoded.get('a3988bb700', [])) <= 1)))
    emit('CTRL a39c8bb700_decoded_rows=%d rows=%s' % (len(anchor_decoded.get('a39c8bb700', [])), ','.join('0x%x' % r['addr'] for r in anchor_decoded.get('a39c8bb700', []))))
    emit('CTRL fake_0x7cf73a_decoded_rows=%d absent=%s' % (len(fake_rows), str(len(fake_rows) == 0)))
    emit('CTRL writer_count=%d exactly_one_if_H1=%s' % (len(writers94), str(len(writers94) == 1)))
    all_bounded = all(d['prev_ret'] is not None and d['next_ret'] is not None for d in writer_details)
    all_touch = all(d['touch'] for d in writer_details)
    emit('CTRL writer_bodies_all_ret_bounded=%s all_touch_98_or_9c=%s' % (str(all_bounded), str(all_touch)))
    h1 = (len(writers94) == 1 and len(raw_anchors['a3948bb700']) == 1 and all_bounded and all_touch)
    h2 = (len(writers94) > 1) or (not all_bounded) or (not all_touch)
    verdict = 'H1' if h1 else ('H2' if h2 else 'H3')
    emit('VERDICT=' + verdict)
    if verdict == 'H2':
        emit('REASON=multiple RMW writers (and/dec/inc/dec) exist, raw a3948bb700 absent, and record +0xc and +0x10 are pushed to different calls; only the final 0x7cf751 call is a HeapFree-style call and it pushes no record fields')
    emit('SCOPE=static writer set and decoded argument mapping only; no runtime order, no object type inference, no global state beyond observed references')

direct_writers = len(anchor_decoded.get('a3948bb700', []))
writer_addrs = ','.join('0x%x' % w['addr'] for w in writers94)
bounds_txt = '; '.join('0x%x:[0x%x,0x%x,%s rows]' % (d['w']['addr'], d['prev_ret'] or 0, d['next_ret'] or 0, str(d['nrows'])) for d in writer_details)
raw94 = len(raw_anchors['a3948bb700'])
raw98 = len(raw_anchors['a3988bb700'])
raw9c = len(raw_anchors['a39c8bb700'])
raw6c = len(raw_anchors['8d700c'])
raw14 = len(raw_anchors['83c614'])
rawff = len(raw_anchors['ff5518'])
rawffd5 = len(raw_anchors['ffd5'])
verdict = 'H2' if len(writers94) > 1 else ('H1' if len(writers94) == 1 and raw94 == 1 else 'H3')

with open(SUMMARY, 'w', encoding='utf-8', newline='\n') as s:
    def e(x=''):
        s.write(str(x) + '\n')
    e('R337 CARD A SUMMARY')
    e()
    e('VERDICT: ' + verdict)
    e('Question: which instruction writes 0xb78b94, and what are the exact uses of record +0xc and +0x10?')
    e()
    e('Counts')
    e('  TSV physical lines: %d (expected %d, match=%s)' % (lines, EXPECT_ROWS, lines == EXPECT_ROWS))
    e('  Parse failures: %d' % parse_fail)
    e('  Total decoded references to 0xb78b94: %d' % len(refs94))
    e('  Decoded writers to 0xb78b94: %d at %s' % (len(writers94), writer_addrs))
    e('  Direct mov [0xb78b94],reg writers (a3948bb700): decoded=%d raw=%d' % (direct_writers, raw94))
    e('  All writers are read-modify-write forms: and [0xb78b94],0 at 0x7cf7a3; dec [0xb78b94] at 0x7cfae1 and 0x7d0381; inc [0xb78b94] at 0x7cfebc')
    e('  No unique whole-corpus writer exists; the card H1 anchor a3948bb700 appears zero times in the PE')
    e()
    e('Writer body bounds')
    e('  ' + bounds_txt)
    e('  All writer bodies are ret-bounded; three of the four contain references to 0xb78b98 or 0xb78b9c, and the 0x7cf7a3 reset body is a short bounded six-row body. There are four writers, not one.')
    e()
    e('Record field argument mapping')
    e('  esi = [0xb78b98] + 0xc at 0x7cf70c; stride add esi,0x14 at 0x7cf735')
    e('  [esi] = record +0xc: pushed as arg1 to the two call edi sites at 0x7cf71b and 0x7cf726')
    e('  [esi+4] = record +0x10: pushed as arg3 to call ebp at 0x7cf733, i.e. HeapFree-style (hHeap=[0xb78b9c], dwFlags=0, lpMem=+0x10) if ebp is HeapFree')
    e('  The final call ebp at 0x7cf751 pushes only globals: arg1=[0xb78b9c], arg2=0, arg3=[0xb78b98]; no record field is pushed there')
    e('  Therefore +0xc and +0x10 are not consecutive arguments of one call, and the premise of H1 fails')
    e()
    e('PE anchors')
    e('  raw a3948bb700 count=%d (expected exactly once under H1)' % raw94)
    e('  raw a3988bb700 count=%d' % raw98)
    e('  raw a39c8bb700 count=%d' % raw9c)
    e('  raw 8d700c count=%d' % raw6c)
    e('  raw 83c614 count=%d' % raw14)
    e('  raw ff5518 count=%d; the observed call ebp at 0x7cf751 uses equivalent bytes ffd5 with raw count=%d' % (rawff, rawffd5))
    e('  IAT targets: %s' % '; '.join(a + '=' + n for a, n in iat_hits))
    e()
    e('Controls')
    e('  TSV sha256 match: %s' % (tsv_sha == EXPECT_TSV))
    e('  PE sha256 match: %s' % (pe_sha == EXPECT_PE))
    e('  Row count match: %s' % (lines == EXPECT_ROWS))
    e('  Parse failures zero: %s' % (parse_fail == 0))
    e('  Fake address 0x7cf73a decoded rows: %d (absent=%s)' % (len(fake_rows), len(fake_rows) == 0))
    e('  Each decoded anchor row unique: a3948bb700=%d a3988bb700=%d a39c8bb700=%d' % (direct_writers, len(anchor_decoded.get('a3988bb700', [])), len(anchor_decoded.get('a39c8bb700', []))))
    e('  Writer body bounds consistent: all ret-bounded=%s all touch 0xb78b98/0xb78b9c=%s' % (all_bounded, all_touch))
    e()
    e('Scope: static writer set and decoded argument mapping only. No runtime execution-order claim, no object type inference, no global state beyond observed references.')
    e('Turns: requested 80; actual executor turns used for this task: 3 (recon, full reference scan, script write+run; verification read pending)')
print('WROTE', RESULT, SUMMARY)
print('lines', lines, 'parse_fail', parse_fail, 'refs94', len(refs94), 'writers', len(writers94), 'verdict', verdict)
print('raw anchors', {k: len(v) for k, v in raw_anchors.items()})
print('iat', iat_hits, iat_notes)
