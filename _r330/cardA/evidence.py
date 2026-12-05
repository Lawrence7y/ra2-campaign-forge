import hashlib, re
import pefile

TSV = '/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
PE  = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
OUT = '/home/t628/projects/ra2-campaign-forge/_r330/cardA/result.txt'

EXPECT_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECT_PE  = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECT_ROWS = 1392706
IMAGE_BASE = 0x400000

WINDOWS = [0x7d4a10, 0x7d58f0]
ENDS    = [0x7d4b8e, 0x7d5a2a]
TARGETS = [0x7d4b26, 0x7d596b]
PROLOGUES = [0x7d4a73, 0x7d58fb]
SEL_ADDRS = [0x7d4a73, 0x7d4a75, 0x7d4aa4, 0x7d4b26,
             0x7d58fb, 0x7d58fd, 0x7d596b]
FAKE_ADDRS = [0x7d4a74, 0x7d4aa5, 0x7d4b27, 0x7d58fc, 0x7d596c]
PE_ANCHORS = [0x7d4a73, 0x7d4aa4, 0x7d4b26, 0x7d58fb, 0x7d596b]

RE_ESI = re.compile(r'(?<![\w])esi(?![\w])', re.I)
ESI_WRITE_MNEMONICS = {'mov', 'xor', 'lea', 'add', 'sub', 'and', 'or',
                       'pop', 'imul', 'inc', 'dec', 'neg', 'not', 'adc', 'sbb'}


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def is_esi_write(rec):
    m, ops = rec[2].lower(), rec[3].lower()
    dest = ops.split(',')[0].strip()
    return m in ESI_WRITE_MNEMONICS and dest == 'esi'


rows_by_addr = {a: [] for a in SEL_ADDRS + FAKE_ADDRS}
window_rows = {w: [] for w in WINDOWS}
target_hits = []          # (target, source, bytes, mnemonic, operands)
entry_call_candidates = []  # (source, bytes, operands) direct calls with target == owner entry

# ONE streaming pass over the whole TSV.
physical = 0
parse_failures = []
row_count = 0
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        physical += 1
        p = line.rstrip('\n').split('\t')
        if len(p) != 4:
            parse_failures.append((physical, line.rstrip('\n')[:120]))
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            parse_failures.append((physical, line.rstrip('\n')[:120]))
            continue
        row_count += 1
        rec = (a, p[1], p[2], p[3])
        if a in rows_by_addr:
            rows_by_addr[a].append(rec)
        for w, end in zip(WINDOWS, ENDS):
            if w <= a <= end:
                window_rows[w].append(rec)
        m = p[2].lower()
        ops = p[3].strip()
        if m in ('call', 'jmp') and ops.lower().startswith('0x'):
            try:
                t = int(ops, 16)
            except ValueError:
                t = None
            if t is not None:
                for w, end in zip(WINDOWS, ENDS):
                    if w <= t <= end:
                        target_hits.append((t, a, p[1], m, p[3]))
                        if t == w and m == 'call':
                            entry_call_candidates.append((a, p[1], p[3]))

for a in rows_by_addr:
    rows_by_addr[a].sort(key=lambda r: r[0])
for w in WINDOWS:
    window_rows[w].sort(key=lambda r: r[0])

out = []
def emit(line=''):
    out.append(str(line))

def fmt(rec):
    return '%08x\t%s\t%s\t%s' % rec

def context(addr, n=6):
    allrows = []
    for w, end in zip(WINDOWS, ENDS):
        if w <= addr <= end:
            allrows = window_rows[w]
            break
    if not allrows:
        emit('NO_OWNER_CONTEXT %08x' % addr)
        return
    idx = next((i for i, r in enumerate(allrows) if r[0] == addr), None)
    if idx is None:
        emit('NO_EXACT_ROW %08x' % addr)
        return
    for r in allrows[max(0, idx-n):idx+n+1]:
        emit('CTX %08x %s' % (addr, fmt(r)))

emit('=== SECTION 1: INPUTS AND HASHES ===')
tsv_hash = sha256(TSV)
pe_hash = sha256(PE)
emit('tsv_path\t%s' % TSV)
emit('tsv_sha256\t%s\texpected\t%s\tmatch\t%s' % (tsv_hash, EXPECT_TSV, tsv_hash == EXPECT_TSV))
emit('pe_path\t%s' % PE)
emit('pe_sha256\t%s\texpected\t%s\tmatch\t%s' % (pe_hash, EXPECT_PE, pe_hash == EXPECT_PE))
emit('physical_lines\t%d\texpected\t%d\tmatch\t%s' % (physical, EXPECT_ROWS, physical == EXPECT_ROWS))
emit('parsed_rows\t%d\tparse_failures\t%d' % (row_count, len(parse_failures)))
if parse_failures:
    for ln, txt in parse_failures[:20]:
        emit('PARSE_FAIL\t%d\t%s' % (ln, txt))
else:
    emit('PARSE_FAIL\tNONE')

emit('')
emit('=== SECTION 2: EXACT ROWS WITH SIX PRECEDING AND SIX FOLLOWING ROWS ===')
for a in SEL_ADDRS:
    emit('-- ADDRESS %08x --' % a)
    recs = rows_by_addr[a]
    emit('exact_row_count\t%d' % len(recs))
    for r in recs:
        emit('EXACT %s' % fmt(r))
    context(a, 6)

emit('')
emit('=== SECTION 3: OWNER WINDOWS, RET AND ESI ROWS ===')
for i, (w, end, target, prologue) in enumerate(zip(WINDOWS, ENDS, TARGETS, PROLOGUES), 1):
    allrows = window_rows[w]
    emit('-- FAMILY %d OWNER [%08x..%08x] rows=%d target=%08x prologue=%08x --' %
         (i, w, end, len(allrows), target, prologue))
    rets = [r for r in allrows if r[2].lower().startswith('ret')]
    esi_rows = [r for r in allrows if RE_ESI.search(r[3])]
    emit('ret_count\t%d' % len(rets))
    for r in rets:
        emit('RET %s' % fmt(r))
    emit('esi_rows_count\t%d' % len(esi_rows))
    for r in esi_rows:
        emit('ESI %s kind=%s' % (fmt(r), 'write' if is_esi_write(r) else 'use'))
    tidx = next((j for j, r in enumerate(allrows) if r[0] == target), None)
    if tidx is None:
        emit('TARGET_NOT_IN_WINDOW %08x' % target)
        continue
    esi_writes_before = [(j, r) for j, r in enumerate(allrows[:tidx]) if is_esi_write(r)]
    if esi_writes_before:
        last_j, last_r = esi_writes_before[-1]
        emit('last_definition_before_target\t%s' % fmt(last_r))
        after = [(j, r) for j, r in enumerate(allrows[:tidx])
                 if j > last_j and RE_ESI.search(r[3]) and is_esi_write(r)]
        emit('esi_write_between_last_def_and_target\t%s' % ('YES' if after else 'NO'))
        for j, r in after:
            emit('BETWEEN %s' % fmt(r))
    else:
        emit('last_definition_before_target\tNONE')
        emit('esi_write_between_last_def_and_target\tNO_DEFINITION')
    emit('definition_count_before_target\t%d' % len(esi_writes_before))
    for j, r in esi_writes_before:
        emit('DEF_BEFORE %s' % fmt(r))
    emit('target_row\t%s' % fmt(allrows[tidx]))

emit('')
emit('=== SECTION 4: DIRECT CALL/JMP INTO OWNER WINDOWS AND ENTRY CALL SITES ===')
emit('direct_call_jmp_into_owner_count\t%d' % len(target_hits))
for t, a, b, m, ops in sorted(target_hits):
    emit('FLOW target=%08x source=%08x bytes=%s mnemonic=%s operands=%s' % (t, a, b, m, ops))
emit('direct_calls_to_owner_entry_count\t%d' % len(entry_call_candidates))
for a, b, ops in sorted(entry_call_candidates):
    emit('ENTRY_REACH_CALL source=%08x bytes=%s operands=%s' % (a, b, ops))

emit('')
emit('=== SECTION 5: EAX DEFINITIONS IN EIGHT ROWS BEFORE PROLOGUES ===')
for prologue in PROLOGUES:
    allrows = None
    for w, end in zip(WINDOWS, ENDS):
        if w <= prologue <= end:
            allrows = window_rows[w]
            break
    emit('-- EAX WINDOW BEFORE %08x --' % prologue)
    if not allrows:
        emit('NO_CONTEXT')
        continue
    idx = next((i for i, r in enumerate(allrows) if r[0] == prologue), None)
    if idx is None:
        emit('NO_EXACT')
        continue
    for r in allrows[max(0, idx-8):idx]:
        m, ops = r[2].lower(), r[3].lower()
        dest = ops.split(',')[0].strip()
        if dest == 'eax' or m == 'call':
            kind = 'call_return' if m == 'call' else ('move' if m in ('mov','movzx','movsx','lea') else 'other')
            emit('EAXDEF %s kind=%s' % (fmt(r), kind))

emit('')
emit('=== SECTION 6: PE ANCHORS AND FAKE-ADDRESS CONTROL ===')
pe = pefile.PE(PE, fast_load=True)
for va in PE_ANCHORS:
    rva = va - IMAGE_BASE
    try:
        off = pe.get_offset_from_rva(rva)
        with open(PE, 'rb') as f:
            f.seek(off)
            data = f.read(32)
        d0 = int.from_bytes(data[:4], 'little') if len(data) >= 4 else None
        emit('PEANCHOR va=%08x rva=%08x file_offset=%08x bytes=%s dword0=%s' %
             (va, rva, off, data.hex(), ('%08x' % d0) if d0 is not None else 'NONE'))
    except Exception as e:
        emit('PEANCHOR va=%08x ERROR %s' % (va, str(e).replace('\n', ' ')))
for fa in FAKE_ADDRS:
    emit('FAKE %08x exact_rows=%d' % (fa, len(rows_by_addr[fa])))

emit('')
emit('=== SECTION 7: CONTROLS ===')
emit('hash_tsv_match\t%s' % (tsv_hash == EXPECT_TSV))
emit('hash_pe_match\t%s' % (pe_hash == EXPECT_PE))
emit('row_count_match\t%s' % (physical == EXPECT_ROWS and row_count == EXPECT_ROWS))
emit('parse_failure_count\t%d' % len(parse_failures))
for a in SEL_ADDRS:
    emit('unique_target %08x count=%d' % (a, len(rows_by_addr[a])))
emit('fake_addresses_absent\t%s' % all(len(rows_by_addr[fa]) == 0 for fa in FAKE_ADDRS))

text = '\n'.join(out).replace('\r', '') + '\n'
assert chr(96) not in text, 'backtick in result text'
with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
    f.write(text)
print('WROTE', OUT, 'lines', len(out), 'bytes', len(text.encode('utf-8')))
print('HASHES', tsv_hash, pe_hash)
print('ROWS', physical, 'PARSE_FAILURES', len(parse_failures))
print('OWNER_ROWS', [(hex(w), len(window_rows[w])) for w in WINDOWS])
