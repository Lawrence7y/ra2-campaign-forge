import hashlib
import re
import struct
from bisect import bisect_left
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
TSV = ROOT / '_r281_lead/insn.tsv'
PE = ROOT / 'ra2bench/gamemd.exe'
OUT = ROOT / '_r297al/lead/lead_ruleD.txt'

TSV_HASH_EXPECT = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
PE_HASH_EXPECT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'

def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

def token_re(tok):
    return re.compile(r'(?<![0-9a-fA-F])' + re.escape(tok) + r'(?![0-9a-fA-F])')

G1 = token_re('0xb0cc1c')
G1_FAKE = token_re('0xb0cc1d')
T1 = token_re('0xb0cb78')
T1_FAKE = token_re('0xb0cb79')

addrs = []
rets = bytearray()
call_token_hits = defaultdict(list)
decoded_hits = defaultdict(list)
glob_refs = []
table_refs = []
fake1 = fake2 = 0
rows_total = malformed = inversions = 0
prev_addr = -1

with TSV.open('rb') as f:
    for raw in f:
        parts = raw.rstrip(b'\n').split(b'\t')
        if len(parts) < 4:
            malformed += 1
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            malformed += 1
            continue
        if prev_addr >= 0 and addr < prev_addr:
            inversions += 1
        prev_addr = addr
        mnemonic = parts[2].decode('ascii', 'replace')
        operands = parts[3].decode('utf-8', 'replace')
        lowops = operands.lower()
        rawbytes = parts[1]
        addrs.append(addr)
        rets.append(1 if mnemonic == 'ret' else 0)
        rows_total += 1

        g1_hit = bool(G1.search(lowops))
        t1_hit = bool(T1.search(lowops))
        if G1_FAKE.search(lowops):
            fake1 += 1
        if T1_FAKE.search(lowops):
            fake2 += 1

        if g1_hit:
            if mnemonic == 'mov' and lowops.startswith('dword ptr [0xb0cc1c]'):
                cls = 'write'
            elif mnemonic == 'mov' and 'dword ptr [0xb0cc1c]' in lowops:
                cls = 'read'
            else:
                cls = 'other'
            glob_refs.append((addr, rawbytes.decode('ascii', 'replace'), mnemonic, operands, cls))
        if t1_hit:
            if mnemonic == 'mov' and lowops.startswith('dword ptr [') and ', ' in lowops:
                cls = 'STORE_direct'
            elif mnemonic == 'mov' and 'dword ptr [' in lowops:
                cls = 'LOAD_direct'
            elif mnemonic == 'mov' and lowops.endswith(', 0xb0cb78'):
                cls = 'ADDR_materialize'
            elif mnemonic == 'lea' and '0xb0cb78' in lowops:
                cls = 'ADDR_materialize'
            else:
                cls = 'OTHER'
            table_refs.append((addr, rawbytes.decode('ascii', 'replace'), mnemonic, operands, cls))

        if mnemonic in ('call', 'jmp', 'jmpq'):
            for tok, target in [('0xb0cc1c', 0xb0cc1c), ('0xb0cb78', 0xb0cb78),
                                ('0x6cfe20', 0x6cfe20), ('0x6d0081', 0x6d0081),
                                ('0x6cfd20', 0x6cfd20), ('0x6cfd30', 0x6cfd30),
                                ('0x6cfd40', 0x6cfd40), ('0x6cfd60', 0x6cfd60)]:
                if token_re(tok).search(lowops):
                    call_token_hits[target].append(addr)

        if len(rawbytes) >= 10 and rawbytes[:2] in (b'e8', b'e9'):
            try:
                code = bytes.fromhex(rawbytes.decode('ascii'))
                target = addr + 5 + int.from_bytes(code[1:5], 'little', signed=True)
                decoded_hits[target].append((addr, 'E8' if code[0] == 0xe8 else 'E9'))
            except (ValueError, UnicodeDecodeError):
                pass

pe_bytes = PE.read_bytes()
pe_hash = hashlib.sha256(pe_bytes).hexdigest()
pe_off = struct.unpack_from('<I', pe_bytes, 0x3c)[0]
nsec = struct.unpack_from('<H', pe_bytes, pe_off + 6)[0]
sec_off = pe_off + 24 + struct.unpack_from('<H', pe_bytes, pe_off + 20)[0]
sections = []
for i in range(nsec):
    o = sec_off + i * 40
    vsize, vaddr, rsize, rptr = struct.unpack_from('<IIII', pe_bytes, o + 8)
    sections.append((0x400000 + vaddr, vsize, rptr, rsize))

def pe_read(va, n):
    for vbase, vsize, rptr, rsize in sections:
        if vbase <= va and va - vbase < rsize and va - vbase + n <= rsize:
            return pe_bytes[rptr + va - vbase:rptr + va - vbase + n]
    return None

def body_of(addr):
    pos = bisect_left(addrs, addr)
    if pos >= len(addrs) or addrs[pos] != addr:
        return None
    left = pos - 1
    while left >= 0 and (not rets[left] or (addrs[left] + 1 == addrs[left + 1] and pe_read(addrs[left], 1) == b'\x90')):
        left -= 1
    start_idx = left + 1
    while start_idx < len(addrs) and pe_read(addrs[start_idx], 1) == b'\x90':
        start_idx += 1
    right = pos
    while right < len(addrs) and not rets[right]:
        right += 1
    if right >= len(addrs):
        return None
    return addrs[start_idx], addrs[right], right - start_idx + 1

def body_containing(addr):
    pos = bisect_left(addrs, addr)
    left = pos - 1
    while left >= 0 and (not rets[left] or (addrs[left] + 1 == addrs[left + 1] and pe_read(addrs[left], 1) == b'\x90')):
        left -= 1
    start_idx = left + 1
    while start_idx < len(addrs) and pe_read(addrs[start_idx], 1) == b'\x90':
        start_idx += 1
    right = pos
    while right < len(addrs) and not rets[right]:
        right += 1
    if right >= len(addrs):
        return None
    return addrs[start_idx], addrs[right], right - start_idx + 1

lines = []
def emit(s=''):
    lines.append(str(s))

emit('R297AL_LEAD_RULE_D_INDEPENDENT_RECOMPUTE')
emit('TSV_PATH ' + str(TSV))
emit('TSV_SHA256_ACTUAL ' + sha(TSV) + ' EXPECTED ' + TSV_HASH_EXPECT)
emit('PE_SHA256_ACTUAL ' + pe_hash + ' EXPECTED ' + PE_HASH_EXPECT)
emit('TSV_ROWS ' + str(rows_total) + ' MALFORMED ' + str(malformed) + ' ADDR_INVERSIONS ' + str(inversions))

emit('SECTION_1_GLOBAL_0XB0CC1C')
gcount = Counter(r[4] for r in glob_refs)
emit('REF_TOTAL ' + str(len(glob_refs)) + ' WRITE ' + str(gcount['write']) + ' READ ' + str(gcount['read']) + ' OTHER ' + str(gcount['other']))
for r in glob_refs:
    emit('REF ' + ' '.join(str(v) for v in r))
emit('FAKE_0XB0CC1D_COUNT ' + str(fake1))

emit('SECTION_2_WRITER_BODY')
writer_body = body_of(0x6d0081)
emit('WRITER_BODY ' + repr(writer_body))
if writer_body:
    emit('WRITER_BODY_BYTE_COUNT ' + str(writer_body[1] - writer_body[0] + 1))
emit('PE_0X6D0081_16 ' + ' '.join('{:02x}'.format(x) for x in pe_read(0x6d0081, 16)))
emit('EDGES_TO_0X6CFE20 ' + repr(decoded_hits.get(0x6cfe20, [])))
emit('TOKEN_HITS_TO_0X6CFE20 ' + repr(call_token_hits.get(0x6cfe20, [])))
emit('EDGES_TO_0X6D0081 ' + repr(decoded_hits.get(0x6d0081, [])))
emit('TOKEN_HITS_TO_0X6D0081 ' + repr(call_token_hits.get(0x6d0081, [])))
emit('BODY_0X6CFE20 ' + repr(body_of(0x6cfe20)))
emit('BODY_0X6D024D ' + repr(body_of(0x6d024d)))

emit('SECTION_3_TABLE_0XB0CB78')
tcount = Counter(r[4] for r in table_refs)
emit('REF_TOTAL ' + str(len(table_refs)) + ' STORE ' + str(tcount['STORE_direct']) + ' LOAD ' + str(tcount['LOAD_direct']) + ' ADDR ' + str(tcount['ADDR_materialize']) + ' OTHER ' + str(tcount['OTHER']))
for r in table_refs:
    emit('REF ' + ' '.join(str(v) for v in r))
emit('FAKE_0XB0CB79_COUNT ' + str(fake2))

emit('SECTION_4_ACCESSOR_BODIES_AND_EDGES')
for target in (0x6cfd20, 0x6cfd30, 0x6cfd40, 0x6cfd60):
    emit('TARGET ' + hex(target) + ' BODY ' + repr(body_of(target)))
    emit('TARGET ' + hex(target) + ' EDGES ' + repr(decoded_hits.get(target, [])))
    emit('TARGET ' + hex(target) + ' TOKEN_HITS ' + repr(call_token_hits.get(target, [])))
    sites = sorted(set(a for a, _ in decoded_hits.get(target, [])))
    for site in sites:
        b = body_containing(site)
        emit('CALLER_SITE ' + hex(site) + ' CONTAINING_BODY ' + repr(b))
emit('PE_0X6CFD20_7 ' + pe_read(0x6cfd20, 7).hex())
emit('PE_0X6CFD30_7 ' + pe_read(0x6cfd30, 7).hex())
emit('PE_0X6CFD28_8 ' + pe_read(0x6cfd28, 8).hex())
emit('PE_0X6D0081_5 ' + pe_read(0x6d0081, 5).hex())

emit('SECTION_5_ASSERTIONS')
checks = []

def check(name, actual, expect):
    ok = actual == expect
    checks.append(ok)
    emit(('PASS ' if ok else 'FAIL ') + name + ' ACTUAL ' + repr(actual) + ' EXPECTED ' + repr(expect))

check('tsv_hash', sha(TSV), TSV_HASH_EXPECT)
check('pe_hash', pe_hash, PE_HASH_EXPECT)
check('tsv_rows', rows_total, 1392706)
check('malformed_rows', malformed, 0)
check('address_order_inversions', inversions, 0)
check('g1_ref_total', len(glob_refs), 6)
check('g1_write', gcount['write'], 1)
check('g1_read', gcount['read'], 5)
check('g1_other', gcount['other'], 0)
check('g1_write_addr', [r[0] for r in glob_refs if r[4] == 'write'], [0x6d0081])
check('g1_read_addrs', [r[0] for r in glob_refs if r[4] == 'read'], [0x6d0782, 0x6d10ac, 0x6d143a, 0x6d177b, 0x6d17b8])
check('writer_body', writer_body, (0x6cfe20, 0x6d024d, 389))
check('writer_body_bytes', writer_body[1] - writer_body[0] + 1 if writer_body else None, 1070)
check('pe_writer_bytes', pe_read(0x6d0081, 5).hex(), 'a31cccb000')
check('edges_body_start', sorted(decoded_hits.get(0x6cfe20, [])), [(0x692293, 'E8')])
check('edges_writer', decoded_hits.get(0x6d0081, []), [])
check('token_writer_non_direct', sorted(call_token_hits.get(0x6d0081, [])), [0x6d00ba])
check('table_ref_total', len(table_refs), 21)
check('table_store', tcount['STORE_direct'], 1)
check('table_load', tcount['LOAD_direct'], 14)
check('table_addr', tcount['ADDR_materialize'], 6)
check('table_other', tcount['OTHER'], 0)
check('table_store_addr', [r[0] for r in table_refs if r[4] == 'STORE_direct'], [0x6cfd20])
check('edges_6cfd20', sorted(decoded_hits.get(0x6cfd20, [])), [(0x674693, 'E8'), (0x6746ef, 'E8')])
check('edges_6cfd30', sorted(decoded_hits.get(0x6cfd30, [])), [])
check('edges_6cfd40', sorted(decoded_hits.get(0x6cfd40, [])), [(0x6d088a, 'E8'), (0x6d1470, 'E8'), (0x6d1487, 'E8'), (0x6d149e, 'E8'), (0x6d14b5, 'E8'), (0x6d14cc, 'E8')])
check('edges_6cfd60', sorted(decoded_hits.get(0x6cfd60, [])), [])
check('body_6cfd20', body_of(0x6cfd20), (0x6cfd20, 0x6cfd27, 2))
check('body_6cfd30', body_of(0x6cfd30), (0x6cfd30, 0x6cfd37, 2))
check('body_6cfd40', body_of(0x6cfd40), (0x6cfd40, 0x6cfd5b, 9))
check('body_6cfd60', body_of(0x6cfd60), (0x6cfd60, 0x6cfda6, 25))
check('pe_6cfd20', pe_read(0x6cfd20, 7).hex(), '89148d78cbb000')
check('pe_6cfd30', pe_read(0x6cfd30, 7).hex(), '8b048d78cbb000')
check('pe_6cfd28_nops', pe_read(0x6cfd28, 8).hex(), '9090909090909090')
check('fake_0xb0cc1d', fake1, 0)
check('fake_0xb0cb79', fake2, 0)
check('caller_body_674693', body_containing(0x674693), (0x674650, 0x67471b, 68))
check('caller_body_6746ef', body_containing(0x6746ef), (0x674650, 0x67471b, 68))
check('caller_body_6d088a', body_containing(0x6d088a), (0x6d0680, 0x6d09b3, 229))
check('caller_body_6d1470', body_containing(0x6d1470), (0x6d1200, 0x6d14ef, 201))
emit('ASSERTIONS_TOTAL ' + str(len(checks)) + ' PASS ' + str(sum(checks)) + ' FAIL ' + str(len(checks) - sum(checks)))
emit('VERDICT ' + ('ALL_PASS' if all(checks) else 'SOME_FAIL'))

text = '\n'.join(lines) + '\n'
assert '\r' not in text
assert '`' not in text
OUT.write_text(text)
print('LEAD_RULE_D_ASSERTIONS', len(checks), 'PASS', sum(checks), 'FAIL', len(checks) - sum(checks))
print('LEAD_RULE_D_VERDICT', 'ALL_PASS' if all(checks) else 'SOME_FAIL')
print('LEAD_RULE_D_RESULT', OUT, OUT.stat().st_size)
