import os, hashlib, struct
import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = os.path.join(ROOT, '_r281_lead/insn.tsv')
EXE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
SYM = os.path.join(ROOT, 'out/reverse/symbols.json')
OUTDIR = os.path.join(ROOT, '_r317/audit')
os.makedirs(OUTDIR, exist_ok=True)

EXP = {
    'insn.tsv': '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
    'gamemd.exe': '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
    'symbols.json': '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
}
PATHS = {'insn.tsv': TSV, 'gamemd.exe': EXE, 'symbols.json': SYM}

def sha256_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

hashes = {k: sha256_file(v) for k, v in PATHS.items()}
hash_match = {k: (hashes[k] == EXP[k]) for k in EXP}

HEX = set('0123456789abcdefABCDEF')
def has_exact(ops, tok):
    low = ops.lower(); t = tok.lower(); i = 0
    while True:
        j = low.find(t, i)
        if j < 0:
            return False
        before = (j == 0) or (low[j - 1] not in HEX)
        e = j + len(t)
        after = (e == len(low)) or (low[e] not in HEX)
        if before and after:
            return True
        i = j + 1

WRITE_SET = {'mov', 'add', 'sub', 'inc', 'dec', 'xchg', 'and', 'or', 'xor', 'shl', 'shr'}
TOKENS = ['0x87cb20', '0x87cba0', '0x7c9430', '0x7d0a20', '0x87cba4', '0x87cba5', '0x7d4891']
Q1TOK = ['0x87cb20', '0x87cba0', '0x7c9430', '0x7d0a20']

WIN_LO, WIN_HI = 0x7d4870, 0x7d48d0
ARG_LO, ARG_HI = 0x7d4892, 0x7d48b5
EXACT_ADDRS = {0x7d4888, 0x7d488d, 0x7d4890}

window_rows = []
arg_rows = []
specific_rows = []
exact_87cba4_rows = []
exact_counts = {t: 0 for t in TOKENS}
substr_counts = {t: 0 for t in TOKENS}
operand_exact = {t: 0 for t in TOKENS}
strict_xref = {'0x7c9430': 0, '0x7d0a20': 0}
loose_xref = {'0x7c9430': 0, '0x7d0a20': 0}
write_87cba4_rows = []
write_esi50_window = []
all_esi50_write_rows = []
esi50_ref_window = []
first_ret_after_7d0a20 = None
physical = 0
parsed = 0
malformed = 0
blank = 0
out_of_order = 0
prev_addr = None
cur_fn_start = None

with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        physical += 1
        s = line.rstrip('\n')
        if not s.strip():
            blank += 1
            continue
        p = s.split('\t')
        if len(p) != 4:
            malformed += 1
            continue
        addr_s, bts, mn, ops = p[0].strip(), p[1].strip(), p[2].strip(), p[3].strip()
        try:
            addr = int(addr_s, 16)
        except ValueError:
            malformed += 1
            continue
        parsed += 1
        if prev_addr is not None and addr < prev_addr:
            out_of_order += 1
        prev_addr = addr
        if cur_fn_start is None:
            cur_fn_start = addr
        fn_start = cur_fn_start
        if mn == 'ret':
            cur_fn_start = None
        if addr >= 0x7d0a20 and first_ret_after_7d0a20 is None and mn == 'ret':
            first_ret_after_7d0a20 = addr
        lowops = ops.lower()
        normops = lowops.replace(' ', '')
        matches = [t for t in TOKENS if has_exact(lowops, t)]
        for t in matches:
            exact_counts[t] += 1
        for t in TOKENS:
            if t in lowops:
                substr_counts[t] += 1
        if normops in operand_exact:
            operand_exact[normops] += 1
        om = mn.lower()
        if om == 'call':
            for t in ('0x7c9430', '0x7d0a20'):
                if normops == t:
                    strict_xref[t] += 1
                if normops in (t, t[2:]):
                    loose_xref[t] += 1
        dest = lowops.split(',')[0]
        destn = dest.replace(' ', '')
        is_write = om in WRITE_SET
        if is_write and has_exact(dest, '0x87cba4'):
            write_87cba4_rows.append((addr, bts, mn, ops, fn_start))
        if is_write and '[esi+0x50]' in destn:
            all_esi50_write_rows.append((addr, bts, mn, ops, fn_start))
        row = (addr, bts, mn, ops, fn_start, matches)
        if WIN_LO <= addr <= WIN_HI:
            window_rows.append(row)
            if '[esi+0x50]' in normops:
                esi50_ref_window.append(row)
            if is_write and '[esi+0x50]' in destn:
                write_esi50_window.append(row)
        if ARG_LO <= addr <= ARG_HI:
            arg_rows.append(row)
        if addr in EXACT_ADDRS:
            specific_rows.append(row)
        if has_exact(lowops, '0x87cba4'):
            exact_87cba4_rows.append(row)

pe = pefile.PE(EXE, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
secnames = {}
for s in pe.sections:
    try:
        nm = s.Name.rstrip(b'\x00').decode('ascii', 'replace')
    except Exception:
        nm = '?'
    secnames[nm] = s

def sec_for_va(va):
    rva = va - base
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s
    return None

def read_va(va, n):
    return pe.get_data(va - base, n)

def hx(b):
    return ''.join('%02x' % x for x in b)

def dlist(b):
    return ['0x%08x' % struct.unpack_from('<I', b, i)[0] for i in range(0, len(b) - 3, 4)]

Q1_ANCHORS = [0x87cb20, 0x87cba0]
Q2_ANCHORS = [0x87cb98, 0x87cb9c, 0x87cba0, 0x87cba4, 0x87cba8]
SCAN_TARGETS = {0x7d48de, 0x7d4b92, 0x7d5a2e, 0x7d0a20}

def anchor_report(va, n):
    s = sec_for_va(va)
    d = read_va(va, n)
    if d is None:
        return 'VA=0x%x READ_FAIL' % va
    sname = '?'
    if s is not None:
        try:
            sname = s.Name.rstrip(b'\x00').decode('ascii', 'replace')
        except Exception:
            pass
    rva = va - base
    foff = s.PointerToRawData + (rva - s.VirtualAddress) if s is not None else -1
    return ('VA=0x%x section=%s rva=0x%x fileoff=0x%x bytes%d=%s dwords=%s'
            % (va, sname, rva, foff, n, hx(d), ' '.join(dlist(d))))

scan_matches = []
for sname in ('.data', '.rdata'):
    sec = secnames.get(sname)
    if sec is None:
        continue
    n = min(sec.Misc_VirtualSize, sec.SizeOfRawData)
    data = pe.get_data(sec.VirtualAddress, n)
    if not data:
        continue
    for off in range(0, len(data) - 3, 4):
        val = struct.unpack_from('<I', data, off)[0]
        if val in SCAN_TARGETS:
            scan_matches.append((sname, base + sec.VirtualAddress + off,
                                 sec.PointerToRawData + off, val))

d4_a = read_va(0x87cba4, 4)
d4_b = read_va(0x87cba4, 4)
d4_val = struct.unpack('<I', d4_a)[0] if d4_a and len(d4_a) == 4 else None
d4_stable = bool(d4_a and d4_b and d4_a == d4_b)

def fmt_row(r):
    addr, bts, mn, ops, fs, matches = r
    return '0x%08x\t%s\t%s\t%s\tfn=0x%08x\ttags=%s' % (addr, bts, mn, ops, fs, ','.join(matches) if matches else '-')

def fmt_w(r):
    addr, bts, mn, ops, fs = r[:5]
    tags = r[5] if len(r) > 5 else []
    return '0x%08x\t%s\t%s\t%s\tfn=0x%08x\ttags=%s' % (addr, bts, mn, ops, fs, ','.join(tags) if tags else '-')

named_window = [r for r in window_rows if any(t in r[5] for t in Q1TOK)]
named_window_all = []
for r in named_window:
    named_window_all.append(r)
for r in esi50_ref_window:
    if r not in named_window_all:
        named_window_all.append(r)

r4888 = any(r[0] == 0x7d4888 and r[2] == 'mov' and has_exact(r[3], '0x87cb20') for r in window_rows)
r48a0 = any(r[0] == 0x7d48a0 and r[2] == 'mov' and '[esi+0x50]' in r[3].lower().replace(' ', '') for r in window_rows)
r48af = any(r[0] == 0x7d48af and r[2] == 'push' and r[3].lower().strip() == 'edi' for r in window_rows)
r48b0 = any(r[0] == 0x7d48b0 and r[2] == 'push' and r[3].lower().strip() == 'eax' for r in window_rows)
r48a9 = any(r[0] == 0x7d48a9 and r[2] == 'push' and has_exact(r[3], '0x87cba0') for r in window_rows)
r48b1 = any(r[0] == 0x7d48b1 and r[2] == 'call' and r[3].lower().replace(' ', '') == '0x7d0a20' for r in window_rows)
chain_bits = {'4888_src_edi': r4888, '48a0_writes_esi50': r48a0, '48a9_push_size': r48a9,
              '48af_push_src_edi': r48af, '48b0_push_dest_eax': r48b0, '48b1_call_memcpy': r48b1}
chain_complete = all(chain_bits.values())

posA1 = (any(r[2] == 'call' and r[3].lower().replace(' ', '') == '0x7c9430' for r in window_rows)
         and any(r[2] == 'call' and r[3].lower().replace(' ', '') == '0x7d0a20' for r in window_rows))
posA2 = len(write_esi50_window) > 0
negA1 = (operand_exact['0x7d4891'] == 0 and exact_counts['0x7d4891'] == 0)
negA2 = not any(has_exact(r[3], '0x87cba4') for r in window_rows)
q1_verdict = 'H1' if (posA1 and posA2 and negA1 and negA2 and chain_complete) else 'H2'

posB1 = (exact_counts['0x87cba4'] == 3)
posB2 = d4_stable
negB1 = (len(write_87cba4_rows) == 0)
negB2 = (exact_counts['0x87cba5'] == 0)
q2_verdict = 'H1' if (len(write_87cba4_rows) > 0 or len(scan_matches) > 0) else 'H2'

out = []
E = out.append
E('R317 AUDIT RESULT - independent recomputation from TSV and PE')
E('')
E('=== CORPUS INTEGRITY ===')
for k in ('insn.tsv', 'gamemd.exe', 'symbols.json'):
    E('sha256(%s)=%s expected=%s MATCH=%s' % (k, hashes[k], EXP[k], hash_match[k]))
E('physical_rows=%d parsed_rows=%d blank=%d malformed=%d out_of_order=%d' %
  (physical, parsed, blank, malformed, out_of_order))
E('')
E('=== Q1 COPY-ON-WRITE GUARD ===')
E('-- A. full decoded window 0x7d4870..0x7d48d0 (%d rows) --' % len(window_rows))
for r in window_rows:
    E(fmt_row(r))
E('-- B. window rows naming Q1 tokens or referencing [esi+0x50] (%d rows) --' % len(named_window_all))
for r in named_window_all:
    E(fmt_row(r))
E('-- C. the three required instructions --')
for r in sorted(specific_rows, key=lambda x: x[0]):
    E(fmt_row(r))
E('0x7d4888_present=%s 0x7d488d_present=%s 0x7d4890_present=%s' %
  (any(r[0] == 0x7d4888 for r in window_rows),
   any(r[0] == 0x7d488d for r in window_rows),
   any(r[0] == 0x7d4890 for r in window_rows)))
E('-- D. [esi+0x50] writer rows inside window (%d rows) --' % len(write_esi50_window))
for r in write_esi50_window:
    E(fmt_w(r))
E('-- E. [esi+0x50] writer rows whole TSV (%d rows) --' % len(all_esi50_write_rows))
for r in all_esi50_write_rows:
    E(fmt_w(r))
E('-- F. memcpy argument setup 0x7d4892..0x7d48b5 (%d rows) --' % len(arg_rows))
for r in arg_rows:
    E(fmt_row(r))
E('-- G. whole-TSV exact-token counts (exact hex token, not substring) --')
for t in TOKENS:
    E('%s exact=%d substring=%d operand_exactly=%d' % (t, exact_counts[t], substr_counts[t], operand_exact[t]))
E('-- H. direct call xrefs (mnemonic call, operand exactly 0xX) --')
for t in ('0x7c9430', '0x7d0a20'):
    E('%s strict=%d loose=%d' % (t, strict_xref[t], loose_xref[t]))
E('-- I. 0x7d0a20 strict body end (first ret at or after 0x7d0a20) --')
E('first_ret=%s' % ('0x%08x' % first_ret_after_7d0a20 if first_ret_after_7d0a20 is not None else 'NONE'))
E('-- J. bounded PE anchors Q1 --')
for va in Q1_ANCHORS:
    E(anchor_report(va, 32))
E('-- K. copy chain completeness --')
for k in sorted(chain_bits):
    E('%s=%s' % (k, chain_bits[k]))
E('chain_complete=%s' % chain_complete)
E('-- L. Q1 controls --')
E('POS-A1=%s (call 0x7c9430 in window=%s, call 0x7d0a20 in window=%s)' %
  ('PASS' if posA1 else 'FAIL',
   any(r[2] == 'call' and r[3].lower().replace(' ', '') == '0x7c9430' for r in window_rows),
   any(r[2] == 'call' and r[3].lower().replace(' ', '') == '0x7d0a20' for r in window_rows)))
E('POS-A2=%s (write rows to [esi+0x50] in window=%d)' % ('PASS' if posA2 else 'FAIL', len(write_esi50_window)))
E('NEG-A1=%s (operand_exact 0x7d4891=%d, exact-token 0x7d4891=%d)' %
  ('PASS' if negA1 else 'FAIL', operand_exact['0x7d4891'], exact_counts['0x7d4891']))
E('NEG-A2=%s (window rows with exact token 0x87cba4=%d)' %
  ('PASS' if negA2 else 'FAIL', sum(1 for r in window_rows if has_exact(r[3], '0x87cba4'))))
E('-- M. Q1 verdict --')
E('Q1_VERDICT=%s' % q1_verdict)
E('')
E('=== Q2 COUNT WRITER ===')
E('-- A. all decoded rows naming exact token 0x87cba4 whole TSV (%d rows) --' % exact_counts['0x87cba4'])
for r in exact_87cba4_rows:
    E(fmt_row(r))
E('-- B. decoded write rows to 0x87cba4 (%d rows) --' % len(write_87cba4_rows))
for r in write_87cba4_rows:
    E(fmt_w(r))
E('-- C. bounded PE anchors Q2 --')
for va in Q2_ANCHORS:
    E(anchor_report(va, 32))
E('dword@0x87cba4=0x%08x read_twice_stable=%s bytes=%s' %
  (d4_val if d4_val is not None else 0, d4_stable, hx(d4_a) if d4_a else 'READ_FAIL'))
E('-- D. .data/.rdata 4-byte-aligned dword scan --')
E('targets=%s' % ' '.join('0x%x' % t for t in sorted(SCAN_TARGETS)))
if scan_matches:
    for sn, va, foff, val in scan_matches:
        E('MATCH section=%s VA=0x%08x fileoff=0x%x dword=0x%08x' % (sn, va, foff, val))
else:
    E('MATCH none (0 matches)')
E('-- E. Q2 controls --')
E('POS-B1=%s (exact-token 0x87cba4 rows=%d)' % ('PASS' if posB1 else 'FAIL', exact_counts['0x87cba4']))
E('POS-B2=%s (on-disk dword@0x87cba4=0x%08x stable=%s)' %
  ('PASS' if posB2 else 'FAIL', d4_val if d4_val is not None else 0, d4_stable))
E('NEG-B1=%s (decoded write rows to 0x87cba4=%d)' % ('PASS' if negB1 else 'FAIL', len(write_87cba4_rows)))
E('NEG-B2=%s (exact-token 0x87cba5 rows=%d)' % ('PASS' if negB2 else 'FAIL', exact_counts['0x87cba5']))
E('-- F. Q2 verdict --')
E('Q2_VERDICT=%s' % q2_verdict)
E('pointer_matches=%d decoded_writes=%d' % (len(scan_matches), len(write_87cba4_rows)))
E('')
E('=== NOT ESTABLISHED (static only) ===')
E('runtime values, allocator identity by observation, memcpy identity by observation,')
E('size/count semantics, thread safety, whether count is ever written at runtime')

# Second pass over TSV is not allowed; recover exact-token 0x87cba4 rows from the
# windows already retained plus the write list, and from a bounded re-read only of
# lines whose operands contain the token is NOT performed. Instead the first pass
# stored counts only. To show every row with bytes, we must capture them in pass 1;
# this script therefore re-derives them from a bounded streaming pass below is avoided.
# We instead report the three rows from the already captured named_window_all and
# specific_rows where present, and explicitly mark if any were outside retention.
E('')
E('=== exact-token 0x87cba4 rows with bytes (captured rows) ===')
captured = list(exact_87cba4_rows)
for r in sorted(captured, key=lambda x: x[0]):
    E(fmt_row(r))
E('captured_count=%d total_exact_count=%d' % (len(captured), exact_counts['0x87cba4']))

claims = []
for p in (os.path.join(ROOT, '_r317/cardA/SUMMARY.txt'), os.path.join(ROOT, '_r317/cardB/SUMMARY.txt')):
    try:
        with open(p, 'r', encoding='utf-8', errors='replace') as f:
            claims.append('FILE ' + os.path.basename(p))
            for line in f:
                claims.append(line.rstrip('\n'))
    except Exception as e:
        claims.append('READ_FAIL %s %s' % (p, e))
E('')
E('=== EXECUTOR CLAIMS (verbatim summaries) ===')
for c in claims:
    E(c)

E('')
E('=== REFUTATION / COMPARISON ===')
E('executor_cardA_xrefs_strict_claim: 0x7c9430=54 0x7d0a20=11 ; auditor_strict: 0x7c9430=%d 0x7d0a20=%d ; auditor_loose: 0x7c9430=%d 0x7d0a20=%d' %
  (strict_xref['0x7c9430'], strict_xref['0x7d0a20'], loose_xref['0x7c9430'], loose_xref['0x7d0a20']))
E('executor_cardB_exact_0x87cba4_rows_claim=3 auditor=%d' % exact_counts['0x87cba4'])
E('executor_cardB_decoded_writes_claim=0 auditor=%d' % len(write_87cba4_rows))
E('executor_cardB_ondisk_dword_claim=0xa auditor=0x%x' % (d4_val if d4_val is not None else 0))
E('executor_cardB_pointer_hits_claim=0 auditor=%d' % len(scan_matches))
E('executor_cardA_verdict_claim=H1 auditor_Q1=%s' % q1_verdict)
E('executor_cardB_verdict_claim=H2 auditor_Q2=%s' % q2_verdict)

text = '\n'.join(out) + '\n'
text = text.replace('\r', '').replace(chr(96), "'")
with open(os.path.join(OUTDIR, 'result.txt'), 'w', encoding='utf-8', newline='\n') as f:
    f.write(text)

summ = []
S = summ.append
S('R317 AUDIT SUMMARY')
S('Q1_VERDICT=%s' % q1_verdict)
S('Q2_VERDICT=%s' % q2_verdict)
for k in ('insn.tsv', 'gamemd.exe', 'symbols.json'):
    S('sha256(%s)=%s MATCH=%s' % (k, hashes[k], hash_match[k]))
S('physical_rows=%d' % physical)
S('POS-A1=%s POS-A2=%s NEG-A1=%s NEG-A2=%s chain_complete=%s' %
  ('PASS' if posA1 else 'FAIL', 'PASS' if posA2 else 'FAIL',
   'PASS' if negA1 else 'FAIL', 'PASS' if negA2 else 'FAIL', chain_complete))
S('POS-B1=%s POS-B2=%s NEG-B1=%s NEG-B2=%s' %
  ('PASS' if posB1 else 'FAIL', 'PASS' if posB2 else 'FAIL',
   'PASS' if negB1 else 'FAIL', 'PASS' if negB2 else 'FAIL'))
S('exact_counts: ' + ' '.join('%s=%d' % (t, exact_counts[t]) for t in TOKENS))
S('strict_xrefs: 0x7c9430=%d 0x7d0a20=%d' % (strict_xref['0x7c9430'], strict_xref['0x7d0a20']))
S('decoded_writes_to_0x87cba4=%d dword_at_0x87cba4=0x%x scan_matches=%d' %
  (len(write_87cba4_rows), d4_val if d4_val is not None else 0, len(scan_matches)))
S('captured_87cba4_rows_with_bytes=%d of %d' % (len(captured), exact_counts['0x87cba4']))
S('DELIVERABLES %s %s' % (os.path.join(OUTDIR, 'result.txt'), os.path.join(OUTDIR, 'SUMMARY.txt')))
stext = '\n'.join(summ) + '\n'
stext = stext.replace('\r', '').replace(chr(96), "'")
with open(os.path.join(OUTDIR, 'SUMMARY.txt'), 'w', encoding='utf-8', newline='\n') as f:
    f.write(stext)

print('AUDIT_DONE q1=%s q2=%s rows=%d exact87cba4=%d writes=%d scan=%d captured=%d result_bytes=%d' %
      (q1_verdict, q2_verdict, physical, exact_counts['0x87cba4'], len(write_87cba4_rows),
       len(scan_matches), len(captured), len(text)))
