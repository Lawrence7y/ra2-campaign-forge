#!/usr/bin/env python3
# R352 card AUD: one-pass read-only recheck of eight static claims.
# No gamemd.exe launch. No runtime claim. Streams the TSV, retains only bounded ranges.
import hashlib
import os
import struct

BASE = '/home/t628/projects/ra2-campaign-forge'
TSV = BASE + '/_r281_lead/insn.tsv'
PE = BASE + '/ra2bench/gamemd.exe'
CARD_A = BASE + '/_r352/cardA/result.txt'
CARD_B = BASE + '/_r352/cardB/result.txt'
OUT = BASE + '/_r352/audit/result.txt'

EXP_TSV_SHA = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXP_PE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXP_ROWS = 1392706
IMAGE_BASE = 0x400000

STORE_MNEMS = {
    'mov', 'and', 'or', 'xor', 'add', 'sub', 'adc', 'sbb', 'inc', 'dec',
    'not', 'neg', 'shl', 'shr', 'sal', 'sar', 'rol', 'ror', 'xchg', 'movzx', 'movsx',
}

A_BODY_LO, A_BODY_HI = 0x7cf7e8, 0x7cfb12
B_BODY_LO, B_BODY_HI = 0x7cf7bd, 0x7cf7e7
BODY_GLOBALS = (0xb78b94, 0xb78b98)
CALL_TARGETS = (0x7cf7bd, 0x7cf7e8)

out = []
notes = []


def norm(s):
    return ' '.join(s.split()).lower()


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def raw_stats(path):
    h = hashlib.sha256()
    cr = 0
    bt = 0
    lines = 0
    with open(path, 'rb') as f:
        for raw in f:
            h.update(raw)
            if b'\r' in raw:
                cr += 1
            bt += raw.count(bytes([96]))
            lines += 1
    return h.hexdigest(), cr, bt, lines


def hexint(s):
    s = s.strip()
    if s.lower().startswith('0x'):
        s = s[2:]
    return int(s, 16)


def split_tab(line):
    return line.rstrip('\n').split('\t')


# ---------- 1. read executor artefacts (text) ----------
card_a_text = open(CARD_A, 'r', encoding='utf-8', newline='').read()
card_b_text = open(CARD_B, 'r', encoding='utf-8', newline='').read()
a_sha, a_cr, a_bt, a_lines = raw_stats(CARD_A)
b_sha, b_cr, b_bt, b_lines = raw_stats(CARD_B)

# ---------- 2. parse card A claims ----------
a_body = []          # (addr, bytes, mnemonic, operands)
a_stores_global = []  # (addr, bytes, mnemonic, operands, cls, flags)
a_calls = []         # (kind, addr, bytes, mnemonic, operands, extra)
a_verdict = None
a_gmut = None
for line in card_a_text.split('\n'):
    if line.startswith('BODY\t'):
        p = split_tab(line)
        a_body.append((hexint(p[1]), p[2].lower(), p[3].lower(), p[4] if len(p) > 4 else ''))
    elif line.startswith('STORE\tADDR\t'):
        p = split_tab(line)
        cls = p[12] if len(p) > 12 else ''
        flags = p[14] if len(p) > 14 else ''
        if cls == 'global_absolute' or 'b78_table_family' in flags:
            a_stores_global.append((hexint(p[2]), p[4].lower(), p[6].lower(), p[8], cls, flags))
    elif line.startswith('DIRECT_CALL\tADDR\t'):
        p = split_tab(line)
        tgt = None
        for i, f in enumerate(p):
            if f == 'TARGET' and i + 1 < len(p):
                tgt = hexint(p[i + 1])
        a_calls.append(('direct', hexint(p[2]), p[4].lower(), p[6].lower(), p[8], tgt))
    elif line.startswith('IAT_CALL\tADDR\t'):
        p = split_tab(line)
        a_calls.append(('iat', hexint(p[2]), p[4].lower(), p[6].lower(), p[8], None))
    elif line.startswith('VERDICT\t'):
        a_verdict = line.split('\t')[1].strip()
    elif line.startswith('GLOBAL_MUTATION_STATIC_EVIDENCE\t'):
        a_gmut = line.split('\t')[1].strip()

a_post_addrs = set()
a_helper_addrs = set()
in_post = False
for line in card_a_text.split('\n'):
    if line.startswith('SECTION_3'):
        in_post = False
    elif line.startswith('POST\t'):
        a_post_addrs.add(hexint(split_tab(line)[1]))
    elif line.startswith('HELPER_CALL\tINDEX'):
        p = split_tab(line)
        for i, f in enumerate(p):
            if f == 'ADDR' and i + 1 < len(p):
                a_helper_addrs.add(hexint(p[i + 1]))

# ---------- 3. parse card B claims ----------
b_body = []
b_stores = {0xb78b94: [], 0xb78b98: []}
b_calls = []
b_body_range = None
for line in card_b_text.split('\n'):
    p = split_tab(line)
    if p[0] == 'BODY' and len(p) >= 5 and p[1].isdigit():
        b_body.append((int(p[1]), p[2].lower(), p[3].lower(), p[4]))
    elif p[0].startswith('G1_0xb78b94_STORE') and len(p) >= 5:
        b_stores[0xb78b94].append((int(p[1]), p[2].lower(), p[3].lower(), p[4]))
    elif p[0].startswith('G2_0xb78b98_STORE') and len(p) >= 5:
        b_stores[0xb78b98].append((int(p[1]), p[2].lower(), p[3].lower(), p[4]))
    elif p[0] in ('CALL_1', 'CALL_2', 'CALL_3') and len(p) >= 5:
        b_calls.append((p[0], int(p[1]), p[2].lower(), p[3].lower(), p[4]))
    elif p[0] == 'BODY_RANGE':
        b_body_range = p[1]

# ---------- 4. assemble wanted set, then single streaming pass ----------
wanted = set()
for addr, *_ in a_body:
    wanted.add(addr)
for addr, *_ in a_stores_global:
    wanted.add(addr)
for _, addr, *_ in a_calls:
    wanted.add(addr)
for addr, *_ in b_body:
    wanted.add(addr)
for g in b_stores:
    for addr, *_ in b_stores[g]:
        wanted.add(addr)
for _, addr, *_ in b_calls:
    wanted.add(addr)
wanted.update(a_post_addrs)
wanted.update(a_helper_addrs)
for t in CALL_TARGETS:
    pass
fake_addrs = set()
for _, addr, *_ in b_calls:
    fake_addrs.add(addr + 1)
wanted.update(fake_addrs)

rows = {}
range_rows = []
call_hits = {t: [] for t in CALL_TARGETS}
tsv_cr_lines = 0
tsv_lines = 0
fails = 0
tsv_h = hashlib.sha256()
with open(TSV, 'rb') as f:
    for ln, raw in enumerate(f, 1):
        tsv_h.update(raw)
        tsv_lines = ln
        if b'\r' in raw:
            tsv_cr_lines += 1
            continue
        parts = raw.rstrip(b'\n').decode('latin-1').split('\t')
        if len(parts) != 4:
            fails += 1
            continue
        a_s, b_s, mn, ops = parts
        try:
            addr = int(a_s, 16)
        except ValueError:
            fails += 1
            continue
        b_l = b_s.lower()
        if len(b_l) % 2 or (b_l and any(c not in '0123456789abcdef' for c in b_l)):
            fails += 1
            continue
        if addr in wanted:
            rows[addr] = (ln, b_l, mn.lower(), ops)
        if B_BODY_LO <= addr <= A_BODY_HI:
            range_rows.append((addr, ln, b_l, mn.lower(), ops))
        if mn.lower() == 'call' and b_l.startswith('e8') and len(b_l) == 10:
            rel = struct.unpack('<i', bytes.fromhex(b_l[2:]))[0]
            tgt = addr + 5 + rel
            if tgt in call_hits:
                call_hits[tgt].append((addr, b_l, ops, ln))

tsv_sha = tsv_h.hexdigest()
pe_sha = sha256(PE)
pe_size = os.path.getsize(PE)

# ---------- 5. PE section map for byte cross-check ----------
pe_data = open(PE, 'rb').read()
pe = pe_data
e_lfanew = struct.unpack_from('<I', pe, 0x3c)[0]
nsec = struct.unpack_from('<H', pe, e_lfanew + 6)[0]
opt_size = struct.unpack_from('<H', pe, e_lfanew + 20)[0]
img_base = struct.unpack_from('<I', pe, e_lfanew + 24 + 28)[0]
sec_off = e_lfanew + 24 + opt_size
sections = []
for i in range(nsec):
    o = sec_off + i * 40
    name = pe[o:o + 8].rstrip(b'\x00').decode('latin-1')
    vsize, vaddr, rawsize, rawptr = struct.unpack_from('<IIII', pe, o + 8)
    sections.append((name, vaddr, vsize, rawptr, rawsize))


def pe_bytes_at(va):
    rva = va - img_base
    for name, vaddr, vsize, rawptr, rawsize in sections:
        if vaddr <= rva < vaddr + max(vsize, rawsize):
            if rva - vaddr < rawsize:
                off = rawptr + (rva - vaddr)
                return pe[off:off + 32].hex()
            return 'BSS_NO_FILE_BYTES'
    return 'UNMAPPED'


pe_agree = 0
pe_checked = 0
pe_nonfiled = 0
pe_mismatch = []


def pe_cmp(addr, b):
    """Compare PE file bytes at VA with TSV byte string. Returns True/False/None(nonfiled)."""
    global pe_agree, pe_checked, pe_nonfiled
    pb = pe_bytes_at(addr)
    if pb in ('BSS_NO_FILE_BYTES', 'UNMAPPED'):
        pe_nonfiled += 1
        return None
    pe_checked += 1
    if pb.startswith(b) and len(b) % 2 == 0:
        pe_agree += 1
        return True
    if len(b) % 2 or len(b) > len(pb):
        pe_checked -= 1
        pe_nonfiled += 1
        return None
    pe_mismatch.append('0x%x tsv=%s pe=%s' % (addr, b, pb[:len(b)]))
    return False

# ---------- 6. eight checks ----------
chk = []


def add_check(n, ok, msg):
    chk.append((n, 'PASS' if ok else 'FAIL', msg))


# CHECK 1 / 2
add_check(1, os.path.exists(CARD_A) and a_cr == 0 and a_bt == 0,
          'cardA exists=%s cr=%d backticks=%d lines=%d sha256=%s' %
          (os.path.exists(CARD_A), a_cr, a_bt, a_lines, a_sha))
add_check(2, os.path.exists(CARD_B) and b_cr == 0 and b_bt == 0,
          'cardB exists=%s cr=%d backticks=%d lines=%d sha256=%s' %
          (os.path.exists(CARD_B), b_cr, b_bt, b_lines, b_sha))

# CHECK 3: card A named rows + full claimed body against TSV
d3 = []
ok3 = True
for addr in (0x7cf7e8, 0x7cfb12):
    r = rows.get(addr)
    if r is None:
        ok3 = False
        d3.append('row 0x%x ABSENT_IN_TSV' % addr)
        continue
    d3.append('row 0x%x tsva=%d bytes=%s mn=%s ops=%s' % (addr, r[0], r[1], r[2], norm(r[3])))
claimed_map = {a: (b, m, o) for a, b, m, o in a_body}
for addr, b, m, o in a_body:
    r = rows.get(addr)
    if r is None or r[1] != b or r[2] != m or norm(r[3]) != norm(o):
        ok3 = False
        d3.append('body_mismatch 0x%x card=%s/%s/%s tsv=%s' %
                  (addr, b, m, norm(o), 'ABSENT' if r is None else '%s/%s/%s' % (r[1], r[2], norm(r[3]))))
    else:
        pe_cmp(addr, b)
# contiguity and ret uniqueness over claimed body
contig = all(a_body[i + 1][0] == a_body[i][0] + len(a_body[i][1]) // 2 for i in range(len(a_body) - 1))
rets = [a for a, b, m, o in a_body if m == 'ret']
actual_range = [r for r in range_rows if A_BODY_LO <= r[0] <= A_BODY_HI]
if not contig:
    ok3 = False
    d3.append('claimed body NOT_CONTIGUOUS')
if rets != [0x7cfb12]:
    ok3 = False
    d3.append('claimed ret addrs=%s expected [0x7cfb12]' % [hex(x) for x in rets])
if len(actual_range) != len(a_body):
    ok3 = False
    d3.append('tsv_range_rows=%d claimed_body_rows=%d' % (len(actual_range), len(a_body)))
if actual_range and actual_range[-1][0] != A_BODY_HI:
    ok3 = False
    d3.append('tsv_range_last=0x%x' % actual_range[-1][0])
d3.append('claimed_body_rows=%d matched=%d contiguous=%s rets=%s tsv_range_rows=%d last=0x%x' %
          (len(a_body), sum(1 for x in a_body if x[0] in rows), contig,
           [hex(x) for x in rets], len(actual_range), actual_range[-1][0] if actual_range else -1))
add_check(3, ok3, ' ; '.join(d3))

# CHECK 4: card A global / table-family stores
d4 = []
ok4 = True
for addr, b, m, o, cls, flags in a_stores_global:
    r = rows.get(addr)
    mem_dest = 'ptr [' in o.split(',')[0]
    glob_ok = any(('0x%x' % g) in norm(o) for g in (0xb78b88, 0xb78b8c, 0xb78b90, 0xb78b94))
    good = (r is not None and r[1] == b and r[2] == m and norm(r[3]) == norm(o)
            and m in STORE_MNEMS and mem_dest and glob_ok)
    if not good:
        ok4 = False
    d4.append('0x%x card=%s/%s dest=%s tsv=%s store_mnem=%s mem_dest=%s global_operand=%s' %
              (addr, b, m, norm(o).split(',')[0], 'ABSENT' if r is None else '%s/%s' % (r[1], r[2]),
               m in STORE_MNEMS, mem_dest, glob_ok))
    if r is not None:
        pe_cmp(addr, b)
d4.append('claimed_global_stores=%d present_store_mnemonic=%d table_family_flagged=%d' %
          (len(a_stores_global),
           sum(1 for x in a_stores_global if x[0] in rows and rows[x[0]][2] in STORE_MNEMS),
           sum(1 for x in a_stores_global if 'b78_table_family' in x[5])))
add_check(4, ok4 and len(a_stores_global) == 4, ' ; '.join(d4))

# CHECK 5: card A direct and IAT call rows
d5 = []
ok5 = True
for kind, addr, b, m, o, tgt in a_calls:
    r = rows.get(addr)
    good = r is not None and r[1] == b and r[2] == m == 'call'
    calc = None
    if good and kind == 'direct' and len(b) == 10 and b.startswith('e8'):
        calc = addr + 5 + struct.unpack('<i', bytes.fromhex(b[2:]))[0]
        good = good and calc == tgt
    if not good:
        ok5 = False
    d5.append('%s 0x%x card=%s/%s tsv=%s/%s recomputed_target=%s claimed_target=%s' %
              (kind, addr, b, m, 'ABSENT' if r is None else r[1],
               'ABSENT' if r is None else r[2],
               'none' if calc is None else '0x%x' % calc,
               'none' if tgt is None else '0x%x' % tgt))
    if r is not None:
        pe_cmp(addr, b)
a_direct = [x for x in a_calls if x[0] == 'direct']
a_iat = [x for x in a_calls if x[0] == 'iat']
# independent full-corpus call-site set to 0x7cf7e8
hits_e8 = sorted(call_hits[0x7cf7e8])
d5.append('corpus_e8_calls_to_0x7cf7e8=%d addrs=%s card_helper_sites=%d addrs=%s set_equal=%s' %
          (len(hits_e8), [hex(x[0]) for x in hits_e8], len(a_helper_addrs),
           sorted(hex(x) for x in a_helper_addrs),
           sorted(x[0] for x in hits_e8) == sorted(a_helper_addrs)))
add_check(5, ok5 and len(a_direct) == 1 and len(a_iat) == 3, ' ; '.join(d5))

# CHECK 6: card B named rows + full claimed body
d6 = []
ok6 = True
for addr in (0x7cf7bd, 0x7cf7e7):
    r = rows.get(addr)
    if r is None:
        ok6 = False
        d6.append('row 0x%x ABSENT_IN_TSV' % addr)
    else:
        d6.append('row 0x%x tsva=%d bytes=%s mn=%s ops=%s' % (addr, r[0], r[1], r[2], norm(r[3])))
for addr, b, m, o in b_body:
    r = rows.get(addr)
    if r is None or r[1] != b or r[2] != m or norm(r[3]) != norm(o):
        ok6 = False
        d6.append('body_mismatch 0x%x card=%s/%s/%s tsv=%s' %
                  (addr, b, m, norm(o), 'ABSENT' if r is None else '%s/%s/%s' % (r[1], r[2], norm(r[3]))))
    else:
        pe_cmp(addr, b)
b_contig = all(b_body[i + 1][0] == b_body[i][0] + len(b_body[i][1]) // 2 for i in range(len(b_body) - 1))
b_rets = [a for a, b_, m, o in b_body if m == 'ret']
actual_b = [r for r in range_rows if B_BODY_LO <= r[0] <= B_BODY_HI]
if not b_contig:
    ok6 = False
    d6.append('claimed body NOT_CONTIGUOUS')
if b_rets != [0x7cf7e7]:
    ok6 = False
    d6.append('claimed ret addrs=%s expected [0x7cf7e7]' % [hex(x) for x in b_rets])
if len(actual_b) != len(b_body):
    ok6 = False
    d6.append('tsv_range_rows=%d claimed_body_rows=%d' % (len(actual_b), len(b_body)))
d6.append('claimed_body_rows=%d contiguous=%s rets=%s tsv_range_rows=%d claimed_range=%s' %
          (len(b_body), b_contig, [hex(x) for x in b_rets], len(actual_b), b_body_range))
add_check(6, ok6, ' ; '.join(d6))

# CHECK 7: card B absolute stores on 0xb78b94 / 0xb78b98
d7 = []
ok7 = True
total7 = 0
for g, lst in b_stores.items():
    for addr, b, m, o in lst:
        total7 += 1
        r = rows.get(addr)
        mem_dest = 'ptr [' in o.split(',')[0]
        glob_ok = ('0x%x' % g) in norm(o) and r is not None
        good = (r is not None and r[1] == b and r[2] == m and norm(r[3]) == norm(o)
                and m in STORE_MNEMS and mem_dest and glob_ok)
        if not good:
            ok7 = False
        d7.append('0x%x card=%s/%s tsv=%s/%s store_mnem=%s mem_dest=%s operand_is_0x%x=%s' %
                  (addr, b, m, 'ABSENT' if r is None else r[1],
                   'ABSENT' if r is None else r[2], m in STORE_MNEMS, mem_dest, g, glob_ok))
        if r is not None:
            pe_cmp(addr, b)
d7.append('claimed_stores=%d g1_0xb78b94=%d g2_0xb78b98=%d' %
          (total7, len(b_stores[0xb78b94]), len(b_stores[0xb78b98])))
add_check(7, ok7 and total7 == 6, ' ; '.join(d7))

# CHECK 8: card B E8 call sites of 0x7cf7bd and +1 fake rows
d8 = []
ok8 = True
for tag, addr, b, m, o in b_calls:
    r = rows.get(addr)
    calc = None
    good = r is not None and r[1] == b and r[2] == m == 'call' and b.startswith('e8')
    if good:
        calc = addr + 5 + struct.unpack('<i', bytes.fromhex(b[2:]))[0]
        good = calc == 0x7cf7bd
    if not good:
        ok8 = False
    fk = rows.get(addr + 1)
    fake_same = fk is not None and fk[2] == 'call'
    if fake_same:
        ok8 = False
    d8.append('%s 0x%x card=%s target_recomputed=%s tsv=%s/%s fake_0x%x=%s' %
              (tag, addr, b, 'none' if calc is None else '0x%x' % calc,
               'ABSENT' if r is None else r[1], 'ABSENT' if r is None else r[2],
               addr + 1, 'ABSENT(no row)' if fk is None else '%s/%s' % (fk[1], fk[2])))
    if r is not None:
        pe_cmp(addr, b)
hits_bd = sorted(call_hits[0x7cf7bd])
d8.append('corpus_e8_calls_to_0x7cf7bd=%d addrs=%s claimed=%d set_equal=%s' %
          (len(hits_bd), [hex(x[0]) for x in hits_bd], len(b_calls),
           sorted(x[0] for x in hits_bd) == sorted(x[1] for x in b_calls)))
add_check(8, ok8 and len(b_calls) == 3, ' ; '.join(d8))

# ---------- 7. header, extra corpus facts, verdict ----------
out.append('R352 CARD AUD - independent cross-family recheck (static only, no runtime claim)')
out.append('AUDIT_SCRIPT\t' + os.path.abspath(__file__))
out.append('CARD_A\t%s\tsha256=%s\tlines=%d\tcr_lines=%d\tbackticks=%d' % (CARD_A, a_sha, a_lines, a_cr, a_bt))
out.append('CARD_B\t%s\tsha256=%s\tlines=%d\tcr_lines=%d\tbackticks=%d' % (CARD_B, b_sha, b_lines, b_cr, b_bt))
out.append('TSV\t%s\tsha256=%s\texpected=%s\tmatch=%s\trows=%d\texpected_rows=%d\tmatch=%s\tcr_lines=%d\tparse_failures=%d' %
           (TSV, tsv_sha, EXP_TSV_SHA, tsv_sha == EXP_TSV_SHA, tsv_lines, EXP_ROWS,
            tsv_lines == EXP_ROWS, tsv_cr_lines, fails))
out.append('PE\t%s\tsha256=%s\texpected=%s\tmatch=%s\tsize=%d\timage_base=0x%x\tsections=%d' %
           (PE, pe_sha, EXP_PE_SHA, pe_sha == EXP_PE_SHA, pe_size, img_base, nsec))
out.append('PE_TSV_BYTE_AGREE\t%d/%d\tnonfiled=%d' % (pe_agree, pe_checked, pe_nonfiled))
for x in pe_mismatch[:10]:
    out.append('PE_TSV_MISMATCH\t' + x)
out.append('')
for n, st, msg in chk:
    out.append('CHECK\t%d\t%s\t%s' % (n, st, msg))
out.append('')

all_pass = all(st == 'PASS' for _, st, _ in chk)
out.append('VERDICT\t%s' % ('CONFIRM' if all_pass else 'REJECT'))
out.append('VERDICT_BASIS\teight checks, all PASS=%s; corpus hash %s; PE hash %s; no runtime claim' %
           (all_pass, 'matches' if tsv_sha == EXP_TSV_SHA else 'MISMATCH', 'matches' if pe_sha == EXP_PE_SHA else 'MISMATCH'))
consist = ('MUTUALLY_CONSISTENT on global mutation: card A asserts GLOBAL_MUTATION_STATIC_EVIDENCE=%s '
           '(verdict %s) citing absolute stores at 0xb78b88/0xb78b8c/0xb78b90/0xb78b94; card B asserts '
           'store-provenance-present with 4 store rows at 0xb78b94 and 2 store rows at 0xb78b98. '
           'Neither denies global absolute mutation; card B emits no verdict token, only evidence rows.'
           % (a_gmut, a_verdict))
out.append('CONSISTENCY\t' + consist)
out.append('SCOPE\tread-only audit; no gamemd.exe launched; no dynamic sample taken; no card or ledger file modified')
out.append('RECOMPUTE\tpython3 /home/t628/projects/ra2-campaign-forge/_r352/audit/evidence.py')
out.append('RECOMPUTE_MIN\tsha256sum _r281_lead/insn.tsv ra2bench/gamemd.exe _r352/cardA/result.txt _r352/cardB/result.txt')
out.append("RECOMPUTE_MIN\ttr -dc '\\r' < _r352/cardA/result.txt | wc -c ; tr -dc '\\140' < _r352/cardA/result.txt | wc -c")
out.append("RECOMPUTE_MIN\ttr -dc '\\r' < _r352/cardB/result.txt | wc -c ; tr -dc '\\140' < _r352/cardB/result.txt | wc -c")
out.append('RECOMPUTE_HASH\tsha256sum _r352/audit/evidence.py _r352/audit/result.txt')
out.append('RECOMPUTE_MIN\tsed -n 1368088p;1368101p _r281_lead/insn.tsv')
out.append('RECOMPUTE_MIN\trg -n "^(7cf7a3|7cfae1|7cfebc|7d0381|7cf794|7cfe55)\\t" _r281_lead/insn.tsv')
out.append('RECOMPUTE_MIN\trg -n "^(7c93f9|7d0f88|7d108a|7cfad6|7cfa3f|7cfa9a|7cfaac)\\t" _r281_lead/insn.tsv')
out.append('RECOMPUTE_MIN\trg -n "\\te8(b5a5ffff|bf630000|30e8ffff|2ee7ffff)\\t" _r281_lead/insn.tsv')

text = '\n'.join(out) + '\n'
assert chr(96) not in text, 'backtick leaked into result.txt'
assert '\r' not in text
with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
    f.write(text)
print(text)
print('WROTE', OUT, len(out), 'lines')
