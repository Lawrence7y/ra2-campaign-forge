#!/usr/bin/env python3
# R298FN2-AUD: independent auditor recomputation (no executor results used).
# Streams insn.tsv once; decodes E8 rel32 edges from TSV bytes; computes
# ret-bounded strict bodies under first-real-instruction convention; counts
# body patterns; censuses global operands; maps PE bytes section-aware.
# Emits numbers and assertions only. Writes audit_out.txt, hashes it, appends.
import hashlib
import os
import struct
import sys

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
PE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
OUT = os.path.join(ROOT, 'lead', 'next_re_20261117_r14', '_r298', 'audit', 'audit_out.txt')
EXPECT_TSV_SHA = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECT_PE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECT_ROWS = 1392706
IB = 0x400000

TARGETS = [0x7CA090, 0x7CBE1C]
FAKE_TARGETS = [0x7CA091, 0x7CBE1D]
BODY_ANCHORS = [0x7CA090, 0x7CBE1C, 0x7C970C]
GL_REAL = [0xB78BC0, 0xB78BBC]
GL_FAKE = [0xB78BC1, 0xB78BBD]
CENSUS_ANCHORS = [0x7C970C, 0x7C979C, 0x7CBE1C, 0x7CBEC1]
VT_LITS = [0x7E195C, 0x7EDFAC, 0x7F108C]
IAT_SLOTS = {0x7E127C: 'HeapFree', 0x7E1278: 'HeapAlloc',
             0x7E12A0: 'HeapSize', 0x7E1190: 'HeapDestroy',
             0x7E11A4: 'IAT_7e11a4', 0x7E11B0: 'IAT_7e11b0',
             0x7E1214: 'IAT_7e1214'}


def out(lines):
    return lines


L = []


def P(s=''):
    L.append(str(s))


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def parse_imm(tok):
    tok = tok.strip().rstrip(',')
    if tok.startswith('0x') or tok.startswith('0X'):
        try:
            return int(tok, 16)
        except ValueError:
            return None
    if tok.isdigit():
        return int(tok, 10)
    return None


# ---------- manual section-aware PE mapping ----------
blob = open(PE, 'rb').read()
e_lfanew = struct.unpack_from('<I', blob, 0x3C)[0]
assert blob[e_lfanew:e_lfanew + 4] == b'PE\0\0'
nfh = e_lfanew + 4
nsec = struct.unpack_from('<H', blob, nfh + 2)[0]
size_opt = struct.unpack_from('<H', blob, nfh + 16)[0]
opt = nfh + 20
image_base = struct.unpack_from('<I', blob, opt + 28)[0]
secs = []
sh = opt + size_opt
for i in range(nsec):
    b = sh + 40 * i
    name = blob[b:b + 8].rstrip(b'\0').decode('ascii', 'replace')
    vsize, vaddr, rawsize, rawptr = struct.unpack_from('<IIII', blob, b + 8)
    secs.append((name, vaddr, vsize, rawsize, rawptr))


def va2off(va):
    rva = va - image_base
    for name, va0, vsize, rawsize, rawptr in secs:
        span = max(vsize, rawsize)
        if va0 <= rva < va0 + span:
            off = rawptr + (rva - va0)
            if 0 <= off < len(blob):
                return off, name
    return None, None


def pe_bytes(va, n):
    off, name = va2off(va)
    if off is None:
        return b'', None
    return blob[off:off + n], name


# ---------- single TSV streaming pass ----------
rows = []                 # (addr, bytes, mnemonic, operands) for addresses of interest
row_count = 0
malformed = 0
e8_all = []               # (src, bytes_hex, target) for every decoded E8 rel32
edge_targets = set(TARGETS + FAKE_TARGETS)
edges = {t: [] for t in edge_targets}
glob_ops = {g: [] for g in GL_REAL + GL_FAKE}   # (addr, evidence line)
ret_rows = set()

with open(TSV, encoding='utf-8', errors='replace') as f:
    for line in f:
        row_count += 1
        p = line.rstrip('\r\n').split('\t')
        if len(p) < 4:
            malformed += 1
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            malformed += 1
            continue
        bl, m, o = p[1], p[2], p[3]
        keep = (0x7C9600 <= a <= 0x7CA400 or 0x7CBE00 <= a <= 0x7CBEF0
                or 0x7CFAC0 <= a <= 0x7CFB00)
        if keep:
            rows.append((a, bl, m, o))
        if m in ('ret', 'retn', 'retf'):
            ret_rows.add(a)
        # exact decoded E8 rel32 edge: bytes field begins e8 + 8 hex digits
        if len(bl) == 10 and bl[:2].lower() == 'e8':
            try:
                rel = struct.unpack('<i', bytes.fromhex(bl[2:]))[0]
                tgt = (a + 5 + rel) & 0xFFFFFFFF
            except (ValueError, struct.error):
                tgt = None
            if tgt is not None:
                e8_all.append((a, bl.lower(), tgt))
                if tgt in edge_targets:
                    edges[tgt].append((a, bl.lower(), m, o))
        # global operand census: exact token 0xb78bc0 / 0xb78bbc / fakes
        low = o.lower()
        for g in glob_ops:
            for form in ('0x%x' % g, '%08x' % g):
                if form in low:
                    glob_ops[g].append((a, '%08x\t%s\t%s\t%s' % (a, bl, m, o)))
                    break

rows.sort(key=lambda r: r[0])
by_addr = {}
for r in rows:
    by_addr.setdefault(r[0], []).append(r)
body_rows = [r for r in rows if 0x7C9600 <= r[0] < 0x7CA400]


def first_instr_rows(start):
    for a, bl, m, o in body_rows:
        if a == start:
            return True
        if a > start:
            # strict first-real-instruction: TSV row must exist exactly at start
            return False
    return False


def strict_body(start):
    if start not in by_addr:
        return []
    seq = [r for r in rows if r[0] >= start]
    body = []
    for r in seq:
        body.append(r)
        if r[2] in ('ret', 'retn', 'retf'):
            break
    return body


bodies = {a: strict_body(a) for a in BODY_ANCHORS + CENSUS_ANCHORS}


def body_span(body):
    if not body:
        return None
    start = body[0][0]
    end = body[-1][0]
    n = len(body)
    nbytes = sum(len(r[1]) // 2 for r in body)
    return start, end, n, nbytes


def pattern_counts(body):
    gw, gr = [], []
    e8c, ind, repmov, copyloop, subesp = [], [], [], [], []
    vt_stores = []
    w5518 = []
    for a, bl, m, o in body:
        low = o.lower()
        # global writes / reads (real globals only): dest left of comma => write
        for g in GL_REAL:
            forms = ('0x%x' % g, '%08x' % g)
            if any(fm in low for fm in forms):
                # x86 Intel syntax: destination is the LEFT operand.
                # A global is a write only when it appears in the destination
                # operand of a storing instruction (e.g. mov [g], reg).
                dest = low.split(',')[0].strip() if ',' in low else low.strip()
                is_write = (m in ('mov', 'movq', 'add', 'sub', 'and', 'or', 'xor', 'inc', 'dec', 'xchg')
                            and any(fm in dest for fm in forms))
                if is_write:
                    gw.append((a, '0x%x\t%s\t%s' % (a, m, o)))
                else:
                    gr.append((a, '0x%x\t%s\t%s' % (a, m, o)))
        # E8 direct call decoded from bytes
        if m == 'call' and len(bl) == 10 and bl[:2].lower() == 'e8':
            rel = struct.unpack('<i', bytes.fromhex(bl[2:]))[0]
            e8c.append((a, (a + 5 + rel) & 0xFFFFFFFF, bl.lower()))
        # indirect call through IAT slots (any dword ptr [absolute] form)
        if m == 'call' and 'dword ptr [0x' in low:
            tok = low.strip().split()[0] if low.strip() else ''
            import re as _re
            mm = _re.search(r'0x([0-9a-f]+)', tok)
            if mm:
                slot = int(mm.group(1), 16)
                ind.append((a, slot, IAT_SLOTS.get(slot, 'IAT_slot')))
        if m.startswith('rep movs') or bl.lower().startswith('f3a4') or bl.lower().startswith('f3a5'):
            repmov.append((a, bl.lower(), m, o))
        if 'rep movs' in low or (m in ('loop', 'loope', 'loopne')):
            copyloop.append((a, bl.lower(), m, o))
        for v in VT_LITS:
            if m in ('mov', 'movq') and ('0x%x' % v) in low and ',' in low:
                if ('0x%x' % v) in low.split(',')[0]:
                    vt_stores.append((a, v, o))
        if '0x5518' in low and ',' in low and ('0x5518' in low.split(',')[0] or '[ebp' in low or '[esp' in low):
            if m in ('mov', 'movq', 'and', 'or', 'add', 'sub', 'xor'):
                w5518.append((a, m, o))
        if m in ('sub',) and low.strip().startswith('esp'):
            subesp.append((a, bl.lower(), o))
    return dict(global_writes=gw, global_reads=gr, e8_calls=e8c,
                indirect_iat=ind, rep_movs=repmov, copy_loops=copyloop,
                vt_stores=vt_stores, writes_5518=w5518, sub_esp=subesp)


P('=== R298FN2-AUD INDEPENDENT RECOMPUTATION ===')
P('=== C0 INPUT VERIFICATION ===')
P('tsv_path=%s' % TSV)
P('tsv_sha256=%s expected=%s' % (sha256_file(TSV), EXPECT_TSV_SHA))
P('pe_path=%s' % PE)
P('pe_sha256=%s expected=%s' % (sha256_file(PE), EXPECT_PE_SHA))
P('tsv_rows=%d expected=%d' % (row_count, EXPECT_ROWS))
P('tsv_malformed=%d' % malformed)
P('pe_image_base=0x%x expected=0x%x' % (image_base, IB))
P('pe_sections=%d' % nsec)
for name, va0, vsize, rawsize, rawptr in secs:
    P('  section %-8s RVA=0x%x VA=0x%x VSize=0x%x RawSize=0x%x RawPtr=0x%x'
      % (name, va0, IB + va0, vsize, rawsize, rawptr))
P()

P('=== C1 EXACT DECODED E8 EDGES ===')
P('decoded_e8_total=%d' % len(e8_all))
for t in TARGETS + FAKE_TARGETS:
    ee = edges[t]
    P('target=0x%x edge_count=%d' % (t, len(ee)))
    for src, bl, m, o in sorted(ee):
        P('  src=0x%x bytes=%s mnemonic=%s operands=%s' % (src, bl, m, o))
pos_ctrl = [e for e in e8_all if e[2] == 0x7CA090 and e[0] == 0x7CFAD6]
P('positive_control_0x7cfad6_to_0x7ca090=%d bytes=%s'
  % (len(pos_ctrl), ','.join(e[1] for e in pos_ctrl)))
P('fake_target_0x7ca091_edges=%d fake_target_0x7cbe1d_edges=%d'
  % (len(edges[0x7CA091]), len(edges[0x7CBE1D])))
P()

P('=== C2 RET-BOUNDED STRICT BODIES ===')
for a in BODY_ANCHORS:
    sp = body_span(bodies[a])
    exists = first_instr_rows(a)
    P('body_start=0x%x row_exists=%d span=%s' % (a, 1 if exists else 0, sp))
    if sp:
        P('  start=0x%x end=0x%x instruction_count=%d byte_count=%d'
          % (sp[0], sp[1], sp[2], sp[3]))
        P('  last=0x%x %s %s %s' % bodies[a][-1])
P()

P('=== C3 PATTERN COUNTS PER STRICT BODY ===')
for a in BODY_ANCHORS:
    pc = pattern_counts(bodies[a])
    P('body=0x%x' % a)
    for key in ('global_writes', 'global_reads', 'e8_calls', 'indirect_iat',
                'rep_movs', 'copy_loops', 'vt_stores', 'writes_5518', 'sub_esp'):
        vals = pc[key]
        P('  %s count=%d' % (key, len(vals)))
        for v in sorted(vals, key=lambda x: x[0]):
            P('    %s' % ('\t'.join('0x%x' % x if isinstance(x, int) else str(x) for x in v),))
P()

P('=== C4 GLOBAL OPERAND CENSUS ===')
for g in GL_REAL + GL_FAKE:
    refs = glob_ops[g]
    P('global=0x%x total_refs=%d' % (g, len(refs)))
    for anchor in CENSUS_ANCHORS:
        sp = body_span(bodies[anchor])
        if sp:
            lo, hi = sp[0], sp[1]
        else:
            lo = hi = anchor
        within = [r for r in refs if lo <= r[0] <= hi]
        P('  anchor=0x%x body_span=(0x%x,0x%x) refs=%d' % (anchor, lo, hi, len(within)))
        for a, line in sorted(within):
            P('    %s' % line)
    outside = [r for r in refs if not any(
        (body_span(bodies[an]) and body_span(bodies[an])[0] <= r[0] <= body_span(bodies[an])[1])
        for an in CENSUS_ANCHORS)]
    P('  refs_outside_all_four_bodies=%d' % len(outside))
P()

P('=== C5 PE BYTE ANCHORS (16 bytes, section-aware) ===')
first_ret_be = None
for r in bodies[0x7CBE1C]:
    if r[2] in ('ret', 'retn', 'retf'):
        first_ret_be = r[0]
        break
anchors = [(0x7CA090, 'call_target_a'), (0x7CFAD6, 'positive_control_call'),
           (0x7CBE1C, 'call_target_b'), (0x7C970C, 'body_7c970c'),
           (0x7C979C, 'body_7c979c')]
if first_ret_be is not None:
    anchors.append((first_ret_be, 'first_ret_0x7cbe1c'))
anchor_hex = {}
for va, desc in anchors:
    b, sec = pe_bytes(va, 16)
    anchor_hex[va] = b.hex()
    P('anchor=0x%x desc=%s section=%s bytes=%s count=%d' % (va, desc, sec, b.hex(), len(b)))
P('first_ret_0x7cbe1c=0x%x' % (first_ret_be if first_ret_be is not None else 0))
P()

P('=== C6 ASSERTIONS ===')
checks = []
checks.append(('fake_e8_edges_zero', len(edges[0x7CA091]) == 0 and len(edges[0x7CBE1D]) == 0))
checks.append(('fake_globals_zero', len(glob_ops[0xB78BC1]) == 0 and len(glob_ops[0xB78BBD]) == 0))
checks.append(('positive_control_e8', len(pos_ctrl) == 1))
pcb = pattern_counts(bodies[0x7CBE1C])
refs_b = set()
for key in ('global_writes', 'global_reads'):
    for a, txt in pcb[key]:
        if '0xb78bc0' in txt.lower():
            refs_b.add(0xB78BC0)
        if '0xb78bbc' in txt.lower():
            refs_b.add(0xB78BBC)
checks.append(('body_7cbe1c_has_both_globals', 0xB78BC0 in refs_b and 0xB78BBC in refs_b))
checks.append(('tsv_row_count_match', row_count == EXPECT_ROWS))
checks.append(('tsv_sha_match', sha256_file(TSV) == EXPECT_TSV_SHA))
checks.append(('pe_sha_match', sha256_file(PE) == EXPECT_PE_SHA))
checks.append(('all_pe_anchors_nonempty', all(len(v) > 0 for v in anchor_hex.values())))
checks.append(('all_bodies_nonempty', all(len(bodies[a]) > 0 for a in BODY_ANCHORS)))
for name, ok in checks:
    P('assert %-36s %s' % (name, 'PASS' if ok else 'FAIL'))
P('assertions_total=%d passed=%d failed=%d'
  % (len(checks), sum(1 for _, ok in checks if ok), sum(1 for _, ok in checks if not ok)))
P()

text = '\n'.join(L) + '\n'
assert '\r' not in text and chr(96) not in text
with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
    f.write(text)
with open(OUT, 'rb') as f:
    result_sha = hashlib.sha256(f.read()).hexdigest()
P('audit_out_sha256=%s' % result_sha)
with open(OUT, 'a', encoding='utf-8', newline='\n') as f:
    f.write('audit_out_sha256=%s\n' % result_sha)
print(text + 'audit_out_sha256=%s\n' % result_sha)
