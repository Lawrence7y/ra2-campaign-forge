import hashlib
import os
import re
import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = os.path.join(ROOT, '_r281_lead/insn.tsv')
PE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
OUT = os.path.join(ROOT, '_r297al/cardB/result.txt')

EXPECT_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECT_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'

REAL = '0xb0cb78'
FAKE = '0xb0cb79'
TARGETS = {
    0x6cfd20: 'write_accessor',
    0x6cfd30: 'read_accessor',
    0x6cfd40: 'checker_body',
    0x6cfd60: 'scaling_body',
}
SPECIAL = ('0xb0c1c0', '0xb0cc1c', '0x6d1770')
CANON = set(TARGETS)

L = []


def emit(s=''):
    L.append(str(s))


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def token_re(tok):
    return re.compile(r'(?<![0-9a-fA-F])' + re.escape(tok) + r'(?![0-9a-fA-F])', re.I)


def hx(n):
    return hex(n)


tsv_hash = sha256(TSV)
pe_hash = sha256(PE)
emit('SOURCE_TSV ' + TSV)
emit('SOURCE_TSV_SHA256 ' + tsv_hash + ' EXPECTED ' + EXPECT_TSV + ' MATCH ' + str(tsv_hash == EXPECT_TSV))
emit('SOURCE_PE ' + PE)
emit('SOURCE_PE_SHA256 ' + pe_hash + ' EXPECTED ' + EXPECT_PE + ' MATCH ' + str(pe_hash == EXPECT_PE))

real_re = token_re(REAL)
fake_re = token_re(FAKE)
token_res = {t: token_re(hx(t)) for t in TARGETS}

real_rows = []
fake_rows = []
edges = {t: [] for t in TARGETS}
tokhits = {t: [] for t in TARGETS}
bodies = []
cur_body = [None]
total_rows = 0
bad_rows = 0
body_mem_writes = {}


def note_mem_write(body, a, mn, ops):
    body.setdefault('mem_writes', []).append((a, mn, ops))
body_reg_use = {}
for a0 in TARGETS:
    body_reg_use[a0] = {}
    body_reg_use[a0]['mov_imm'] = {}


def note_mov_imm(body, dst, a, ops):
    d = body.setdefault('mov_imm', {})
    d.setdefault(dst, []).append((a, ops))

with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        total_rows += 1
        line = line.rstrip('\n')
        p = line.split('\t')
        if len(p) < 4:
            bad_rows += 1
            continue
        a_s, bs, mn, ops = p[0], p[1], p[2], p[3]
        try:
            addr = int(a_s, 16)
        except ValueError:
            bad_rows += 1
            continue
        mn_l = mn.lower()
        ops_l = ops.lower()

        is_nop = mn_l == 'nop'
        if cur_body[0] is None and not is_nop:
            nb = {'start': addr, 'end': None, 'rows': 0, 'refs': []}
            bodies.append(nb)
            cur_body[0] = nb
        cb = cur_body[0]
        if cb is not None:
            cb['rows'] += 1
            for t in SPECIAL:
                if t in ops_l and t not in cb['refs']:
                    cb['refs'].append(t)
            if mn_l.startswith('mov') and ',' in ops:
                dst = ops.split(',', 1)[0].strip().lower()
                if re.fullmatch(r'(eax|ebx|ecx|edx|esi|edi|ebp|esp)', dst) and REAL in ops_l:
                    note_mov_imm(body_reg_use, dst, addr, ops)
            if mn_l.startswith('mov') and ',' in ops:
                dst = ops.split(',', 1)[0].strip().lower()
                if '[' in dst and ']' in dst:
                    note_mem_write(body_mem_writes, addr, mn, ops)

        row = {'addr': addr, 'bytes': bs, 'mn': mn, 'ops': ops, 'body': cb}

        if real_re.search(ops_l):
            oplist = [x.strip() for x in ops.split(',')]
            card_write = mn_l == 'mov' and ops_l.rstrip().endswith(', ' + REAL)
            if mn_l.startswith('mov') and len(oplist) >= 2 and '[' in oplist[0] and REAL in oplist[0].lower():
                sem = 'STORE_direct'
            elif mn_l.startswith('mov') and len(oplist) >= 2 and '[' in oplist[1] and REAL in oplist[1].lower():
                sem = 'LOAD_direct'
            elif mn_l in ('mov', 'lea') and len(oplist) >= 2 and REAL in oplist[-1].lower():
                sem = 'ADDR_materialize'
            else:
                sem = 'OTHER'
            row['card_write'] = card_write
            row['sem'] = sem
            real_rows.append(row)

        if fake_re.search(ops_l):
            fake_rows.append(row)

        for t in TARGETS:
            if token_res[t].search(ops_l):
                tokhits[t].append(row)

        if len(bs) >= 10 and bs[:2] in ('e8', 'e9'):
            try:
                rel = int.from_bytes(bytes.fromhex(bs[2:10]), 'little', signed=True)
                tgt = addr + 5 + rel
            except ValueError:
                rel = None
                tgt = None
            if tgt in TARGETS:
                edges[tgt].append({
                    'addr': addr, 'bytes': bs, 'mn': mn, 'ops': ops,
                    'rel': rel, 'target': tgt, 'body': cb,
                    'kind': 'E8_call' if bs[:2] == 'e8' else 'E9_jmp',
                })

        if mn_l == 'ret':
            if cb is not None:
                cb['end'] = addr
            cur_body[0] = None

emit()
emit('SECTION 1 operand-token census for ' + REAL)
emit('TOTAL_TSV_ROWS ' + str(total_rows) + ' MALFORMED_ROWS ' + str(bad_rows))
emit('REAL_TOKEN_ROW_COUNT ' + str(len(real_rows)))
emit('CARD_RULE_WRITE_COUNT ' + str(sum(1 for r in real_rows if r['card_write'])))
for name in ('STORE_direct', 'LOAD_direct', 'ADDR_materialize', 'OTHER'):
    emit('SEMANTIC_' + name + '_COUNT ' + str(sum(1 for r in real_rows if r['sem'] == name)))
emit('ROW addr bytes mnemonic operands card_write semantic body_start body_end')
for r in real_rows:
    b = r['body']
    emit('ROW ' + hx(r['addr']) + ' ' + r['bytes'] + ' ' + r['mn'] + ' ' + r['ops']
         + ' card_write=' + str(r['card_write']) + ' sem=' + r['sem']
         + ' body=' + (hx(b['start']) + '..' + (hx(b['end']) if b['end'] is not None else 'OPEN')))

pe = pefile.PE(PE, fast_load=True)
ib = pe.OPTIONAL_HEADER.ImageBase
pf = open(PE, 'rb')


def va_bytes(va, n):
    off = pe.get_offset_from_rva(va - ib)
    pf.seek(off)
    return pf.read(n)


emit()
emit('SECTION 2 ret-bounded accessor bodies and PE anchors')
emit('IMAGE_BASE ' + hx(ib))
for a in sorted(TARGETS):
    found = [b for b in bodies if b['start'] == a]
    if found:
        b = found[0]
        end = b['end']
        bc = (end + len(va_bytes(end, 1))) - a if end is not None else None
        emit('BODY ' + hx(a) + ' ' + TARGETS[a] + ' start=' + hx(b['start'])
             + ' end=' + (hx(end) if end is not None else 'OPEN')
             + ' rows=' + str(b['rows']) + ' bytes=' + str(bc)
             + ' refs=' + ','.join(b['refs']))
    else:
        emit('BODY ' + hx(a) + ' NOT_FOUND')

anchors = [
    (0x6cfd20, 7, '89148d78cbb000', 'write_accessor_mov'),
    (0x6cfd30, 7, '8b048d78cbb000', 'read_accessor_mov'),
    (0x6d0081, 5, 'a31cccb000', 'positive_anchor'),
    (0x6cfd28, 4, '90909090', 'negative_control'),
]
for va, n, expect, label in anchors:
    got = va_bytes(va, n).hex()
    emit('ANCHOR ' + label + ' va=' + hx(va) + ' raw=' + got + ' expect=' + expect + ' MATCH ' + str(got == expect))
for a in sorted(TARGETS):
    b = [x for x in bodies if x['start'] == a]
    if not b:
        continue
    b = b[0]
    emit('BODY_ROWS ' + hx(a))
    n = 0
    for line in open(TSV, 'r', encoding='utf-8', errors='replace'):
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        try:
            aa = int(p[0], 16)
        except ValueError:
            continue
        if aa < a:
            continue
        if aa > b['end'] if b['end'] is not None else False:
            break
        emit('  ' + '\t'.join(p[:4]))
        n += 1
        if n >= 40:
            emit('  CAP_40_REACHED')
            break

emit()
emit('SECTION 3 decoded E8/E9 in-edges and operand-token endpoint hits')
for a in sorted(TARGETS):
    el = edges[a]
    tl = tokhits[a]
    emit('TARGET ' + hx(a) + ' ' + TARGETS[a] + ' decoded_in_edges=' + str(len(el))
         + ' operand_token_hits=' + str(len(tl)))
    for e in el:
        b = e['body']
        emit('  EDGE site=' + hx(e['addr']) + ' bytes=' + e['bytes'] + ' ' + e['mn']
             + ' ' + e['ops'] + ' rel=' + str(e['rel']) + ' target=' + hx(e['target'])
             + ' kind=' + e['kind'] + ' pe=' + va_bytes(e['addr'], len(e['bytes']) // 2).hex()
             + ' pe_match=' + str(va_bytes(e['addr'], len(e['bytes']) // 2).hex() == e['bytes'])
             + ' body=' + (hx(b['start']) + '..' + (hx(b['end']) if b and b['end'] is not None else 'OPEN')))
    for r in tl:
        emit('  TOKEN site=' + hx(r['addr']) + ' bytes=' + r['bytes'] + ' ' + r['mn'] + ' ' + r['ops'])
    es = set(e['addr'] for e in el)
    ts = set(r['addr'] for r in tl)
    emit('  SET token_not_decoded=' + ','.join(hx(x) for x in sorted(ts - es)))
    emit('  SET decoded_not_token=' + ','.join(hx(x) for x in sorted(es - ts)))
    emit('  SIDE ' + ('writer_side' if a == 0x6cfd20 else
                      'reader_side' if a == 0x6cfd30 else 'auxiliary_side'))

emit()
emit('SECTION 4 direct caller containing bodies')
for a in sorted(TARGETS):
    emit('CALLERS_OF ' + hx(a) + ' ' + TARGETS[a])
    for e in edges[a]:
        b = e['body']
        emit('  SITE ' + hx(e['addr']) + ' kind=' + e['kind']
             + ' body_start=' + (hx(b['start']) if b else 'NONE')
             + ' body_end=' + (hx(b['end']) if b and b['end'] is not None else 'OPEN')
             + ' body_rows=' + (str(b['rows']) if b else '0')
             + ' refs_b0c1c0=' + str(bool(b and '0xb0c1c0' in b['refs']))
             + ' refs_b0cc1c=' + str(bool(b and '0xb0cc1c' in b['refs']))
             + ' refs_6d1770=' + str(bool(b and '0x6d1770' in b['refs'])))

emit()
emit('SECTION 5 controls')
emit('FAKE_TOKEN ' + FAKE + ' row_count=' + str(len(fake_rows)))
for r in fake_rows[:10]:
    emit('  FAKE ' + hx(r['addr']) + ' ' + r['bytes'] + ' ' + r['mn'] + ' ' + r['ops'])
emit('FAKE_DIFFERS_FROM_REAL ' + str(len(fake_rows) != len(real_rows)))
emit('STORE_ROWS_OUTSIDE_CANON ' + str(sum(1 for r in real_rows
      if r['sem'] == 'STORE_direct' and r['addr'] not in CANON)))
for r in real_rows:
    if r['sem'] == 'STORE_direct' and r['addr'] not in CANON:
        emit('  EXTRA_STORE ' + hx(r['addr']) + ' ' + r['bytes'] + ' ' + r['mn'] + ' ' + r['ops'])

emit()
emit('SECTION 6 address-materialization register disposition')
emit('Registers receiving the table base address in bodies that also contain a token row;')
emit('a register is consumed as a store base only if a TSV row in that body writes memory')
emit('through that register in a store form such as mov ptr [reg+off], src.')
for r in real_rows:
    if r['sem'] != 'ADDR_materialize':
        continue
    b = r['body']
    dst = r['ops'].split(',', 1)[0].strip().lower()
    sites = body_reg_use.get('mov_imm', {}).get(dst, [])
    writes = b.get('mem_writes', [])
    uses = []
    for a, mnw, opw in writes:
        d = opw.split(',', 1)[0].strip().lower()
        if re.search(r'\b' + dst + r'\b', d):
            uses.append((a, mnw, opw))
    emit('  MATERIALIZE ' + hx(r['addr']) + ' ' + r['mn'] + ' ' + r['ops']
         + ' body=' + hx(b['start']) + '..' + hx(b['end'])
         + ' dst=' + dst + ' imm_sites=' + str(sites)
         + ' mem_store_uses=' + str(uses))

text = '\n'.join(L) + '\n'
emit('RESULT_LINE_COUNT ' + str(len(L) + 1))
emit('CR_COUNT ' + str(text.count(chr(13))))
emit('BACKTICK_COUNT ' + str(text.count(chr(96))))
text = '\n'.join(L) + '\n'
assert chr(13) not in text and chr(96) not in text
with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
    f.write(text)
pf.close()
print('WROTE', OUT, 'lines', len(L), 'bytes', len(text.encode('utf-8')))
