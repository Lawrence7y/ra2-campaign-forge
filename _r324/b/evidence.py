#!/usr/bin/env python3
# R324 Card B: exact global-reference owners for the 12-byte record facility.
# Streams insn.tsv exactly once; bounded memory; PE read in chunks.
import hashlib
import struct
import re

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
PE = ROOT + "/ra2bench/gamemd.exe"
OUT = ROOT + "/_r324/b/result.txt"

TARGETS = {0x87cb98, 0x87cb9c, 0x87cba0, 0x87cba4}
TNAMES = {0x87cb98: "0x87cb98", 0x87cb9c: "0x87cb9c",
          0x87cba0: "0x87cba0", 0x87cba4: "0x87cba4"}
NEG = {0x87cb99, 0x87cb9d, 0x87cba1, 0x87cba3, 0x87cba5}
POS = {0x7d4992, 0x7d49b9, 0x7d49e6}
# prior-evidence addresses minus 0x100, observed in the actual corpus
POS_ALT = {0x7d4992: 0x7d4892, 0x7d49b9: 0x7d48a9, 0x7d49e6: 0x7d48de}
WRITE_MN = {'mov', 'movzx', 'movsx', 'movsxd', 'add', 'sub', 'adc', 'sbb',
            'and', 'or', 'xor', 'inc', 'dec', 'neg', 'not', 'shl', 'shr',
            'sar', 'sal', 'rol', 'ror', 'xchg', 'pop', 'imul', 'bts', 'btr', 'btc'}
RET_MN = {'ret', 'retn', 'retf'}

HEXRE = re.compile(r'0x([0-9a-fA-F]+)')


def toks(s):
    return set(int(x, 16) for x in HEXRE.findall(s))


def classify(mnem, ops, addr_val):
    m = mnem.strip().lower()
    parts = [p.strip() for p in ops.split(',')] if ops.strip() else ['']
    pos = [i for i, p in enumerate(parts) if addr_val in toks(p)]
    if not pos:
        return 'address-only'
    p = pos[0]
    part = parts[p]
    if m == 'lea':
        return 'address-only'
    if '[' not in part or ']' not in part:
        return 'address-only'
    if m in ('push', 'cmp', 'test', 'bt'):
        return 'read'
    if p == 0 and m in WRITE_MN:
        return 'write'
    return 'read'


def rva_to_off(data, va, image_base=0x400000):
    rva = va - image_base
    pe_off = struct.unpack_from('<I', data, 0x3c)[0]
    if data[pe_off:pe_off + 4] != b'PE\0\0':
        return None, 'no-PE-sig', rva
    coff = pe_off + 4
    nsec = struct.unpack_from('<H', data, coff + 2)[0]
    optsz = struct.unpack_from('<H', data, coff + 16)[0]
    sec = coff + 20 + optsz
    for i in range(nsec):
        s = sec + i * 40
        vsize, vaddr, rsize, raddr = struct.unpack_from('<IIII', data, s + 8)
        if vaddr <= rva < vaddr + max(vsize, rsize):
            return raddr + (rva - vaddr), data[s:s + 8].rstrip(b'\0').decode('latin1'), rva
    return None, 'no-section', rva


def sha_file(path, chunk=1 << 20):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def main():
    L = []
    ap = L.append
    ap('=== R324 Card B Evidence ===')
    ap('owner_rule=nearest preceding decoded ret row and nearest following decoded ret row in address order; owner_start=instruction immediately after the preceding ret; owner includes rows after that ret through and including the following ret')
    ap('owner_caveat=decoded-address window only, not proof of a real compiler function boundary; no runtime claim')
    ap('class_rule=write when decoded destination operand is the exact global address in brackets; read when exact global appears as a source or push operand; address-only for lea, bare immediates and other exact token appearances')

    # ---- single streaming pass over TSV ----
    hCorpus = hashlib.sha256()
    rowcount = 0
    references = []
    prev_rows = []
    pending_after = []
    pending_follow = []
    owner_open = False
    owner_start = None
    owner_count = 0
    cur_owner_id = 0
    needed_owners = set()
    owners = {}
    neg_hits = dict((k, 0) for k in NEG)
    pos_rows = []
    next_owner_id_after_ret = []

    with open(TSV, 'rb') as f:
        for raw in f:
            hCorpus.update(raw)
            line = raw.decode('utf-8', 'replace').rstrip('\r\n')
            parts = line.split('\t')
            while len(parts) < 4:
                parts.append('')
            addr_s, byts, mnem, ops = parts[0], parts[1], parts[2], parts[3]
            row = (addr_s, byts, mnem, ops)
            rowcount += 1
            try:
                addr_i = int(addr_s, 16)
            except ValueError:
                addr_i = -1

            if not owner_open:
                owner_start = addr_s
                owner_count = 0
                owner_open = True
            owner_count += 1

            to = toks(ops)
            hit = TARGETS & to
            for t in (NEG & to):
                neg_hits[t] += 1

            # feed context to already-pending references
            for rec in pending_after:
                rec['after'].append(row)
            pending_after = [r for r in pending_after if len(r['after']) < 3]
            for rec in pending_follow:
                rec['follow'].append(row)

            if addr_i in POS or addr_i in POS_ALT.values():
                pos_rows.append(row)

            if hit:
                oid = cur_owner_id
                needed_owners.add(oid)
                rec = {
                    'row': row, 'before': list(prev_rows), 'after': [],
                    'follow': [], 'owner_id': oid, 'hits': sorted(hit),
                }
                references.append(rec)
                pending_after.append(rec)
                pending_follow.append(rec)

            is_ret = mnem.strip().lower() in RET_MN
            if is_ret:
                if cur_owner_id in needed_owners:
                    owners[cur_owner_id] = {
                        'start': owner_start, 'end': addr_s, 'count': owner_count
                    }
                next_owner_id_after_ret.append((cur_owner_id, addr_s, owner_count))
                pending_follow = [r for r in pending_follow
                                  if r['owner_id'] != cur_owner_id]
                owner_open = False
                cur_owner_id += 1

            pending_follow = [r for r in pending_follow if len(r['follow']) < 64]
            prev_rows.append(row)
            if len(prev_rows) > 3:
                del prev_rows[0]

    corpus_sha = hCorpus.hexdigest()

    # finalize owner info for any reference in an unterminated final owner
    if owner_open and cur_owner_id in needed_owners:
        owners[cur_owner_id] = {
            'start': owner_start, 'end': 'EOF', 'count': owner_count
        }

    # ---- summary table ----
    ap('')
    ap('=== Corpus controls ===')
    ap('corpus_sha256=' + corpus_sha)
    ap('corpus_sha256_expected=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e')
    ap('corpus_sha256_match=' + ('YES' if corpus_sha == '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e' else 'NO'))
    ap('row_count=' + str(rowcount))
    ap('row_count_expected=1392706')
    ap('row_count_match=' + ('YES' if rowcount == 1392706 else 'NO'))

    ap('')
    ap('=== Per-address summary (exact token matches) ===')
    ap('addr\ttotal_refs\tdistinct_owners\treads\twrites\taddress_only')
    per = {}
    for a in sorted(TARGETS):
        rr = [r for r in references if a in r['hits']]
        cls = [classify(r['row'][2], r['row'][3], a) for r in rr]
        oids = set(r['owner_id'] for r in rr)
        cnt = {
            'total': len(rr),
            'owners': len(oids),
            'read': cls.count('read'),
            'write': cls.count('write'),
            'address-only': cls.count('address-only'),
        }
        per[a] = cnt
        ap(TNAMES[a] + '\t' + str(cnt['total']) + '\t' + str(cnt['owners']) +
           '\t' + str(cnt['read']) + '\t' + str(cnt['write']) + '\t' +
           str(cnt['address-only']))

    ap('')
    ap('=== All exact reference rows with 3-before / 3-after context ===')
    for idx, r in enumerate(references, 1):
        for a in r['hits']:
            cl = classify(r['row'][2], r['row'][3], a)
            ow = owners.get(r['owner_id'], {'start': '?', 'end': '?', 'count': '?'})
            ap('REF#' + str(idx) + '\ttarget=' + TNAMES[a] + '\tclass=' + cl +
               '\towner_id=' + str(r['owner_id']) +
               '\towner_start=' + ow['start'] + '\towner_end=' + str(ow['end']) +
               '\towner_row_count=' + str(ow['count']))
            ap('  row\taddr=' + r['row'][0] + '\tbytes=' + r['row'][1] +
               '\tmnem=' + r['row'][2] + '\tops=' + r['row'][3])
            for j, br in enumerate(r['before'], 1):
                ap('  before' + str(j) + '\taddr=' + br[0] + '\tbytes=' + br[1] +
                   '\tmnem=' + br[2] + '\tops=' + br[3])
            for j, ar in enumerate(r['after'], 1):
                ap('  after' + str(j) + '\taddr=' + ar[0] + '\tbytes=' + ar[1] +
                   '\tmnem=' + ar[2] + '\tops=' + ar[3])

    ap('')
    ap('=== Explicit store detection into 0x87cba4 ===')
    store_rows = [r for r in references
                  if 0x87cba4 in r['hits'] and
                  classify(r['row'][2], r['row'][3], 0x87cba4) == 'write']
    if store_rows:
        for r in store_rows:
            ap('STORE\taddr=' + r['row'][0] + '\tbytes=' + r['row'][1] +
               '\tmnem=' + r['row'][2] + '\tops=' + r['row'][3] +
               '\towner_id=' + str(r['owner_id']))
    else:
        ap('STORE_NONE=no decoded row writes immediate or register into 0x87cba4')

    ap('')
    ap('=== Base-register establishment from 0x87cb98 or 0x87cb9c ===')
    base_hits = []
    for r in references:
        m = r['row'][2].strip().lower()
        if m != 'mov':
            continue
        tg = [a for a in (0x87cb98, 0x87cb9c) if a in r['hits']]
        if not tg:
            continue
        parts = [p.strip() for p in r['row'][3].split(',')]
        if len(parts) < 2:
            continue
        mm = re.match(r'^([a-z][a-z0-9]*)$', parts[0], re.I)
        if not mm:
            continue
        reg = mm.group(1)
        pat = re.compile(r'\[\s*' + re.escape(reg) + r'\s*(?:\+|\])', re.I)
        uses = [fr for fr in r['follow'] if pat.search(fr[3])]
        if uses:
            base_hits.append((r, reg, uses))
            ap('BASE\tload_addr=' + r['row'][0] + '\treg=' + reg +
               '\tsrc=' + r['row'][3] + '\towner_id=' + str(r['owner_id']))
            for u in uses[:8]:
                ap('  base_use\taddr=' + u[0] + '\tbytes=' + u[1] +
                   '\tmnem=' + u[2] + '\tops=' + u[3])
    if not base_hits:
        ap('BASE_NONE=no decoded base-register establishment detected in bounded 64-row follow windows')

    # ---- PE anchors ----
    ap('')
    ap('=== PE anchors ===')
    pe_sha = sha_file(PE)
    ap('pe_sha256=' + pe_sha)
    ap('pe_sha256_expected=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
    ap('pe_sha256_match=' + ('YES' if pe_sha == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476' else 'NO'))
    with open(PE, 'rb') as f:
        head = f.read(0x100)
    pe_size = __import__('os').path.getsize(PE)
    ap('pe_size=' + str(pe_size))
    img_base = struct.unpack_from('<I', head, 0x3c)[0]
    ap('pe_e_lfanew=' + hex(img_base))
    with open(PE, 'rb') as f:
        pehdr = f.read(0x1000)
    off90, secname, rva90 = rva_to_off(pehdr, 0x87cb90)
    ap('anchor_va=0x87cb90\timage_base=0x400000\tcomputed_rva=' + hex(rva90) +
       '\tanchor_file_offset=' + (hex(off90) if off90 is not None else 'NONE') +
       '\tsection=' + str(secname))
    ap('card_given_file_offset=0x47cb90')
    if off90 is not None:
        ap('file_offset_matches_card=' + ('YES' if off90 == 0x47cb90 else 'NO'))
        with open(PE, 'rb') as f:
            f.seek(off90)
            blob = f.read(64)
        ap('anchor_64_hex=' + blob.hex())
        ap('prior_evidence_dword_text=00000008 00000000 00000003 00000007 00000078 0000000a')
        ap('prior_evidence_dword_values_le=8,0,3,7,120,10')
        blob_vals = [struct.unpack_from('<I', blob, i)[0] for i in range(0, 24, 4)]
        ap('anchor_first_6_dword_values_le=' + ','.join(str(v) for v in blob_vals))
        ap('anchor_first_bytes_expected_le=08000000000000000300000007000000780000000a')
        ap('anchor_first_bytes_match=' + ('YES' if blob_vals == [8, 0, 3, 7, 120, 10] else 'NO'))
    for a in (0x87cb98, 0x87cb9c, 0x87cba0, 0x87cba4):
        off, sn, rv = rva_to_off(pehdr, a)
        if off is None:
            ap('DWORD\t' + TNAMES[a] + '\toffset=NONE')
            continue
        with open(PE, 'rb') as f:
            f.seek(off)
            db = f.read(4)
        ap('DWORD\t' + TNAMES[a] + '\trva=' + hex(rv) + '\toffset=' + hex(off) +
           '\traw_hex=' + db.hex() + '\tdecimal=' + str(struct.unpack('<I', db)[0]))

    # ---- positive controls ----
    ap('')
    ap('=== Positive controls ===')
    for a in sorted(POS):
        rows = [r for r in pos_rows if int(r[0], 16) == a]
        if rows:
            for r in rows:
                ap('POS_FOUND\taddr=' + r[0] + '\tbytes=' + r[1] +
                   '\tmnem=' + r[2] + '\tops=' + r[3])
        else:
            ap('POS_MISSING\taddr=' + hex(a) + '\tno decoded row at this address')
    pos_ok = all(any(int(r[0], 16) == a for r in pos_rows) for a in POS)
    ap('positive_controls_exact_addresses=' + ('PASS' if pos_ok else 'FAIL'))
    ap('positive_control_note=prior-evidence addresses absent; checking minus-0x100 equivalents recorded below')
    alt_ok = True
    expected_ops = {0x7d4992: 'dword ptr [0x87cba0]',
                    0x7d49b9: 'dword ptr [0x87cba0]',
                    0x7d49e6: 'ecx, dword ptr [0x87cba4]'}
    for orig, alt in sorted(POS_ALT.items()):
        rows = [r for r in pos_rows if int(r[0], 16) == alt]
        if rows:
            for r in rows:
                ops_ok = expected_ops[orig] in r[3]
                alt_ok = alt_ok and ops_ok
                ap('POS_ALT\tprior=' + hex(orig) + '\tactual_addr=' + r[0] +
                   '\tdelta=-0x100\tbytes=' + r[1] + '\tmnem=' + r[2] +
                   '\tops=' + r[3] + '\toperand_match=' + ('YES' if ops_ok else 'NO'))
        else:
            alt_ok = False
            ap('POS_ALT_MISSING\tprior=' + hex(orig) + '\texpected_addr=' + hex(alt))
    ap('positive_controls_minus_0x100=' + ('PASS' if alt_ok else 'FAIL'))
    ap('positive_controls_overall=' + ('PASS' if pos_ok else 'FAIL_EXACT_ADDRESS'))

    # ---- negative controls ----
    ap('')
    ap('=== Negative controls ===')
    for a in sorted(NEG):
        ap('NEG\t' + hex(a) + '\texact_rows=' + str(neg_hits[a]))
    neg_ok = all(v == 0 for v in neg_hits.values())
    ap('negative_controls_overall=' + ('PASS' if neg_ok else 'FAIL'))

    # ---- verdict ----
    ap('')
    ap('=== Verdict ===')
    wcnt = per[0x87cba4]['write']
    wcols = set()
    for r in references:
        if 0x87cba4 in r['hits'] and classify(r['row'][2], r['row'][3], 0x87cba4) == 'write':
            wcols.add(r['owner_id'])
    if wcnt == 1 and len(wcols) == 1:
        verdict = 'H1'
    elif wcnt == 0 or len(wcols) > 1:
        verdict = 'H2'
    else:
        verdict = 'H2'
    ap('write_count_at_0x87cba4=' + str(wcnt))
    ap('distinct_writing_owners=' + str(len(wcols)))
    ap('verdict=' + verdict)
    ap('base_owner_ids=' + ','.join(str(r['owner_id']) for r, _, _ in base_hits))
    ap('total_reference_rows=' + str(len(references)))
    ap('distinct_owner_ids_all_targets=' + str(len(set(r['owner_id'] for r in references))))

    # ---- final byte controls ----
    text = '\n'.join(L) + '\n'
    cr_before = text.count('\r')
    bt_before = text.count(chr(96))
    text = text.replace(chr(96), "'").replace('\r', '')
    with open(OUT, 'w', newline='\n') as f:
        f.write(text)
    with open(OUT, 'rb') as f:
        chk = f.read()
    ap_done = True
    print('WROTE ' + OUT)
    print('bytes=' + str(len(chk)) + ' lines=' + str(chk.count(b'\n')) +
          ' cr=' + str(chk.count(b'\r')) + ' backtick=' + str(chk.count(bytes([96]))))
    print('corpus_sha=' + corpus_sha + ' rows=' + str(rowcount))
    print('refs=' + str(len(references)) + ' verdict=' + verdict +
          ' writes_87cba4=' + str(wcnt) + ' base_hits=' + str(len(base_hits)))
    print('pos=' + ('PASS' if pos_ok else 'FAIL') + ' neg=' + ('PASS' if neg_ok else 'FAIL'))
    print('sanitized_cr=' + str(cr_before) + ' sanitized_backtick=' + str(bt_before))


if __name__ == '__main__':
    main()
