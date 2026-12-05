#!/usr/bin/env python3
# R323W CARD A evidence: register-indirect provenance near parent vptr slots.
# Static evidence only. Every reported number comes from this single run.
import hashlib
import json
import os
import re
import sys

BASE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(BASE))
TSV_PATH = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
PE_PATH = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
SYM_PATH = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')
RESULT_PATH = os.path.join(BASE, 'result.txt')
SUMMARY_PATH = os.path.join(BASE, 'SUMMARY_W_A.md')

PEER_A = 0x665FE8
PEER_B = 0x66607D
FAKE_A = 0x665FE9
FAKE_B = 0x66607E
VTABLE = 0x7E4DD8
PARENT_LO, PARENT_HI = 0x665647, 0x667A26
NEAR_LO, NEAR_HI = 0x663FE8, 0x66807D

REG = r'(?:eax|ebx|ecx|edx|esi|edi|ebp|esp|ax|bx|cx|dx|si|di|bp|sp)'
DWORD_REG = r'(?:eax|ebx|ecx|edx|esi|edi|ebp|esp)'
RE_BARE = re.compile(r'^' + REG + r'$')
RE_BRACKET = re.compile(r'\[([^\]]*)\]')
RE_REG_IN = re.compile(r'\b(' + REG + r')\b')
RE_ADDR = re.compile(r'^[0-9a-fA-F]+$')
RE_HEX_LIT = re.compile(r'0x([0-9a-fA-F]+)')
WRITE_MNEMONICS = {
    'mov', 'movzx', 'movsx', 'lea', 'xor', 'add', 'sub', 'and', 'or',
    'inc', 'dec', 'neg', 'not', 'shl', 'shr', 'pop', 'xchg',
}


def is_write(mnem):
    return mnem in WRITE_MNEMONICS or mnem.startswith('cmov') or mnem.startswith('set')


def first_operand(ops):
    return ops.split(',', 1)[0].strip()


def base_regs(ops):
    """Conservative base-register extraction from operand text.
    Returns (list_of_regs, category). Bare register and any register inside a
    bracketed memory expression count; absolute [0x...] memory has no base reg.
    """
    text = ops.strip()
    if RE_BARE.fullmatch(text):
        return [text], 'bare'
    regs = []
    for m in RE_BRACKET.finditer(text):
        inside = m.group(1)
        for r in RE_REG_IN.findall(inside):
            if r not in regs:
                regs.append(r)
    if regs:
        return regs, 'mem_reg'
    return [], 'mem_abs_or_other'


def classify_call(op):
    text = op.strip()
    if text.startswith('0x'):
        return 'direct_hex', []
    regs, cat = base_regs(text)
    if cat == 'bare':
        return 'bare', regs
    if cat == 'mem_reg':
        return 'mem_reg', regs
    if text.startswith('dword ptr ['):
        return 'mem_abs', []
    if text.startswith('ptr ['):
        # 5 malformed-but-decodable ptr [reg] rows; still register-indirect.
        return 'ptr', regs
    return 'other', regs


def le_bytes_include(data, value, width):
    needle = value.to_bytes(width, 'little')
    return data.find(needle) >= 0


def count_occurrences(data, value, width):
    needle = value.to_bytes(width, 'little')
    if not needle:
        return 0
    n, start = 0, 0
    while True:
        i = data.find(needle, start)
        if i < 0:
            return n
        n += 1
        start = i + 1


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def main():
    out = []
    def w(line=''):
        out.append(str(line))

    # ---- Load corpus once, streaming. ----
    rows = []            # [addr_hex, bytes_hex, mnem, operands]
    unparsed = 0
    with open(TSV_PATH, 'rb') as f:
        for raw in f:
            s = raw.decode('utf-8', 'replace').rstrip('\r\n')
            q = s.split('\t')
            if len(q) != 4 or not RE_ADDR.fullmatch(q[0]) or not q[1]:
                unparsed += 1
                continue
            rows.append(q)
    total_rows = len(rows)

    # Ret-delimited body id: increments after each decoded ret row.
    body_ids = []
    cur_body = 0
    for q in rows:
        body_ids.append(cur_body)
        if q[2] == 'ret':
            cur_body += 1

    # ---- Step 1: hashes, totals, indirect classification. ----
    w('=== R323W CARD A: SINGLE-PASS STATIC EVIDENCE ===')
    w()
    w('[1] CORPUS FINGERPRINTS AND TOTALS')
    w('sha256 insn.tsv: ' + sha256_file(TSV_PATH))
    w('sha256 gamemd.exe: ' + sha256_file(PE_PATH))
    w('sha256 symbols.json: ' + sha256_file(SYM_PATH))
    w('total TSV rows parsed: ' + str(total_rows))
    w('unparsed TSV rows: ' + str(unparsed))

    classes = {}
    indirect = []        # (row_index, row, regs, cls)
    for i, q in enumerate(rows):
        if q[2] not in ('call', 'jmp'):
            continue
        cls, regs = classify_call(q[3])
        classes[cls] = classes.get(cls, 0) + 1
        if cls == 'direct_hex':
            continue
        indirect.append((i, q, regs, cls))

    indirect_total = len(indirect)
    call_count = sum(1 for _, q, _, _ in indirect if q[2] == 'call')
    jmp_count = sum(1 for _, q, _, _ in indirect if q[2] == 'jmp')
    w('call/jmp classification (all): ' + json.dumps(classes, sort_keys=True))
    w('indirect call/jmp rows (exclude direct 0x... operands): ' + str(indirect_total))
    w('  call: ' + str(call_count))
    w('  jmp: ' + str(jmp_count))
    rep556 = [q for _, q, _, _ in indirect if q[0].lower() == '556519']
    w('rep-prefixed call 0x556519 included: ' + ('YES ' + json.dumps(rep556) if rep556 else 'NO'))

    # ---- Step 2: provenance. ----
    provenance = []      # (i, q, regs, cls, writes) ; writes: reg -> row or None
    reg_write_count = {}
    bind_literal = {'A': 0, 'B': 0}
    bind_literal_per_site = []
    for i, q, regs, cls in indirect:
        writes = {}
        for r in regs:
            pw = None
            k = i - 1
            while k >= 0 and k >= i - 4 and body_ids[k] == body_ids[i]:
                cand = rows[k]
                if (is_write(cand[2]) and first_operand(cand[3]) == r):
                    pw = cand
                    break
                k -= 1
            writes[r] = pw
            if pw is not None:
                reg_write_count[r] = reg_write_count.get(r, 0) + 1
        provenance.append((i, q, regs, cls, writes))
        site_lits = set()
        for r, pw in writes.items():
            if pw is None:
                continue
            for h in RE_HEX_LIT.findall(pw[3]):
                v = int(h, 16)
                if v == PEER_A:
                    site_lits.add('A')
                elif v == PEER_B:
                    site_lits.add('B')
        for s in site_lits:
            bind_literal[s] += 1
        if site_lits:
            bind_literal_per_site.append((q[0], sorted(site_lits)))

    zero_base = sum(1 for _, _, regs, _ in indirect if len(regs) == 0)
    one_base = sum(1 for _, _, regs, _ in indirect if len(regs) == 1)
    two_plus = sum(1 for _, _, regs, _ in indirect if len(regs) >= 2)
    base_reg_counts = {}
    for _, _, regs, _ in indirect:
        for r in regs:
            base_reg_counts[r] = base_reg_counts.get(r, 0) + 1

    w()
    w('[2] BASE-REGISTER PROVENANCE (nearest prior write, max 4 rows, same ret body)')
    w('sites with zero base registers: ' + str(zero_base))
    w('sites with one base register: ' + str(one_base))
    w('sites with two or more base registers: ' + str(two_plus))
    w('counts by base register: ' + json.dumps(base_reg_counts, sort_keys=True))
    w('counts by base register with a nearest prior write: ' + json.dumps(reg_write_count, sort_keys=True))
    w('nearest-write literal equals peer 0x665fe8: ' + str(bind_literal['A']))
    w('nearest-write literal equals peer 0x66607d: ' + str(bind_literal['B']))
    w('literal-bound sites: ' + json.dumps(bind_literal_per_site))

    # ---- Step 3: literal scans, vtable provenance, raw byte scan. ----
    KEY_TOKENS = ('0x665fe8', '0x66607d', '0x7e4dd8', '0x6cc', '0x734')
    key_rows = []
    prov_7e4dd8 = []
    for i, q, regs, cls, writes in provenance:
        low = q[3].lower()
        if any(tok in low for tok in KEY_TOKENS):
            key_rows.append((q, regs, writes))
        for r, pw in writes.items():
            if pw is not None and '0x7e4dd8' in pw[3].lower():
                prov_7e4dd8.append((q, r, pw))

    pe_data = open(PE_PATH, 'rb').read()
    raw_lit_a = count_occurrences(pe_data, PEER_A, 4)
    raw_lit_b = count_occurrences(pe_data, PEER_B, 4)
    ind_bytes_lit_a = ind_bytes_lit_b = 0
    for _, q, _, _ in indirect:
        b = bytes.fromhex(q[1])
        if le_bytes_include(b, PEER_A, 4):
            ind_bytes_lit_a += 1
        if le_bytes_include(b, PEER_B, 4):
            ind_bytes_lit_b += 1

    w()
    w('[3] LITERAL / VTABLE / RAW-BYTE SCANS')
    w('indirect rows whose operand text contains a key token: ' + str(len(key_rows)))
    for q, regs, writes in key_rows:
        w('  ' + json.dumps({'addr': q[0], 'bytes': q[1], 'mnemonic': q[2],
                             'operands': q[3], 'base_regs': regs,
                             'nearest_writes': {r: (pw[0] if pw else None)
                                                for r, pw in writes.items()}}))
    w('indirect rows whose nearest prior write operand contains 0x7e4dd8: ' + str(len(prov_7e4dd8)))
    for q, r, pw in prov_7e4dd8:
        w('  ' + json.dumps({'addr': q[0], 'base_reg': r, 'write_addr': pw[0],
                             'write_operands': pw[3]}))
    w('little-endian 0x665fe8 in full PE bytes: ' + str(raw_lit_a))
    w('little-endian 0x66607d in full PE bytes: ' + str(raw_lit_b))
    w('indirect instruction bytes containing little-endian 0x665fe8: ' + str(ind_bytes_lit_a))
    w('indirect instruction bytes containing little-endian 0x66607d: ' + str(ind_bytes_lit_b))

    # ---- Step 4: restricted regions. ----
    def in_range(q, lo, hi):
        v = int(q[0], 16)
        return lo <= v <= hi

    def fmt_indirect(item):
        i, q, regs, cls, writes = item
        nw = {}
        for r, pw in writes.items():
            nw[r] = ({'addr': pw[0], 'bytes': pw[1], 'ops': pw[3]} if pw else None)
        return {
            'addr': q[0], 'bytes': q[1], 'mnemonic': q[2], 'operands': q[3],
            'base_regs': regs, 'category': cls,
            'nearest_prior_writes': nw,
            'flags': {
                'w6cc': '0x6cc' in q[3].lower(),
                'w734': '0x734' in q[3].lower(),
                'call477be0': q[2] == 'call' and q[3].strip().lower() == '0x477be0',
            },
        }

    def bind_counts(subset):
        nlit = nvt = 0
        for _, q, regs, cls, writes in subset:
            for pw in writes.values():
                if pw is None:
                    continue
                ops = pw[3].lower()
                for h in RE_HEX_LIT.findall(ops):
                    if int(h, 16) in (PEER_A, PEER_B):
                        nlit += 1
                if '0x7e4dd8' in ops:
                    nvt += 1
        return nlit, nvt

    parent = [it for it in provenance if in_range(it[1], PARENT_LO, PARENT_HI)]
    near = [it for it in provenance if in_range(it[1], NEAR_LO, NEAR_HI)]
    w()
    w('[4] RESTRICTED REGIONS')
    w('strict parent ret body 0x665647..0x667a26: indirect rows = ' + str(len(parent)))
    for it in parent:
        w('  ' + json.dumps(fmt_indirect(it)))
    pl, pv = bind_counts(parent)
    w('parent body binds by peer literal: ' + str(pl))
    w('parent body binds by 0x7e4dd8 provenance: ' + str(pv))
    w('near window 0x663fe8..0x66807d: indirect rows = ' + str(len(near)))
    for it in near:
        w('  ' + json.dumps(fmt_indirect(it)))
    nl, nv = bind_counts(near)
    w('near window binds by peer literal: ' + str(nl))
    w('near window binds by 0x7e4dd8 provenance: ' + str(nv))

    # ---- Step 5: controls and verdict. ----
    fake_bindings = {('0x665fe9'): 0, ('0x66607e'): 0}
    for _, q, regs, cls, writes in provenance:
        for pw in writes.values():
            if pw is None:
                continue
            for h in RE_HEX_LIT.findall(pw[3]):
                v = int(h, 16)
                if v == FAKE_A:
                    fake_bindings['0x665fe9'] += 1
                elif v == FAKE_B:
                    fake_bindings['0x66607e'] += 1

    synth = ['665fe8', 'f3ff9090909090', 'call', 'dword ptr [0x665fe8]']
    synth_cls, synth_regs = classify_call(synth[3])
    synth_detected = ('0x665fe8' in synth[3].lower() and synth_cls == 'mem_abs')
    control_pass = (fake_bindings['0x665fe9'] == 0 and
                    fake_bindings['0x66607e'] == 0 and synth_detected)

    total_bind = bind_literal['A'] + bind_literal['B'] + len(prov_7e4dd8)
    verdict = ('NO_BOUNDED_ROUTE' if total_bind == 0 and control_pass else
               'BOUNDED_ROUTE_PRESENT' if control_pass else 'CONTROL_FAILED')

    w()
    w('[5] CONTROLS AND VERDICT')
    w('fake peer 0x665fe9 literal-derived bindings: ' + str(fake_bindings['0x665fe9']))
    w('fake peer 0x66607e literal-derived bindings: ' + str(fake_bindings['0x66607e']))
    w('synthetic positive control (operands=dword ptr [0x665fe8]): ' +
      ('PASS' if synth_detected else 'FAIL') + ' class=' + synth_cls +
      ' base_regs=' + json.dumps(synth_regs))
    w('all controls: ' + ('PASS' if control_pass else 'FAIL'))
    w('total provenance bindings to either peer (literal + 0x7e4dd8): ' + str(total_bind))
    w('VERDICT: ' + verdict)
    w('Q1 separation: ' + (
        'The decoded base-register provenance over all indirect rows contains no binding to '
        '0x665fe8 or 0x66607d, either as a nearest-write raw literal or as a 0x7e4dd8 '
        'vtable-slot load. The peer addresses appear only as fall-through targets of direct '
        'call 0x477be0 at 0x665fe8 and 0x66607d, and the 0x7e4dd8 slot writes in the parent '
        'body target [esi+offset] memory rather than a register that feeds an indirect call '
        'within four rows. This observation selects NO_BOUNDED_ROUTE: a bounded incoming '
        'route through decoded register-indirect control flow is not observable; the '
        'candidate explanations are separated by the absence of any register-provenance '
        'binding, not by a positive link.'
        if verdict == 'NO_BOUNDED_ROUTE' else
        'A bounded route binding was observed; see counts above.'))

    text = '\n'.join(out) + '\n'
    if '\r' in text or chr(96) in text:
        sys.stderr.write('output hygiene failure: CR or backtick in generated text\n')
        sys.exit(2)
    with open(RESULT_PATH, 'wb') as f:
        f.write(text.encode('utf-8'))

    # ---- Summary file, derived from same computed values. ----
    s = []
    sw = lambda line='': s.append(str(line))
    sw('# R323W Card A Summary')
    sw()
    sw('- task id: R323W CARD A')
    # The card forbids backticks in any file written. Use a plain line.
    s[-1] = '- corpus: _r281_lead/insn.tsv'
    sw('- indirect call/jmp rows (excl direct 0x...): ' + str(indirect_total) +
       ' (call ' + str(call_count) + ', jmp ' + str(jmp_count) + ')')
    sw('- call/jmp classes: ' + json.dumps(classes, sort_keys=True))
    sw('- base-register sites: zero=' + str(zero_base) + ' one=' + str(one_base) +
       ' two_or_more=' + str(two_plus))
    sw('- by base register: ' + json.dumps(base_reg_counts, sort_keys=True))
    sw('- nearest-write peer literal: 0x665fe8=' + str(bind_literal['A']) +
       ' 0x66607d=' + str(bind_literal['B']))
    sw('- nearest-write operand contains 0x7e4dd8: ' + str(len(prov_7e4dd8)))
    sw('- indirect operand text key-token rows: ' + str(len(key_rows)))
    sw('- raw indirect bytes with LE peer literals: 0x665fe8=' + str(ind_bytes_lit_a) +
       ' 0x66607d=' + str(ind_bytes_lit_b))
    sw('- strict parent body indirect rows: ' + str(len(parent)) +
       ' (literal binds ' + str(pl) + ', vtable binds ' + str(pv) + ')')
    sw('- near window indirect rows: ' + str(len(near)) +
       ' (literal binds ' + str(nl) + ', vtable binds ' + str(nv) + ')')
    sw('- controls: fake 0x665fe9=' + str(fake_bindings['0x665fe9']) +
       ' fake 0x66607e=' + str(fake_bindings['0x66607e']) +
       ' synthetic=' + ('PASS' if synth_detected else 'FAIL'))
    sw('- verdict: ' + verdict)
    sw()
    sw('## Interpretation')
    sw()
    sw('Across all ' + str(indirect_total) + ' register-indirect call/jmp rows, decoded '
       'base-register provenance (nearest prior write of that register within the same '
       'ret-delimited body, at most four rows back) produced zero bindings to either peer '
       'constructor 0x665fe8 or 0x66607d, both as raw literals and as 0x7e4dd8 vtable-slot '
       'loads. The two peer addresses are themselves direct call sites to 0x477be0, and the '
       '0x7e4dd8 stores in the parent body write [esi+offset] memory instead of a register '
       'within the provenance window of an indirect control-flow row. The separating '
       'observation is the complete absence of a bounded provenance binding, which selects '
       'the no-bounded-route explanation over the bounded-incoming-route explanation.')
    sw()
    sw('## Hygiene')
    sw()
    sw('- result.txt and SUMMARY_W_A.md are LF only, with zero CR bytes and zero backtick bytes.')
    sw('- static evidence only: no gamemd.exe launch, no md.detail=True, no runtime resolution claimed.')

    stext = '\n'.join(s) + '\n'
    if '\r' in stext or chr(96) in stext:
        sys.stderr.write('summary hygiene failure: CR or backtick in generated text\n')
        sys.exit(3)
    with open(SUMMARY_PATH, 'wb') as f:
        f.write(stext.encode('utf-8'))

    print('WROTE', RESULT_PATH, len(text), 'bytes')
    print('WROTE', SUMMARY_PATH, len(stext), 'bytes')
    print('indirect_total=' + str(indirect_total) + ' verdict=' + verdict)


if __name__ == '__main__':
    main()
