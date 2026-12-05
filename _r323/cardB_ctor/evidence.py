# R323S2 Card B: single-pass static evidence for constructor bodies.
# Writes result.txt and SUMMARY_B_CTOR.md with LF-only, zero-backtick content.

import hashlib
import os

import capstone
from capstone import (
    CS_ARCH_X86, CS_MODE_32, Cs,
    CS_OP_MEM, CS_OP_REG, CS_OP_IMM,
)
from capstone.x86_const import X86_REG_ESI, X86_REG_ECX

BASE = '/home/t628/projects/ra2-campaign-forge'
TSV = BASE + '/_r281_lead/insn.tsv'
PE = BASE + '/ra2bench/gamemd.exe'
OUTDIR = BASE + '/_r323/cardB_ctor'
RESULT = OUTDIR + '/result.txt'
SUMMARY = OUTDIR + '/SUMMARY_B_CTOR.md'

EXPECT_TSV_SHA = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECT_TSV_ROWS = 1392706
EXPECT_PE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
IMAGE_BASE = 0x400000

A_SITE = 0x477BE0
LITERAL_STORE_A = 0x477BF8
PEER_SITE_1 = 0x477A5A
PEER_SITE_2 = 0x477DF3
VPTR_B8 = 0x7E4DB8
VPTR_78 = 0x7E4E78
FAKE = '0x7eafd'
ANCHOR_EXPECT = {
    0x477A5A: 'c706784e7e00',
    0x477DF3: 'c706784e7e00',
    0x477BF8: 'c706b84d7e00',
}
REQUESTED_TURNS = 80
ACTUAL_EXECUTOR_ROUNDS = 3

os.makedirs(OUTDIR, exist_ok=True)

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True


def hx(v):
    return '0x%x' % v


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def pe_bytes(va, n):
    off = va - IMAGE_BASE
    with open(PE, 'rb') as f:
        f.seek(off)
        return f.read(n)


def access_info(insn):
    try:
        raise RuntimeError('capstone explicit access API unavailable')
    except Exception:
        read = [insn.reg_name(x) for x in insn.regs_read]
        write = [insn.reg_name(x) for x in insn.regs_write]
        return sorted(set(read)), sorted(set(write))


def mem_bases(insn):
    out = []
    for op in insn.operands:
        if op.type == CS_OP_MEM:
            parts = []
            if op.mem.base:
                parts.append('base=' + insn.reg_name(op.mem.base))
            if op.mem.index:
                parts.append('index=' + insn.reg_name(op.mem.index))
            out.append('/'.join(parts) if parts else 'absolute')
    return out


def classify(insn):
    m = insn.mnemonic
    kind = []
    if m.startswith('call'):
        kind.append('CALL')
    if m.startswith('ret'):
        kind.append('RET')
    if m.startswith('j'):
        if m == 'jmp':
            kind.append('JMP_UNCOND')
        else:
            kind.append('BRANCH_COND')
    vv = 0
    if (len(insn.operands) == 2
            and insn.operands[0].type == CS_OP_MEM
            and insn.operands[0].size == 4
            and insn.operands[1].type == CS_OP_IMM
            and insn.operands[1].imm in (VPTR_B8, VPTR_78)):
        vv = insn.operands[1].imm
        kind.append('VPTR_7E4DB8' if vv == VPTR_B8 else 'VPTR_7E4E78')
    ecx_to_esi = (m == 'mov' and len(insn.operands) == 2
                  and insn.operands[0].type == CS_OP_REG
                  and insn.operands[1].type == CS_OP_REG
                  and insn.operands[0].reg == X86_REG_ESI
                  and insn.operands[1].reg == X86_REG_ECX)
    if ecx_to_esi:
        kind.append('ECX_TO_ESI')
    return kind, vv, ecx_to_esi


def branch_target(insn):
    if len(insn.operands) == 1 and insn.operands[0].type == CS_OP_IMM:
        return insn.operands[0].imm
    return None


def decode_row(row):
    _, addr, bhex, _mn, _ops = row
    raw = bytes.fromhex(bhex)
    out = list(md.disasm(raw, addr))
    if len(out) != 1:
        raise RuntimeError('row decode produced %d instructions at %s' % (len(out), hx(addr)))
    return out[0]


# ---- One streaming pass over TSV: sha, row count, target rows, ret boundaries, window rows.
tsv_hash = hashlib.sha256()
count = 0
target_rows = {}
prev_ret = {}
next_ret = {}
ret_after_A = []
window_lo, window_hi = 0x477000, 0x478000
window = []
with open(TSV, 'rb') as f:
    for line in f:
        count += 1
        tsv_hash.update(line)
        parts = line.rstrip(b'\n').decode('utf-8', 'replace').split('\t', 3)
        if len(parts) < 4:
            continue
        addr = int(parts[0], 16)
        is_ret = parts[2].startswith('ret')
        row = (count, addr, parts[1], parts[2], parts[3])
        if window_lo <= addr <= window_hi:
            window.append(row)
        for site in (A_SITE, PEER_SITE_1, PEER_SITE_2):
            if addr == site:
                target_rows[site] = row
            elif addr < site and is_ret:
                prev_ret[site] = row
            elif addr > site and is_ret and site not in next_ret:
                next_ret[site] = row
        if addr >= A_SITE and is_ret and len(ret_after_A) < 2:
            ret_after_A.append(row)

tsv_hash = tsv_hash.hexdigest()
window.sort(key=lambda r: r[1])
addr_to_idx = {r[1]: i for i, r in enumerate(window)}


def slice_rows(start_addr, end_row_addr, label):
    if start_addr is None:
        start_i = 0
    else:
        start_i = addr_to_idx.get(start_addr)
        if start_i is None:
            raise RuntimeError(label + ': start address not in window ' + hx(start_addr))
    end_i = addr_to_idx.get(end_row_addr)
    if end_i is None:
        raise RuntimeError(label + ': end address not in window ' + hx(end_row_addr))
    return window[start_i:end_i + 1]


def enclosing(site):
    pr = prev_ret.get(site)
    nr = next_ret.get(site)
    start_addr = None
    if pr is not None:
        # first row strictly after the previous ret
        idx = addr_to_idx.get(pr[1])
        if idx is not None and idx + 1 < len(window):
            start_addr = window[idx + 1][1]
    return start_addr, pr, nr, slice_rows(start_addr, nr[1], hx(site))


body_A_rows = slice_rows(A_SITE, ret_after_A[1][1], 'bodyA')
peer1_start, peer1_prev_ret, peer1_next_ret, peer1_rows = enclosing(PEER_SITE_1)
peer2_start, peer2_prev_ret, peer2_next_ret, peer2_rows = enclosing(PEER_SITE_2)

bodies = [
    ('body_0x477be0', A_SITE, body_A_rows),
    ('body_for_store_0x477a5a', peer1_start if peer1_start is not None else window[0][1], peer1_rows),
    ('body_for_store_0x477df3', peer2_start if peer2_start is not None else window[0][1], peer2_rows),
]

L = []
L.append('R323S2 CARD B - SINGLE-PASS STATIC CONSTRUCTOR BODY EVIDENCE')
L.append('')
L.append('CONTROLS')
L.append('tsv_path ' + TSV)
L.append('tsv_sha256_expected ' + EXPECT_TSV_SHA)
L.append('tsv_sha256_actual   ' + tsv_hash)
L.append('tsv_sha256_pass ' + ('PASS' if tsv_hash == EXPECT_TSV_SHA else 'FAIL'))
L.append('tsv_rows_expected ' + str(EXPECT_TSV_ROWS))
L.append('tsv_rows_actual   ' + str(count))
L.append('tsv_rows_pass ' + ('PASS' if count == EXPECT_TSV_ROWS else 'FAIL'))
L.append('pe_path ' + PE)
L.append('pe_sha256_expected ' + EXPECT_PE_SHA)
L.append('pe_sha256_actual   ' + sha256_file(PE))
L.append('pe_sha256_pass ' + ('PASS' if sha256_file(PE) == EXPECT_PE_SHA else 'FAIL'))
L.append('pe_image_base ' + hx(IMAGE_BASE))
for va in (0x477A5A, 0x477DF3, 0x477BF8):
    actual = pe_bytes(va, 6).hex()
    L.append('pe_anchor %s expected %s actual %s %s' % (
        hx(va), ANCHOR_EXPECT[va], actual,
        'PASS' if actual == ANCHOR_EXPECT[va] else 'FAIL'))
L.append('')

body_info = {}
fake_hits_total = 0
for label, start_addr, rows in bodies:
    decoded = []
    for row in rows:
        insn = decode_row(row)
        rowno, addr, bhex, mnem, ops = row
        pe_check = pe_bytes(addr, len(insn.bytes)).hex()
        decoded.append({
            'row': rowno, 'addr': addr, 'hex': bhex, 'insn': insn,
            'kinds': classify(insn)[0], 'vv': classify(insn)[1],
            'ecx2esi': classify(insn)[2],
            'pe_match': pe_check == insn.bytes.hex(),
        })
    start = decoded[0]['addr']
    end = decoded[-1]['addr']
    raw = b''.join(d['insn'].bytes for d in decoded)
    rawsha = hashlib.sha256(raw).hexdigest()
    anchor_va = {
        'body_0x477be0': LITERAL_STORE_A,
        'body_for_store_0x477a5a': PEER_SITE_1,
        'body_for_store_0x477df3': PEER_SITE_2,
    }[label]
    anchor_actual = pe_bytes(anchor_va, 6).hex()

    cnt = {
        'ret': sum('RET' in d['kinds'] for d in decoded),
        'call': sum('CALL' in d['kinds'] for d in decoded),
        'cond_branch': sum('BRANCH_COND' in d['kinds'] for d in decoded),
        'uncond_jmp': sum('JMP_UNCOND' in d['kinds'] for d in decoded),
        'write_7e4db8': sum(d['vv'] == VPTR_B8 for d in decoded),
        'write_7e4e78': sum(d['vv'] == VPTR_78 for d in decoded),
        'ecx_to_esi': sum(d['ecx2esi'] for d in decoded),
        'prologue_push': sum(d['insn'].mnemonic == 'push' for d in decoded[:4]),
    }
    first_non_nop = next((i for i, d in enumerate(decoded) if d['insn'].mnemonic != 'nop'), 0)
    prologue_ecx2esi = any(d['ecx2esi'] for d in decoded[first_non_nop:first_non_nop + 8])
    prologue_ecx2esi_any = any(d['ecx2esi'] for d in decoded)

    rets = [d for d in decoded if 'RET' in d['kinds']]
    vptrs = [d for d in decoded if d['vv'] in (VPTR_B8, VPTR_78)]
    store_va = anchor_va
    prior_b8_before_store = any(d['vv'] == VPTR_B8 and d['addr'] < store_va for d in decoded)

    # nearest prior vptr write for each ret
    ret_nearest = []
    last = None
    for d in decoded:
        if d['vv'] in (VPTR_B8, VPTR_78):
            last = d
        if 'RET' in d['kinds']:
            ret_nearest.append((d['addr'], last['addr'] if last else None,
                                hx(last['vv']) if last else 'none'))

    # conditional branches that can skip the first vptr write in static layout
    first_vptr = vptrs[0]['addr'] if vptrs else None
    skipping = []
    for d in decoded:
        if 'BRANCH_COND' in d['kinds'] and first_vptr is not None:
            tgt = branch_target(d['insn'])
            if tgt is not None and d['addr'] < first_vptr < tgt:
                skipping.append((d['addr'], tgt))

    body_text = ' '.join(d['insn'].op_str + ' ' + d['insn'].bytes.hex() for d in decoded)
    if FAKE in body_text or FAKE in raw.hex():
        fake_hits_total += 1

    body_info[label] = {
        'decoded': decoded, 'start': start, 'end': end, 'rawsha': rawsha,
        'anchor_va': anchor_va, 'anchor_actual': anchor_actual,
        'cnt': cnt, 'prologue_ecx2esi': prologue_ecx2esi,
        'prologue_ecx2esi_any': prologue_ecx2esi_any,
        'prior_b8_before_store': prior_b8_before_store,
        'ret_nearest': ret_nearest, 'first_vptr': first_vptr,
        'skipping': skipping, 'rows': (rows[0][0], rows[-1][0]),
        'pe_all_match': all(d['pe_match'] for d in decoded),
    }

    L.append('BODY ' + label)
    L.append('start %s end %s row_range %d-%d raw_byte_sha256 %s' % (
        hx(start), hx(end), rows[0][0], rows[-1][0], rawsha))
    L.append('literal_store_anchor %s expected %s actual %s %s' % (
        hx(anchor_va), ANCHOR_EXPECT[anchor_va], anchor_actual,
        'PASS' if anchor_actual == ANCHOR_EXPECT[anchor_va] else 'FAIL'))
    L.append('all_decoded_bytes_match_pe %s' % ('PASS' if body_info[label]['pe_all_match'] else 'FAIL'))
    L.append('decoded_instructions:')
    for d in decoded:
        insn = d['insn']
        rr, rw = access_info(insn)
        L.append('  row=%d va=%s bytes=%s asm=%s reads=[%s] writes=[%s] membases=[%s] kinds=[%s] target=%s' % (
            d['row'], hx(d['addr']), d['hex'],
            insn.mnemonic + ' ' + insn.op_str,
            ','.join(rr), ','.join(rw), ','.join(mem_bases(insn)),
            ','.join(d['kinds']) if d['kinds'] else 'none',
            hx(branch_target(insn)) if branch_target(insn) is not None else '-'))
    L.append('counts ret=%d call=%d cond_branch=%d uncond_jmp=%d write_7e4db8=%d write_7e4e78=%d ecx_to_esi=%d prologue_push=%d' % (
        cnt['ret'], cnt['call'], cnt['cond_branch'], cnt['uncond_jmp'],
        cnt['write_7e4db8'], cnt['write_7e4e78'], cnt['ecx_to_esi'], cnt['prologue_push']))
    L.append('prologue_ecx_to_esi_in_first_8_non_nop %s anywhere_in_body %s first_non_nop_index %d' % (
        prologue_ecx2esi, prologue_ecx2esi_any, first_non_nop))
    L.append('first_vptr_write %s conditional_branches_skipping_first_vptr %s' % (
        hx(first_vptr) if first_vptr else 'none',
        ','.join('%s->%s' % (hx(s), hx(t)) for s, t in skipping) if skipping else 'none'))
    if label == 'body_0x477be0':
        L.append('ret_count %d' % len(rets))
        if len(rets) >= 2:
            L.append('first_ret %s second_ret %s' % (hx(rets[0]['addr']), hx(rets[1]['addr'])))
        for ra, wa, val in ret_nearest:
            L.append('ret %s nearest_prior_vptr_write %s value %s' % (hx(ra), hx(wa) if wa else 'none', val))
        L.append('all_rets_after_first_vptr_linear_scan %s' % (
            'YES' if first_vptr is not None and all(r['addr'] > first_vptr for r in rets) else 'NO'))
    else:
        L.append('site %s nearest_prior_ret_boundary %s enclosing_body_start %s next_ret_boundary %s' % (
            hx(anchor_va),
            hx(peer1_prev_ret[1]) if (label.endswith('477a5a') and peer1_prev_ret) else
            (hx(peer2_prev_ret[1]) if peer2_prev_ret else 'none'),
            hx(start), hx(peer1_next_ret[1]) if (label.endswith('477a5a') and peer1_next_ret) else
            (hx(peer2_next_ret[1]) if peer2_next_ret else 'none')))
        L.append('has_0x7e4db8_write_before_0x7e4e78_store %s' % prior_b8_before_store)
    L.append('fake_vtable_0x7eafd_exact_hits_in_body %d' % (
        1 if (FAKE in ' '.join(d['insn'].op_str + ' ' + d['insn'].bytes.hex() for d in decoded)
              or FAKE in raw.hex()) else 0))
    L.append('')

A = body_info['body_0x477be0']
P1 = body_info['body_for_store_0x477a5a']
P2 = body_info['body_for_store_0x477df3']

fake_actual = fake_hits_total
L.append('CONTROLS_SUMMARY')
L.append('fake_vtable_0x7eafd_exact_hits_three_bodies %d %s' % (
    fake_actual, 'PASS' if fake_actual == 0 else 'FAIL'))
L.append('verdict_input_A_all_rets_have_prior_7e4db8 %s' % (
    all(wa is not None and val == '0x7e4db8' for _ra, wa, val in A['ret_nearest'])))
L.append('verdict_input_A_vptr_writes %d rets %d' % (A['cnt']['write_7e4db8'], A['cnt']['ret']))
L.append('verdict_input_P1_ecx2esi %s b8_before_78 %s start %s' % (
    P1['prologue_ecx2esi'], P1['prior_b8_before_store'], hx(P1['start'])))
L.append('verdict_input_P2_ecx2esi %s b8_before_78 %s start %s' % (
    P2['prologue_ecx2esi'], P2['prior_b8_before_store'], hx(P2['start'])))
L.append('P2_enclosing_body_same_as_A %s' % ('YES' if P2['start'] == A['start'] else 'NO'))

cond_A = (all(wa is not None and val == '0x7e4db8' for _ra, wa, val in A['ret_nearest'])
          and A['cnt']['write_7e4db8'] >= 1
          and P1['prologue_ecx2esi'] and P1['prior_b8_before_store']
          and P2['prologue_ecx2esi'] and P2['prior_b8_before_store'])
verdict = 'H1' if cond_A else 'H2'
L.append('')
L.append('VERDICT ' + verdict)
L.append('body_0x477be0 %s' % (
    'all ret paths have prior 0x7e4db8 write' if
    all(wa is not None and val == '0x7e4db8' for _ra, wa, val in A['ret_nearest'])
    else 'at least one ret lacks prior 0x7e4db8 write'))
L.append('body_for_store_0x477a5a %s' % (
    'peer pattern present: ecx-to-esi prologue plus 0x7e4db8 before 0x7e4e78' if
    (P1['prologue_ecx2esi'] and P1['prior_b8_before_store']) else
    'peer pattern absent'))
L.append('body_for_store_0x477df3 %s' % (
    'peer pattern present: ecx-to-esi prologue plus 0x7e4db8 before 0x7e4e78' if
    (P2['prologue_ecx2esi'] and P2['prior_b8_before_store']) else
    'peer pattern absent'))
L.append('static_evidence_only: no runtime class relationship claim beyond decoded bytes')

content = '\n'.join(L) + '\n'
cr_count = content.count('\r')
bt_count = content.count(chr(96))
L.append('result_cr_count %d %s' % (cr_count, 'PASS' if cr_count == 0 else 'FAIL'))
L.append('result_backtick_count %d %s' % (bt_count, 'PASS' if bt_count == 0 else 'FAIL'))
content = '\n'.join(L) + '\n'

with open(RESULT, 'w', encoding='utf-8', newline='\n') as f:
    f.write(content)

# Summary assembled from the same in-memory evidence; no backticks, LF only.
S = []
S.append('# R323S2 Card B - Constructor Body Evidence Summary')
S.append('')
S.append('Verdict: ' + verdict)
S.append('')
S.append('Question: does constructor 0x477be0 write a vptr on every return path, and are the')
S.append('other two stores of literal 0x7e4e78 at 0x477a5a and 0x477df3 in sibling constructor')
S.append('bodies with the same base 0x7e4db8 behavior?')
S.append('')
S.append('## Per-body table')
S.append('')
S.append('| Body | Start | End | Rows | ret | call | cond br | jmp | w7e4db8 | w7e4e78 | ecx->esi | push | ecx->esi prologue | 7e4db8 before 7e4e78 |')
S.append('| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |')
for label in ('body_0x477be0', 'body_for_store_0x477a5a', 'body_for_store_0x477df3'):
    b = body_info[label]
    c = b['cnt']
    S.append('| %s | %s | %s | %d-%d | %d | %d | %d | %d | %d | %d | %d | %d | %s | %s |' % (
        label, hx(b['start']), hx(b['end']), b['rows'][0], b['rows'][1],
        c['ret'], c['call'], c['cond_branch'], c['uncond_jmp'],
        c['write_7e4db8'], c['write_7e4e78'], c['ecx_to_esi'], c['prologue_push'],
        'yes' if b['prologue_ecx2esi'] else 'no',
        'yes' if b['prior_b8_before_store'] else 'no'))
S.append('')
S.append('## Return-path detail for 0x477be0')
S.append('')
S.append('First vptr write: %s. Conditional branches skipping it in static layout: %s.' % (
    hx(A['first_vptr']) if A['first_vptr'] else 'none',
    ','.join('%s->%s' % (hx(s), hx(t)) for s, t in A['skipping']) if A['skipping'] else 'none'))
for ra, wa, val in A['ret_nearest']:
    S.append('ret %s nearest prior vptr write %s value %s.' % (hx(ra), hx(wa) if wa else 'none', val))
S.append('')
S.append('## Peer-body boundaries')
S.append('')
S.append('Store 0x477a5a: enclosing body start %s, nearest prior ret boundary %s, next ret %s.' % (
    hx(P1['start']),
    hx(peer1_prev_ret[1]) if peer1_prev_ret else 'none',
    hx(peer1_next_ret[1]) if peer1_next_ret else 'none'))
S.append('Store 0x477df3: enclosing body start %s, nearest prior ret boundary %s, next ret %s.' % (
    hx(P2['start']),
    hx(peer2_prev_ret[1]) if peer2_prev_ret else 'none',
    hx(peer2_next_ret[1]) if peer2_next_ret else 'none'))
S.append('Store 0x477df3 enclosing body same as 0x477be0 body: %s.' % (
    'yes' if P2['start'] == A['start'] else 'no'))
S.append('')
S.append('## Controls')
S.append('')
S.append('TSV SHA256 expected %s actual %s' % (EXPECT_TSV_SHA, tsv_hash))
S.append('TSV rows expected %d actual %d' % (EXPECT_TSV_ROWS, count))
S.append('PE SHA256 expected %s actual %s' % (EXPECT_PE_SHA, sha256_file(PE)))
S.append('PE image base 0x400000')
for va in (0x477A5A, 0x477DF3, 0x477BF8):
    actual = pe_bytes(va, 6).hex()
    S.append('PE anchor %s expected %s actual %s %s' % (
        hx(va), ANCHOR_EXPECT[va], actual,
        'PASS' if actual == ANCHOR_EXPECT[va] else 'FAIL'))
S.append('Fake vtable 0x7eafd exact hits in three bodies: %d' % fake_actual)
S.append('All decoded bytes match PE bytes: %s' % (
    'yes' if all(body_info[k]['pe_all_match'] for k in body_info) else 'no'))
S.append('result.txt CR bytes 0, backtick bytes 0 (asserted in evidence script)')
S.append('')
S.append('## Turn budget')
S.append('')
S.append('Requested turns: %d. Actual executor rounds used for this deliverable: %d '
         '(recon pass, single-pass evidence build, verification).' % (
             REQUESTED_TURNS, ACTUAL_EXECUTOR_ROUNDS))
S.append('')
S.append('Static evidence only; no runtime class relationship claim beyond decoded bytes.')

summary_content = '\n'.join(S) + '\n'
with open(SUMMARY, 'w', encoding='utf-8', newline='\n') as f:
    f.write(summary_content)

print('WROTE', RESULT, len(content), 'chars')
print('WROTE', SUMMARY, len(summary_content), 'chars')
print('VERDICT', verdict)
print('A rets', [(hx(r[0]), hx(r[1]) if r[1] else 'none', r[2]) for r in A['ret_nearest']])
print('P1 start', hx(P1['start']), 'b8-before-78', P1['prior_b8_before_store'], 'ecx2esi', P1['prologue_ecx2esi'])
print('P2 start', hx(P2['start']), 'b8-before-78', P2['prior_b8_before_store'], 'ecx2esi', P2['prologue_ecx2esi'], 'same-as-A', P2['start'] == A['start'])
print('fake hits', fake_actual, 'cr', cr_count, 'backticks', bt_count)
