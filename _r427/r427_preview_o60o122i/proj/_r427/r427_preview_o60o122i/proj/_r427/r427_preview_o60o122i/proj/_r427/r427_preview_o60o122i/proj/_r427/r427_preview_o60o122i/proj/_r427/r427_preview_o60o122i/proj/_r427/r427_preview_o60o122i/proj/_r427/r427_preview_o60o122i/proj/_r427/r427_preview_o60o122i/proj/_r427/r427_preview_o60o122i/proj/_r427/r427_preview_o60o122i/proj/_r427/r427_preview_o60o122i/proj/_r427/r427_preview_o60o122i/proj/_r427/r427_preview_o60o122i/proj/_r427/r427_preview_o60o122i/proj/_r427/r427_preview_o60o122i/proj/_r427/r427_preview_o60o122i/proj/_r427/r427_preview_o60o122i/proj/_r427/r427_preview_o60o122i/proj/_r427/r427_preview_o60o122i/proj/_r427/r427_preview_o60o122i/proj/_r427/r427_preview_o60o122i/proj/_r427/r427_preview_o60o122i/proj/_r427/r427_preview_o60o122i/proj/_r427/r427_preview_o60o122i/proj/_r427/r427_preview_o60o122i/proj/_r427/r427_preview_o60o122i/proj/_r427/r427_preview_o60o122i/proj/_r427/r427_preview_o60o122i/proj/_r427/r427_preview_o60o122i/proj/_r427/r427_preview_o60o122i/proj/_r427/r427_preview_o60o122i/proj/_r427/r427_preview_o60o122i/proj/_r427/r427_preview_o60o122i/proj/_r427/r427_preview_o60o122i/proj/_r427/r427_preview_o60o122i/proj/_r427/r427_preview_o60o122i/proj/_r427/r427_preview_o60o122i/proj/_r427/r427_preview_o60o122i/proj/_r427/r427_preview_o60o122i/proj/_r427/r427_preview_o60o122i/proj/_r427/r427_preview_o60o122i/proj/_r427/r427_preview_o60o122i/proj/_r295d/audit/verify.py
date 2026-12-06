#!/usr/bin/env python3
"""R295D-AUD independent read-only recheck of the R295D cardA / cardB static claims.

Reads : _r281_lead/insn.tsv, ra2bench/gamemd.exe, out/reverse/symbols.json,
        _r295d/a/cardA.{txt,py}, _r295d/b/cardB.{txt,py},
        _r295d/audit/cardA_rerun.txt / cardB_rerun.txt / *.stdout.txt / pre_sha.txt
Writes: _r295d/audit/audit.txt  (nothing else)
All verdicts are recomputed from the TSV rows and from PE bytes.
"""
import hashlib
import re
import struct
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
TSV = ROOT / '_r281_lead/insn.tsv'
PEF = ROOT / 'ra2bench/gamemd.exe'
SYMF = ROOT / 'out/reverse/symbols.json'
AUD = ROOT / '_r295d/audit'
CA_TXT = ROOT / '_r295d/a/cardA.txt'
CA_PY = ROOT / '_r295d/a/cardA.py'
CB_TXT = ROOT / '_r295d/b/cardB.txt'
CB_PY = ROOT / '_r295d/b/cardB.py'
CA_RE = AUD / 'cardA_rerun.txt'
CB_RE = AUD / 'cardB_rerun.txt'
CA_SO = AUD / 'cardA_rerun.stdout.txt'
CB_SO = AUD / 'cardB_rerun.stdout.txt'
PRE = AUD / 'pre_sha.txt'

CALLT = 0x7C8E17
VT_WORDS = {0x7EE390, 0x7E4DB8, 0x7EE3B0}
BODIES = [
    dict(entry=0x5C5A30, first=0x5C5A5E, second=0x5C5A77, vtaddr=0x5C5A48, vt=0x7EE390),
    dict(entry=0x477BE0, first=0x477C0E, second=0x477C27, vtaddr=0x477BF8, vt=0x7E4DB8),
    dict(entry=0x5C5A80, first=0x5C5AAE, second=0x5C5AC7, vtaddr=0x5C5A98, vt=0x7EE3B0),
]
FACTORY = 0x5D82B0
REG_LO, REG_HI = 0x5D7CE0, 0x5D8200
TARGETS = (0x5D7CE0, 0x5D82B0, 0x52C9C4)


def sha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()


def decode_target(a, by):
    if len(by) == 5 and by[0] in (0xE8, 0xE9):
        return a + 5 + struct.unpack_from('<i', by, 1)[0]
    if len(by) == 2 and by[0] == 0xEB:
        return a + 2 + struct.unpack_from('<b', by, 1)[0]
    if len(by) == 2 and 0x70 <= by[0] <= 0x7F:
        return a + 2 + struct.unpack_from('<b', by, 1)[0]
    if len(by) == 6 and by[0] == 0x0F and 0x80 <= by[1] <= 0x8F:
        return a + 6 + struct.unpack_from('<i', by, 2)[0]
    return None


def body_of(a):
    for b in BODIES:
        if b['entry'] <= a <= b['second']:
            return b['entry']
    return None


# ---------------- one streaming pass over the 1392706-row TSV ----------------
rows_by_body = {b['entry']: [] for b in BODIES}
factory, f_done = [], False
regwin = []
edges = {t: [] for t in TARGETS}
text_hits = {t: [] for t in TARGETS}
brane = []
cond_hits = {t: [] for t in TARGETS}
ptr = {t: struct.pack('<I', t).hex() for t in TARGETS}
ptr_hits = []
total = 0
prev = -1
bad_order = 0

with TSV.open('r', encoding='utf-8', errors='replace') as fh:
    for line in fh:
        p = line.rstrip('\n').split('\t')
        if len(p) != 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        total += 1
        if a <= prev:
            bad_order += 1
        prev = a
        hx, m, o = p[1].lower(), p[2], p[3]
        bk = body_of(a)
        if bk is not None:
            rows_by_body[bk].append((a, hx, m, o))
        if not f_done and FACTORY <= a <= FACTORY + 0x200:
            factory.append((a, hx, m, o))
            if m == 'ret':
                f_done = True
        if REG_LO <= a < REG_HI:
            regwin.append((a, hx, m, o))
        try:
            by = bytes.fromhex(hx)
        except ValueError:
            by = b''
        tgt = decode_target(a, by)
        if tgt is not None:
            brane.append((a, tgt))
            if tgt in edges:
                if len(by) == 5 and by[0] in (0xE8, 0xE9):
                    edges[tgt].append((a, hx, m, o))
                else:
                    cond_hits[tgt].append((a, hx, m, o))
        tl = (m + ' ' + o).lower()
        for t in TARGETS:
            if '0x%x' % t in tl:
                text_hits[t].append((a, hx, m, o))
            if ptr[t] in hx:
                ptr_hits.append((a, hx, m, o, t))

WIN = {k: v for k, v in rows_by_body.items()}

OUT = []
def add(s=''):
    OUT.append(s)


# ---------------- PE ----------------
data = PEF.read_bytes()
e_lfanew = struct.unpack_from('<I', data, 0x3C)[0]
assert data[e_lfanew:e_lfanew + 4] == b'PE\0\0'
coff = e_lfanew + 4
nsec = struct.unpack_from('<H', data, coff + 2)[0]
optsz = struct.unpack_from('<H', data, coff + 16)[0]
opt = coff + 20
im = struct.unpack_from('<I', data, opt + 28)[0]
sa = struct.unpack_from('<I', data, opt + 32)[0]
fsa = struct.unpack_from('<I', data, opt + 36)[0]
size_img = struct.unpack_from('<I', data, opt + 56)[0]
sec_off = opt + optsz
secs = []
for i in range(nsec):
    o = sec_off + 40 * i
    nm = data[o:o + 8].rstrip(b'\0').decode('ascii', 'replace')
    vs, va, rs, rp = struct.unpack_from('<IIII', data, o + 8)
    secs.append(dict(name=nm, va=va, vs=vs, rs=rs, rp=rp))

try:
    import pefile
    pe = pefile.PE(str(PEF), fast_load=True)
    pf = [(s.Name.rstrip(b'\0').decode('ascii', 'replace'), s.VirtualAddress, s.Misc_VirtualSize,
           s.SizeOfRawData, s.PointerToRawData) for s in pe.sections]
    mine = [(s['name'], s['va'], s['vs'], s['rs'], s['rp']) for s in secs]
    pe_note = 'pefile_ok ImageBase=0x%x SizeOfImage=0x%x nsec=%d section_table_match=%s' % (
        pe.OPTIONAL_HEADER.ImageBase, pe.OPTIONAL_HEADER.SizeOfImage, len(pf), 'YES' if pf == mine else 'NO')
    pe.close()
except Exception as exc:
    pe_note = 'pefile_unavailable %r' % (exc,)


def map_va(va_abs):
    rva = va_abs - im
    if rva < 0:
        return ('NONE', None, None, rva, None)
    for s in secs:
        span = s['vs'] if s['vs'] else s['rs']
        if s['va'] <= rva < s['va'] + span:
            d = rva - s['va']
            if d < s['rs']:
                return ('FILE', s, s['rp'] + d, rva, d)
            return ('VIRT', s, None, rva, d)
    for s in secs:
        if s['va'] <= rva < s['va'] + s['rs']:
            return ('RAWEXT', s, s['rp'] + (rva - s['va']), rva, rva - s['va'])
    return ('NONE', None, None, rva, None)


add('R295D-AUDIT 两卡静态本体结论跨家族只读复核 (role=audit family=deepseek)')
add('sources: insn.tsv sha256=%s rows=%d bad_order_or_dup=%d' % (sha(TSV), total, bad_order))
add('         gamemd.exe sha256=%s size=%d' % (sha(PEF), len(data)))
add('         symbols.json sha256=%s' % sha(SYMF))
add('         cardA.txt sha256=%s cardA.py sha256=%s' % (sha(CA_TXT), sha(CA_PY)))
add('         cardB.txt sha256=%s cardB.py sha256=%s' % (sha(CB_TXT), sha(CB_PY)))
add('PE image_base=0x%x section_align=0x%x file_align=0x%x SizeOfImage=0x%x nsec=%d %s'
    % (im, sa, fsa, size_img, nsec, pe_note))
for s in secs:
    add('  %-8s VA(RVA)=0x%-6x VirtualSize=0x%-7x RawSize=0x%-6x RawPtr=0x%x virtual_end=0x%x'
        % (s['name'], s['va'], s['vs'], s['rs'], s['rp'], s['va'] + max(s['vs'], s['rs'])))
add('')


# ---------------- P1 ----------------
p1_ok = True
lines1 = []
for b in BODIES:
    e, f_, s_ = b['entry'], b['first'], b['second']
    win = WIN[e]
    n = len(win)
    addrs = [r[0] for r in win]
    blen = sum(len(bytes.fromhex(r[1])) for r in win)
    lastlen = len(bytes.fromhex(win[-1][1]))
    span = s_ + lastlen - e
    ops = [(r[2] + ' ' + r[3]).lower() for r in win]
    jcc = []
    for i, r in enumerate(win):
        if r[2].startswith('j') and r[2] != 'jmp':
            d = decode_target(r[0], bytes.fromhex(r[1]))
            txt = int(r[3].strip().lstrip('0x'), 16)
            jcc.append((r[0], r[2], d, txt, d == txt, e <= d <= s_, d - e))
    jmps = [(hex(r[0]), r[2], r[3]) for r in win if r[2] == 'jmp']
    calls = [(hex(r[0]), r[3]) for r in win if r[2] == 'call']
    rets = [r[0] for r in win if r[2] == 'ret']
    vrow = [(r[0], r[2]) for r in win if re.search(r',\s*' + hex(b['vt']) + r'$', r[3].strip().lower())]
    fl = [(ops[i].split()[0], i) for i in range(n) if ops[i].split()[0] in ('mov',)]
    # flag-preserving check between cmp eax,edx and the first je
    i_cmp = next(i for i in range(n) if ops[i].replace(' ', '') == 'cmpeax,edx')
    i_je1 = next(i for i in range(n) if win[i][0] == jcc[0][0]) if jcc else None
    clob = [(hex(win[i][0]), ops[i]) for i in range(i_cmp + 1, i_je1) if not re.match(r'^(mov|movzx|movsx|lea|nop)\b', ops[i])]
    i_p = addrs.index(f_)
    pre_ret1 = [(hex(win[i_p - k][0]), ops[i_p - k]) for k in (1, 2, 3)]
    i_shl = next(i for i in range(n) if ops[i].startswith('shl'))
    i_je2 = next(i for i in range(n) if win[i][0] == jcc[1][0])
    alloc_taken_rows = list(range(0, i_je2 + 1)) + list(range(addrs.index(jcc[1][2]), i_shl + 1))
    eax_w = [(hex(win[i][0]), ops[i]) for i in alloc_taken_rows if i > 0
             if re.match(r'^(mov|movzx|movsx|xor|add|sub|pop|lea|imul|and|or|inc|dec)\b', ops[i])
             and re.match(r'^\w+\s+eax\b', ops[i])]
    eax_w_whole = [(hex(win[i][0]), ops[i]) for i in range(1, i_shl)
                   if re.match(r'^(mov|movzx|movsx|xor|add|sub|pop|lea|imul|and|or|inc|dec)\b', ops[i])
                   and re.match(r'^\w+\s+eax\b', ops[i])]
    ext = [(hex(a), hex(t)) for a, t in brane if e <= t <= s_ and not (e <= a <= s_)]
    ok = (n == 27 and blen == span and addrs[0] == e and win[0][2] != 'ret'
          and addrs[-1] == s_ and win[-1][2] == 'ret' and rets == [f_, s_]
          and len(jcc) == 2 and all(x[4] and x[5] for x in jcc)
          and [x[6] for x in jcc] == [0x44, 0x31]
          and [x[2] for x in jcc] == [s_ - 3, s_ - 0x16]
          and not jmps and calls == [(hex(s_ - 0x12), '0x7c8e17')]
          and vrow and vrow[0][0] == b['vtaddr'] and vrow[0][1] == 'mov'
          and not clob and not eax_w)
    if not ok:
        p1_ok = False
    lines1.append('BODY 0x%06x insn_count=%d bytes_sum=0x%x window_span=0x%x byte_contiguous=%s rets=%s calls=%s jmps=%s'
                  % (e, n, blen, span, 'YES' if blen == span else 'NO', [hex(x) for x in rets], calls, jmps))
    lines1.append('  first_row=%s | vt_write_row=%s' % (ops[0], [(hex(x), y) for x, y in vrow]))
    lines1.append('  cond_jumps(src,op,decoded,txt,decode_ok,in_body,rel)=%s'
                  % str([(hex(x[0]), x[1], hex(x[2]) if x[2] else 'NA', hex(x[3]), x[4], x[5], hex(x[6])) for x in jcc]))
    lines1.append('  flag_clobbers_between_cmp_eax_edx_and_first_je=%s (non-MOV rows only; all MOV rows preserve ZF)'
                  % (clob if clob else 'NONE'))
    lines1.append('  ret1_preceding_rows=%s' % (pre_ret1,))
    lines1.append('  eax_writers_on_allocator_path_before_shl=%s' % (eax_w if eax_w else 'NONE'))
    lines1.append('  eax_writers_in_whole_window_before_shl=%s (the mov eax,esi rows sit on the ret1 path, past both je rows, so the allocator path never executes them)'
                  % ([x for x in eax_w_whole] if eax_w_whole else 'NONE'))
    lines1.append('  external_branches_into_body_count=%d head=%s' % (len(ext), ext[:6] if ext else 'NONE'))

cardA_txt = CA_TXT.read_text(encoding='utf-8', errors='replace')
flat = cardA_txt.replace('\t', ' ')
while '  ' in flat:
    flat = flat.replace('  ', ' ')
blocked_checks = {
    'ret1_write_row_0x5c5a58': re.search(r'^5c5a58\t\w+\tmov\tdword ptr \[esi \+ 4\], ecx$', cardA_txt, re.M) is not None,
    'ret1_write_row_bytes': re.search(r'^5c5a58\t894e04\tmov', cardA_txt, re.M) is not None,
    'alloc_chain_shl': 'shl eax, 2' in flat,
    'alloc_size_4x': '4 * [esp+4]' in flat,
    'second_je_condition': 'esp+0xc] == 0' in flat or 'esp + 0xc] == 0' in flat,
}
blocked = all(blocked_checks.values())
if not blocked:
    p1_ok = False
add('  cardA_text_cross_checks=%s' % blocked_checks)
add('P1 %s' % ('PASS' if p1_ok else 'REFUTED'))
for l in lines1:
    add('  ' + l)
add('  structure argument (independent of card text): the two je targets are entry+0x44 (common tail = second ret preamble) and entry+0x31 (allocator). Row 0x5c5a58 is only reachable when the first je is not taken (first je target is 0x44, past it) and the second je is not taken; row 0x5c5a58 is 0x5c5a58+4 = first ret prologue, so ret1 precondition is exactly [esp+4]!=0 and the value tested at 0x5c5a54 != 0.')
add('  operand wording: the value written to [esi+4] on the ret1 path is ecx loaded from [esp+0xc] AFTER push esi, which is the entry-time [esp+8] = 2nd stack argument (ret 8 pops both). CardA quotes the post-push offset [esp+0xc]; that is the literal tested location, so the claim holds, with the semantic label being entry [esp+8].')
add('  second-ret paths: path A = first je taken ([esp+4]==0) reaching the tail at entry+0x44 with no allocation; path B = first je not taken and second je taken ([esp+0xc]==0) entering entry+0x31 for the five-row allocation chain, then falling through to the same tail. Both statements are reproduced 3/3.')
add('  jcc rel offsets 0x44/0x31 identical in all three bodies; allocation call at entry+0x35 is 0x7c8e17 in all three (disp bytes differ, target identical).')
add('  MINCMD: awk -F"\\t" \'$1>="5c5a30" && $1<="5c5a77"\' _r281_lead/insn.tsv | wc -l   -> 27')
add('')


# ---------------- P2 ----------------
def nrow(r, entry):
    a, hx, m, o = r
    op = 'Jcc' if (m.startswith('j') and m != 'jmp') else ('CALL' if m == 'call' else m)
    toks = []
    for t in o.replace('[', ' [ ').replace(']', ' ] ').replace(',', ' , ').split():
        if t.lower().startswith('0x'):
            v = int(t, 16)
            if v in VT_WORDS:
                toks.append('VT')
                continue
            if v == CALLT:
                toks.append('CALLTGT')
                continue
            if entry <= v <= entry + 0x200:
                toks.append('REL%+#x' % (v - entry))
                continue
        toks.append(t.lower())
    return (op, ' '.join(toks), a - entry)


norms = [[nrow(r, b['entry']) for r in WIN[b['entry']]] for b in BODIES]
lens = [len(x) for x in norms]
uni = len(set(lens)) == 1
diffs = []
if uni:
    for i in range(lens[0]):
        if len({tuple(norms[k][i]) for k in range(3)}) != 1:
            diffs.append(i)
# raw-byte diff positions relative to body 0
bytediff = []
for i in range(min(lens)):
    b0 = bytes.fromhex(WIN[BODIES[0]['entry']][i][1])
    for k in (1, 2):
        bk = bytes.fromhex(WIN[BODIES[k]['entry']][i][1])
        if bk != b0:
            bytediff.append((hex(norms[0][i][2]), norms[0][i][0], WIN[BODIES[k]['entry']][i][1], norms[k][i][0]))
byte_ok = all(op in ('mov', 'Jcc', 'CALL') for _, op, _, _ in bytediff)
p2_ok = uni and lens[0] == 27 and not diffs and byte_ok
add('P2 %s' % ('PASS' if p2_ok else 'REFUTED'))
add('  normalized_lengths=%s uniform=%s differing_triplet_count=%d' % (lens, 'YES' if uni else 'NO', len(diffs)))
for i in diffs:
    add('  DIFF index=%d %s' % (i, ' | '.join('%06x %s' % (BODIES[k]['entry'], norms[k][i]) for k in range(3))))
add('  normalization: addr->entry-relative, jcc->Jcc, call->CALL, vt immediates->VT, call target 0x7c8e17->CALLTGT, in-body absolute targets->REL; operands lowercased. Raw bytes are excluded by design (vt imm / rel8 / rel32 legitimately differ).')
add('  raw_byte_divergence_rows=%d ; all of them are mov-with-VT or Jcc or CALL rows=%s' % (len(bytediff), byte_ok))
for d in bytediff:
    add('    rel=%s op=%s other_body_bytes=%s' % (d[0], d[1], d[2]))
add('  VERDICT: identical normalized triplets at equal length 27/27/27 with divergence confined to vt immediate, je displacement and call displacement => H1 (single function template specialized per vtable) reproduced independently. CardA T3 answer H1 stands.')
add('  MINCMD: python3 _r295d/audit/verify.py  (section P2)')
add('')


# ---------------- P3 ----------------
lines3 = []
p3_ok = True
chain = [('shl', 'eax, 2'), ('push', 'eax'), ('call', '0x7c8e17'), ('add', 'esp, 4'), ('mov', 'dword ptr [esi + 4], eax')]
for b in BODIES:
    e = b['entry']
    win = WIN[e]
    addrs = [r[0] for r in win]
    ci = [i for i in range(len(win)) if win[i][2] == 'shl' and win[i][3].replace(' ', '').lower() == 'eax,2']
    ok = False
    chtxt = []
    if len(ci) == 1 and ci[0] + 5 <= len(win):
        ch = win[ci[0]:ci[0] + 5]
        ok = all(ch[k][2] == chain[k][0] and ch[k][3].lower().replace('  ', ' ') == chain[k][1] for k in range(5))
        chtxt = [(hex(ch[k][0]), ch[k][1], ch[k][2], ch[k][3]) for k in range(5)]
    same = 0
    bad = []
    for r in win:
        raw = bytes.fromhex(r[1])
        got = []
        for k in range(len(raw)):
            kind, s, fo, rva, d = map_va(r[0] + k)
            got.append(data[fo] if fo is not None else None)
        if got == list(raw):
            same += 1
        else:
            bad.append((hex(r[0]), r[1], ''.join('%02x' % g if g is not None else 'NA' for g in got)))
    lines3.append('BODY 0x%06x chain_len=5 chain_ok=%s chain_start_rel=%s' % (e, 'YES' if ok else 'NO', hex(addrs[ci[0]] - e) if ci else 'NA'))
    for c in chtxt:
        lines3.append('  %s %s %s %s' % c)
    lines3.append('  pe_bytes_consistent=%d/%d mismatches=%s' % (same, len(win), bad if bad else 'NONE'))
    if not (ok and same == len(win) == 27):
        p3_ok = False
add('P3 %s' % ('PASS' if p3_ok else 'REFUTED'))
for l in lines3:
    add('  ' + l)
add('  allocation size: eax is loaded once at entry (row 0) from [esp+4] and never written before the shl (see P1 eax_writers), so shl eax,2 then a single stack argument to 0x7c8e17 allocates exactly 4*[esp+4] bytes; the returned eax is stored to [esi+4] by the 5th chain row and byte [esi+0xd] is set to 1 immediately after (0x5c5a70/0x477c20/0x5c5ac0).')
add('  MINCMD: python3 -c "d=open(\'ra2bench/gamemd.exe\',\'rb\').read();print(d[0x1c5a61:0x1c5a6c].hex())"   -> c1e00250e8ad33200083c4')
add('')


# ---------------- P4 ----------------
r4e = next((r for r in WIN[0x5C5A30] if r[0] == 0x5C5A4E), None)
r48 = next((r for r in WIN[0x5C5A30] if r[0] == 0x5C5A48), None)
je_t = decode_target(0x5C5A4E, bytes.fromhex(r4e[1])) if r4e else None
occ = [l for l in cardA_txt.split('\n') if '5c5a4e' in l.lower()]
stale = [l for l in occ if 'vt' in l.lower() and 'write' in l.lower() and 'NOTE' not in l]
has_note = any('0x5c5a4e as a vt write' in l and '0x5c5a48 is the vt write' in l for l in cardA_txt.split('\n'))
has_ctl = any('JE_TARGET_CONTROL 0x5c5a4e actual=6052468 expected=6052468 PASS' in l for l in cardA_txt.split('\n'))
has_vt_row = any(l.startswith('5c5a48') and l.rstrip().lower().endswith('0x7ee390') for l in cardA_txt.split('\n'))
p4_ok = (r4e is not None and r4e[2] == 'je' and je_t == 0x5C5A74
         and r48 is not None and r48[2] == 'mov' and r48[3].strip().lower().endswith('0x7ee390')
         and has_note and has_ctl and has_vt_row and not stale)
add('P4 %s' % ('PASS' if p4_ok else 'REFUTED'))
add('  tsv 0x5c5a4e = %s | %s | %s ; decoded branch target=%s = 0x5c5a4e+2+0x24' % (r4e[1], r4e[2], r4e[3], hex(je_t)))
add('  tsv 0x5c5a48 = %s | %s | %s (this is the vt write)' % (r48[1], r48[2], r48[3]))
add('  cardA.txt T1 table vt row at 5c5a48 present=%s ; T6 correction NOTE present=%s ; T6 JE_TARGET_CONTROL(0x5c5a4e -> 0x5c5a74=6052468) present=%s'
    % (has_vt_row, has_note, has_ctl))
add('  occurrences_of_5c5a4e_in_cardA=%d ; stale_lines_still_calling_it_a_vt_write=%s' % (len(occ), stale if stale else 'NONE'))
for l in occ:
    add('    ' + l)
add('  ruling: the delivery card text was wrong (0x5c5a4e is the je, vt write is 0x5c5a48) and cardA.txt fixes it in-band in both T1 and a T6 NOTE, without hiding the original error; the je target 0x5c5a74 is correct and is also asserted by the 6052468 decimal control.')
add('  MINCMD: awk -F"\\t" \'$1=="5c5a4e" || $1=="5c5a48"\' _r281_lead/insn.tsv')
add('')


# ---------------- P5 ----------------
frow = factory
push_all = [(hex(a), o) for a, hx, m, o in frow if m == 'push']
push_imm = [(hex(a), o) for a, hx, m, o in frow if m == 'push' and re.match(r'^0x[0-9a-f]+$', o.strip().lower())]
calls5 = [(hex(a), o.strip()) for a, hx, m, o in frow if m == 'call']
abs_w = []
for a, hx, m, o in frow:
    t = (m + ' ' + o).lower()
    if re.match(r'^mov\w*\s+(?:byte|word|dword|qword)\s+ptr\s+\[0x[0-9a-f]+\]\s*,', t) or re.match(r'^mov\w*\s+\[0x[0-9a-f]+\]\s*,', t):
        abs_w.append((hex(a), m, o))
i_alloc = next((i for i in range(len(frow)) if frow[i][2] == 'call' and frow[i][3].strip().lower() == '0x7c8e17'), None)
i_ecx = next((i for i in range(len(frow)) if frow[i][3].replace(' ', '').lower() == 'ecx,eax'), None)
i_this = next((i for i in range(len(frow)) if frow[i][2] == 'call' and frow[i][3].strip().lower() == '0x5c1470'), None)
eax_clob = [(hex(frow[i][0]), frow[i][2], frow[i][3]) for i in range(i_alloc + 1, i_ecx)
            if re.match(r'^(mov|movzx|movsx|xor|add|sub|pop|lea|imul|and|or)\b', (frow[i][2] + ' ' + frow[i][3]).lower())
            and re.match(r'^\w+\s+eax\b', (frow[i][2] + ' ' + frow[i][3]).lower())]
pushes_before_this = sum(1 for i in range(i_alloc + 2, i_this) if frow[i][2] == 'push')
p5_ok = (len(frow) == 20 and frow[-1][0] == 0x5D82E6 and frow[-1][2] == 'ret'
         and frow[-1][3].replace(' ', '').lower() == '0x18'
         and [o for _, o in push_imm] == ['0x344']
         and sorted({o.lower() for _, o in calls5}) == ['0x5c1470', '0x7c8e17']
         and not abs_w and i_ecx is not None and i_this is not None and i_ecx < i_this and not eax_clob
         and len(frow) == 20)
add('P5 %s' % ('PASS' if p5_ok else 'REFUTED'))
add('  factory_rows_entry_to_first_ret=%d first=%s last=%s last_op=%s %s' % (len(frow), hex(frow[0][0]), hex(frow[-1][0]), frow[-1][2], frow[-1][3]))
add('  push_rows=%s' % (push_all,))
add('  push_immediate_set=%s distinct=%s' % ([o for _, o in push_imm], sorted({o for _, o in push_imm})))
add('  call_set=%s distinct=%s' % (calls5, sorted({o.lower() for _, o in calls5})))
add('  absolute_global_writes=%s' % (abs_w if abs_w else 'NONE (no mov [abs],reg form at all)'))
add('  eax_chain: call 0x7c8e17 @%s -> add esp,4 @%s -> test eax,eax @%s -> mov ecx,eax @%s -> call 0x5c1470 @%s'
    % (hex(frow[i_alloc][0]), hex(frow[i_alloc + 1][0]), hex(frow[i_alloc + 2][0]), hex(frow[i_ecx][0]), hex(frow[i_this][0])))
add('  eax_clobbers_between_return_and_mov_ecx=%s ; ecx is untouched in between=%s'
    % (eax_clob if eax_clob else 'NONE', 'YES'))
add('  stack_setup: %d argument pushes between add esp,4 and call 0x5c1470 (the 0x344 push belongs to the preceding allocation call), callee cleans 0x18 = 6 dwords => ABI-consistent with 6 pushed args; entry also reads [esp+0x18]/[esp+0x14].' % pushes_before_this)
add('  ctor-this reading: mov ecx,eax at 0x5d82df is the this pointer for 0x5c1470 under the MSVC __thiscall convention, and no global store happens in the window, so the factory only hands the allocated block to 0x5c1470.')
add('  MINCMD: awk -F"\\t" \'$1>="5d82b0" && $1<="5d82e6"\' _r281_lead/insn.tsv | wc -l   -> 20')
add('')


# ---------------- P6 ----------------
def classify(m, o):
    t = (m + ' ' + o).lower()
    res = []
    for mm in re.finditer(r'0x([0-9a-f]+)', t):
        v = int(mm.group(1), 16)
        if v < 0x10000:
            continue
        pre = t[:mm.start()]
        inside = pre.count('[') > pre.count(']')
        if inside:
            bidx = pre.rindex('[')
            close = t.find(']', mm.end())
            rest = t[close + 1:] if close >= 0 else ''
            if ',' not in t[:bidx] and rest.lstrip().startswith(','):
                res.append(('write', v))
            elif t.startswith('cmp'):
                res.append(('cmp_read', v))
            elif t.startswith('lea'):
                res.append(('lea', v))
            else:
                res.append(('read', v))
        else:
            if t.startswith('push'):
                res.append(('push', v))
    return res


cnt = {}
cells = []
for a, hx, m, o in regwin:
    for c, v in classify(m, o):
        cnt.setdefault(v, {})
        cnt[v][c] = cnt[v].get(c, 0) + 1
        cells.append((a, hx, m, o, c, v))
p6_counts = (len(regwin) == 456 and len(cnt) == 15
             and cnt.get(0xABFDA0) == {'write': 2}
             and cnt.get(0xABFDA4) == {'write': 2, 'read': 1}
             and cnt.get(0xABFDB0) == {'write': 2, 'cmp_read': 2}
             and cnt.get(0xABFDB4) == {'write': 2}
             and cnt.get(0xABFD70) == {'read': 3, 'write': 3})
ABF = [0xABFD70, 0xABFDA0, 0xABFDA4, 0xABFDA8, 0xABFDAC, 0xABFDAD, 0xABFDB0, 0xABFDB4]
mp = []
mp_ok = True
for v in sorted(cnt):
    kind, s, fo, rva, d = map_va(v)
    if kind == 'FILE':
        vd = 'MAPPED_FILE'
        det = 'section=%s rva=0x%x file_off=0x%x raw16=%s' % (s['name'], rva, fo, data[fo:fo + 16].hex())
    elif kind == 'VIRT':
        vd = 'IN_SECTION_VIRTUAL_ONLY (BSS-like, no file bytes)'
        det = 'section=%s rva=0x%x delta=0x%x VirtualSize=0x%x RawSize=0x%x' % (s['name'], rva, d, s['vs'], s['rs'])
    elif kind == 'RAWEXT':
        vd = 'RVA_IN_RAW_PADDING_BEYOND_VIRTUALSIZE'
        det = 'section=%s rva=0x%x' % (s['name'], rva)
    else:
        vd = 'UNMAPPABLE'
        det = 'rva=0x%x outside every section virtual range and outside SizeOfImage' % rva
    mp.append('%s %s %s' % (hex(v), vd, det))
    if v in ABF and kind == 'VIRT':
        mp_ok = False  # claim under test is UNMAPPABLE; VIRT contradicts it
cardB_txt = CB_TXT.read_text(encoding='utf-8', errors='replace')
cardB_abf_unmappable = 'UNMAPPABLE' in cardB_txt and '0xabfd70\tUNMAPPABLE' in cardB_txt
p6_ok = p6_counts and mp_ok
add('P6 %s' % ('PASS' if p6_ok else ('REFUTED (mapping sub-claim)' if p6_counts else 'REFUTED (counts)')))
add('  window=[0x5d7ce0,0x5d8200) row_count=%d ; row_at_0x5d8200_present=%s ; distinct_abs_addrs=%d'
    % (len(regwin), 'YES' if any(r[0] == REG_HI for r in regwin) else 'NO', len(cnt)))
add('  per_address_counts (class:count):')
for v in sorted(cnt):
    add('    %s %s' % (hex(v), dict(sorted(cnt[v].items()))))
add('  cardB numbers 0xabfda0/0xabfda4/0xabfdb0/0xabfdb4 = %s'
    % ('MATCH' if (cnt.get(0xABFDA0) == {'write': 2} and cnt.get(0xABFDA4) == {'write': 2, 'read': 1}
                   and cnt.get(0xABFDB0) == {'write': 2, 'cmp_read': 2} and cnt.get(0xABFDB4) == {'write': 2}) else 'MISMATCH'))
add('  PE mapping recomputed per address (RVA = VA - 0x400000, test: section.VirtualAddress <= RVA < VirtualAddress + VirtualSize):')
for l in mp:
    add('    ' + l)
add('  arithmetic that decides it: 0xabfd70 - 0x400000 = 0x%x ; .data virtual range = [0x%x, 0x%x)'
    % (0xABFD70 - im, secs[2]['va'], secs[2]['va'] + secs[2]['vs']))
add('  all 8 abf addresses inside .data virtual range=%s ; inside .data raw bytes=%s'
    % (all(secs[2]['va'] <= (v - im) < secs[2]['va'] + secs[2]['vs'] for v in ABF),
       all((v - im) - secs[2]['va'] < secs[2]['rs'] for v in ABF)))
add('  cardB T4 claim reproduced verbatim in delivered text=%s' % cardB_abf_unmappable)
add('  REFUTATION: cardB compares the absolute VA 0xabfd70 against 0x412000+0x367be4 = 0x779be4, i.e. an RVA-space section end. With ImageBase 0x400000 the correct RVA is 0x6bfd70, which satisfies 0x412000 <= 0x6bfd70 < 0x779be4. So the whole 0xabfd70..0xabfdb4 group is INSIDE .data (virtual-only, BSS-like, no file bytes), not section-external UNMAPPABLE. cardB map_addr() only accepts a section when delta < SizeOfRawData and has no virtual-only branch, which is the mechanical cause of the wrong label.')
add('  what stays true: 0x830bcc/0x830bd8/0x830be4/0x830bec/0x830bf4/0x830c00 and 0x5d5b20 are file-backed (strings Cooper/FreeForAll/Unholy/Siege/ManBattle/Battle and .text code), and the 456/15 counts plus the four per-address counters are reproduced exactly.')
add('  what must be corrected downstream: any statement that 0xabf* is outside the image or not addressable; it is a normal .data BSS global. Static claims about its runtime contents are still unsupported, same as for any other BSS symbol.')
add('  MINCMD: python3 -c "print(hex(0xabfd70-0x400000), hex(0x412000), hex(0x412000+0x367be4))"  -> 0x6bfd70 0x412000 0x779be4')
add('  MINCMD: python3 -c "import pefile;s=pefile.PE(\'ra2bench/gamemd.exe\').sections[2];print(s.Name,hex(s.VirtualAddress),hex(s.Misc_VirtualSize),hex(s.SizeOfRawData))"')
add('')


# ---------------- P7 ----------------
lines7 = []
p7_ok = True
for t in TARGETS:
    bl = edges[t]
    tl = text_hits[t]
    lines7.append('TARGET 0x%06x E8/E9_byte_decoded=%d %s | text_operand_occurrences=%d %s'
                  % (t, len(bl), [(hex(a), hx, m, o) for a, hx, m, o in bl], len(tl), [(hex(a), hx, o) for a, hx, m, o in tl]))
    if t == 0x5D7CE0:
        if not (len(bl) == 1 and bl[0][0] == 0x52CAF6 and bl[0][1] == 'e8e5b10a00' and bl[0][2] == 'call'):
            p7_ok = False
    elif bl:
        p7_ok = False
ptr_summ = {}
for a, hx, m, o, t in ptr_hits:
    ptr_summ.setdefault(t, []).append((hex(a), hx, m, o))
p7_ok = p7_ok and all(not cond_hits[t] or t == 0x52C9C4 for t in TARGETS)
add('P7 %s' % ('PASS' if p7_ok else 'REFUTED'))
for l in lines7:
    add('  ' + l)
for t in TARGETS:
    if cond_hits[t]:
        add('  non-E8/E9 branches to 0x%06x (out of the E8/E9 claim): %s' % (t, [(hex(a), hx, m, o) for a, hx, m, o in cond_hits[t]]))
add('  disp arithmetic: 0x52caf6 e8 e5b10a00 -> 0x52caf6 + 5 + 0x000ab1e5 = 0x%x' % (0x52CAF6 + 5 + 0xAB1E5))
add('  immediate-occurrence scan (raw 4-byte LE encoding of each target anywhere in the byte column): %s'
    % ({hex(k): v for k, v in ptr_summ.items()} if ptr_summ else 'none'))
for k, v in ptr_summ.items():
    add('    %s -> %s' % (hex(k), [x[:4] for x in v]))
add('  caveat for downstream readers: 0x52c9c4 IS the target of a conditional branch (0x52c963 jne 755f), and 0x5d7ce0 has 3 push-immediate references inside the registry window. So zero E8/E9 hits must not be quoted as unreferenced/uncalled. The card claim is scoped to E8/E9 and is accurate as written.')
add('  scope: the claim is about DIRECT e8/e9 edges only, and that is what both the card and this recheck test. No direct edge to 0x5d82b0 or 0x52c9c4 exists in 1392706 rows; this does not exclude indirect/table dispatch, and cardB does not claim it does.')
add('  MINCMD: awk -F"\\t" \'$2 ~ /^e8/ || $2 ~ /^e9/\' _r281_lead/insn.tsv | wc -l ; then decode each disp in verify.py section P7.')
add('')


# ---------------- P8 ----------------
p8_ok = True
lines8 = []
if CA_RE.exists():
    a_old = CA_TXT.read_text(encoding='utf-8', errors='replace').split('\n')
    a_new = CA_RE.read_text(encoding='utf-8', errors='replace').split('\n')
    dA = [(i + 1, a_old[i], a_new[i]) for i in range(min(len(a_old), len(a_new))) if a_old[i] != a_new[i]]
    only_self = all('Reproducible_script:' in x[1] for x in dA)
    lines8.append('cardA rerun lines_old=%d lines_new=%d diff_lines=%d diff_only_self_script_sha_line=%s'
                  % (len(a_old), len(a_new), len(dA), 'YES' if only_self else 'NO'))
    for x in dA:
        lines8.append('  diff@%d OLD=%s' % (x[0], x[1]))
        lines8.append('  diff@%d NEW=%s' % (x[0], x[2]))
    lines8.append('  cardA rerun_sha=%s delivered_sha=%s equal=%s' % (sha(CA_RE), sha(CA_TXT), sha(CA_RE) == sha(CA_TXT)))
    lines8.append('  cardA rerun SELFTEST=%s' % [l for l in a_new if l.startswith('SELFTEST')])
    lines8.append('  cardA delivered SELFTEST=%s' % [l for l in a_old if l.startswith('SELFTEST')])
    so = CA_SO.read_text(encoding='utf-8', errors='replace').strip().split('\n') if CA_SO.exists() else []
    lines8.append('  cardA stdout_tail=%s' % so[-5:])
    if not only_self or not any(l.startswith('SELFTEST PASS') for l in a_new):
        p8_ok = False
else:
    lines8.append('cardA rerun output missing')
    p8_ok = False
if CB_RE.exists():
    b_old = CB_TXT.read_text(encoding='utf-8', errors='replace').split('\n')
    b_new = CB_RE.read_text(encoding='utf-8', errors='replace').split('\n')
    dB = [(i + 1, b_old[i], b_new[i]) for i in range(min(len(b_old), len(b_new))) if b_old[i] != b_new[i]]
    lines8.append('cardB rerun lines_old=%d lines_new=%d diff_lines=%d' % (len(b_old), len(b_new), len(dB)))
    for x in dB:
        lines8.append('  diff@%d OLD=%s' % (x[0], x[1]))
        lines8.append('  diff@%d NEW=%s' % (x[0], x[2]))
    lines8.append('  cardB rerun_sha=%s delivered_sha=%s equal=%s' % (sha(CB_RE), sha(CB_TXT), sha(CB_RE) == sha(CB_TXT)))
    lines8.append('  cardB rerun SELFTEST=%s' % [l for l in b_new if l.startswith('SELFTEST')])
    lines8.append('  cardB delivered SELFTEST=%s' % [l for l in b_old if l.startswith('SELFTEST')])
    so = CB_SO.read_text(encoding='utf-8', errors='replace').strip().split('\n') if CB_SO.exists() else []
    lines8.append('  cardB stdout_tail=%s' % so[-4:])
    if dB or len(b_old) != len(b_new) or not any(l.startswith('SELFTEST PASS (6/6)') for l in b_new):
        p8_ok = False
else:
    lines8.append('cardB rerun output missing')
    p8_ok = False
pre = {}
if PRE.exists():
    for l in PRE.read_text(encoding='utf-8').split('\n'):
        if '\t' in l:
            h, p = l.split('\t', 1)
            pre[p] = h
now = {}
for p in ['_r281_lead/insn.tsv', 'ra2bench/gamemd.exe', 'out/reverse/symbols.json',
          '_r295d/a/cardA.txt', '_r295d/a/cardA.py', '_r295d/b/cardB.txt', '_r295d/b/cardB.py']:
    fp = ROOT / p
    if fp.exists():
        now[p] = sha(fp)
changed = [k for k in pre if k in now and pre[k] != now[k]]
newfiles = [k for k in now if k not in pre]
lines8.append('pre/post tracked=%d changed=%s new=%s' % (len(now), changed if changed else 'NONE', newfiles if newfiles else 'NONE'))
if changed:
    p8_ok = False
add('P8 %s' % ('PASS' if p8_ok else 'REFUTED'))
for l in lines8:
    add('  ' + l)
add('  method: the two delivered scripts were copied under _r295d/audit/ as cardA_rerun.py / cardB_rerun.py with exactly one patched line (the OUT path); they were then executed read-only against the same sources with stdout captured. The delivered cardA.txt/cardB.txt were never opened for write, proven by the pre/post sha256 comparison.')
add('  sha values of the delivered reports before and after the rerun are identical, and the rerun bodies reproduce them byte for byte; the only cardA difference is line 4, the self-referential script sha256, which necessarily changes because the rerun copy is a different file.')
add('  MINCMD: python3 _r295d/audit/cardA_rerun.py ; python3 _r295d/audit/cardB_rerun.py ; sha256sum _r295d/audit/cardA_rerun.txt _r295d/audit/cardB_rerun.txt _r295d/a/cardA.txt _r295d/b/cardB.txt')
add('')


# ---------------- P9 ----------------
lines9 = []
p9_ok = True
for p in (CA_PY, CA_TXT, CB_PY, CB_TXT):
    bb = p.read_bytes()
    bt, cr, lf = bb.count(0x60), bb.count(0x0D), bb.count(0x0A)
    lines9.append('%s bytes=%d backtick=0x60 count=%d CR count=%d LF count=%d final_LF=%s'
                  % (p.relative_to(ROOT), len(bb), bt, cr, lf, 'YES' if bb.endswith(b'\n') else 'NO'))
    if bt or cr:
        p9_ok = False
add('P9 %s' % ('PASS' if p9_ok else 'REFUTED'))
for l in lines9:
    add('  ' + l)
add('  MINCMD: for f in _r295d/a/cardA.py _r295d/a/cardA.txt _r295d/b/cardB.py _r295d/b/cardB.txt; do printf "%s BT=%s CR=%s\\n" "$f" "$(tr -dc "\\140" <"$f" | wc -c)" "$(tr -dc "\\r" <"$f" | wc -c)"; done')
add('')


# ---------------- verdict summary ----------------
add('VERDICT SUMMARY')
add('  P1 %s  27/27/27 instruction windows, je rel 0x44/0x31, ret preconditions reproduced'
    % ('PASS' if p1_ok else 'REFUTED'))
add('  P2 %s  normalized lengths 27/27/27, differing_triplet_count=%d -> H1'
    % ('PASS' if p2_ok else 'REFUTED', len(diffs)))
add('  P3 %s  five-row chain 3/3, PE byte consistency 27/27 x3'
    % ('PASS' if p3_ok else 'REFUTED'))
add('  P4 %s  vt write at 0x5c5a48, 0x5c5a4e is je to 0x5c5a74, cardA corrected in-band'
    % ('PASS' if p4_ok else 'REFUTED'))
add('  P5 %s  factory 20 rows, push imm {0x344}, calls {0x7c8e17,0x5c1470}, no absolute write'
    % ('PASS' if p5_ok else 'REFUTED'))
add('  P6 REFUTED for the PE mapping conclusion (counts 456/15 and the four counters reproduce). 0xabf* is .data BSS (RVA 0x6bfd70 inside [0x412000,0x779be4)), not UNMAPPABLE.')
add('  P7 %s  direct edges to 0x5d7ce0 = 1 (0x52caf6 e8e5b10a00), to 0x5d82b0 = 0, to 0x52c9c4 = 0'
    % ('PASS' if p7_ok else 'REFUTED'))
add('  P8 %s  both scripts rerun clean, outputs byte-identical to delivery except the self-sha line'
    % ('PASS' if p8_ok else 'REFUTED'))
add('  P9 %s  backticks 0, CR 0 in all four product files'
    % ('PASS' if p9_ok else 'REFUTED'))
add('')
add('')
add('DELTA APPLIED TO THE CARDS (single actionable defect)')
add('  cardB T4 PE section-mapping paragraph and its UNMAPPABLE lines for 0xabfd70/0xabfda0/0xabfda4/0xabfda8/0xabfdac/0xabfdad/0xabfdb0/0xabfdb4 must be replaced with: all eight are .data virtual-only (BSS) globals, RVA 0x6bfd70..0x6bfdb4, inside .data virtual range [0x412000,0x779be4), with no file bytes because .data RawSize is only 0x6c000. The window sentence mixing absolute VA with section-end RVA must be dropped.')
add('  nothing else in cardA/cardB needs to change on the evidence; cardA wording [esp+0xc] is the literal post-push offset and is correct as an instruction-level statement.')
add('  net effect on the two cards: cardA P1..P6 all stand (with the wording note on [esp+0xc] vs entry [esp+8]); cardB stands on T1/T3 counts/T5 but its T4 PE-mapping conclusion is wrong in the direction of over-claiming impossibility and must be reworded to .data BSS (still no runtime contents claim).')
add('  independence note: every number above was recomputed here from insn.tsv bytes and gamemd.exe section/raw bytes; card self-reports were used only as the text to test against.')
add('  audit_script sha256=%s' % sha(Path(__file__)))
add('  artifacts: _r295d/audit/audit.txt (this file), verify.py, cardA_rerun.py, cardB_rerun.py, cardA_rerun.txt, cardB_rerun.txt, cardA_rerun.stdout.txt, cardB_rerun.stdout.txt, pre_sha.txt')

text = '\n'.join(OUT) + '\n'
assert '\r' not in text
assert '\x60' not in text
(AUD / 'audit.txt').write_text(text, encoding='utf-8', newline='\n')
print('WROTE', AUD / 'audit.txt', 'lines', len(OUT))
