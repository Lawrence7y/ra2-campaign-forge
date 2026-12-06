#!/usr/bin/env python3
"""R340 card A one-shot static collector (streaming; low memory)."""
import os, re, bisect, hashlib, struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = ROOT + '/_r281_lead/insn.tsv'
PEPATH = ROOT + '/ra2bench/gamemd.exe'
OUTDIR = ROOT + '/_r340/cardA'
OUT = OUTDIR + '/SUMMARY_A.md'
DRAFT = OUTDIR + '/DRAFT_A.txt'
TARGETS = [0x7cd80f, 0x7cd810, 0x7cd83f, 0x7cd868]
GLOBALS = (0xb78b9c, 0xb78b98)

class Sink:
    def __init__(self, path):
        self.f = open(path, 'w', encoding='utf-8')
    def emit(self, s=''):
        self.f.write(str(s) + '\n')
        self.f.flush()
sink = Sink(DRAFT)
def emit(s=''):
    sink.emit(s)

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()

def hx(b):
    return b.hex()

def tok_re(val):
    return re.compile(r'(?<![0-9a-f])' + ('%x' % val) + r'(?![0-9a-f])', re.I)

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

tsv_sha = sha256(TSV)
pe_sha = sha256(PEPATH)
pe_data = open(PEPATH, 'rb').read()
pe = pefile.PE(PEPATH, fast_load=False)
base = pe.OPTIONAL_HEADER.ImageBase
text = next(s for s in pe.sections if s.Name.rstrip(b'\0') == b'.text')
tx = text.PointerToRawData

def off_of(va):
    rva = va - base
    for s in pe.sections:
        lo = s.VirtualAddress
        hi = lo + max(s.Misc_VirtualSize, s.SizeOfRawData)
        if lo <= rva < hi:
            d = rva - lo
            if d < s.SizeOfRawData:
                return s.PointerToRawData + d
    return None

def section_of_off(off):
    for s in pe.sections:
        if s.PointerToRawData <= off < s.PointerToRawData + s.SizeOfRawData:
            return s.Name.rstrip(b'\0').decode('ascii', 'replace')
    return 'UNMAPPED'

def rva_of_off(off):
    for s in pe.sections:
        if s.PointerToRawData <= off < s.PointerToRawData + s.SizeOfRawData:
            return s.VirtualAddress + off - s.PointerToRawData
    return None

def parse_tsv():
    rows, fails, phys = [], [], 0
    with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
        for lineno, ln in enumerate(f, 1):
            phys = lineno
            p = ln.rstrip('\n').rstrip('\r').split('\t')
            if len(p) != 4:
                if len(fails) < 20:
                    fails.append((lineno, 'cols=' + str(len(p)), ln[:80]))
                continue
            try:
                a = int(p[0], 16)
                b = bytes.fromhex(p[1])
            except Exception as ex:
                if len(fails) < 20:
                    fails.append((lineno, 'hex:' + str(ex), ln[:80]))
                continue
            rows.append((lineno, a, p[1].lower(), b, p[2].strip(), p[3].strip()))
    return rows, fails, phys

emit('R340 CARD A / STATIC FORENSICS / ONE-SHOT COLLECTOR')
emit('== 1. INPUTS ==')
emit('insn.tsv: ' + TSV)
emit('insn.tsv sha256: ' + tsv_sha)
emit('PE: ' + PEPATH)
emit('PE sha256: ' + pe_sha)
emit('PE image base: 0x%x' % base)
emit('.text VA: 0x%x ; virtual size: 0x%x ; raw size: 0x%x ; raw ptr: 0x%x'
     % (base + text.VirtualAddress, text.Misc_VirtualSize, text.SizeOfRawData, tx))
emit('')

rows, fails, phys = parse_tsv()
by_addr = {r[1]: r for r in rows}
addrs = sorted(by_addr)
rets = [r[1] for r in rows if r[4].lower().startswith('ret')]
emit('insn.tsv physical lines: %d ; parsed rows: %d ; parse failures: %d' % (phys, len(rows), len(fails)))
for fl in fails:
    emit('  parse failure: %s' % (fl,))
emit('')

def bounds(x):
    i = bisect.bisect_left(rets, x)
    prev = rets[i - 1] if i > 0 else None
    nxt = rets[i] if i < len(rets) else None
    j = bisect.bisect_right(addrs, prev) if prev is not None else 0
    st = addrs[j] if j < len(addrs) else None
    return st, prev, nxt

def direction(r, val):
    nr = tok_re(val)
    p = r[5].lower().split(',', 1)
    dst = bool(nr.search(p[0]))
    src = bool(nr.search(p[1])) if len(p) > 1 else False
    mn = r[4].lower()
    if dst and src:
        return 'read+write'
    if dst:
        return 'read/compare' if mn in ('cmp', 'test', 'push') else 'write'
    if src:
        return 'address-computation' if mn == 'lea' else 'read'
    return 'n/a'

emit('== 2. CORPUS SEARCH: ADDRESS COLUMN + DECODED TEXT + RAW BYTES ==')
search_summary = {}
for val in TARGETS:
    emit('-- needle 0x%x --' % val)
    pat, le = tok_re(val), struct.pack('<I', val)
    cnt = 0
    for r in rows:
        reps = []
        if ('%x' % r[1]) == ('%x' % val):
            reps.append('address-column')
        if pat.search((r[4] + ' ' + r[5]).lower()):
            reps.append('decoded-text')
        if le in r[3]:
            reps.append('raw-bytes-LE')
        if reps:
            cnt += 1
            emit('  line %d addr 0x%x bytes %s text %s %s dir=%s reps=%s'
                 % (r[0], r[1], r[2], r[4], r[5], direction(r, val), ','.join(reps)))
    search_summary[val] = cnt
    emit('hit count for 0x%x: %d (address-column, decoded-text, raw-bytes-LE all searched)' % (val, cnt))
    if cnt == 0:
        emit('ZERO HITS explicitly reported for 0x%x; coverage includes exact hex address column, case-insensitive hex token with hex-digit boundaries in mnemonic/operand text, and little-endian 4-byte pattern in raw instruction bytes.' % val)
    emit('')

emit('== 3. WINDOW 0x7cd800..0x7cd890: 16-BYTE BLOCKS + SINGLE-POINT DISASM ==')
for start in range(0x7cd800, 0x7cd890, 16):
    off = off_of(start)
    chunk = pe_data[off:off + 16] if off is not None else b''
    emit('VA 0x%x off 0x%x raw %s' % (start, off if off is not None else -1, hx(chunk)))
    if off is None:
        continue
    for ins in md.disasm(chunk, start):
        flags = []
        if ins.mnemonic.startswith('ret'):
            flags.append('RET')
        if ins.mnemonic.startswith('push'):
            flags.append('PUSH')
        if ins.mnemonic.startswith('call'):
            flags.append('CALL')
        for g in GLOBALS:
            if tok_re(g).search(ins.op_str.lower()):
                flags.append('GLOBAL_%x' % g)
        emit('  0x%x %-12s %-8s %s [%s]'
             % (ins.address, hx(ins.bytes), ins.mnemonic, ins.op_str, ','.join(flags) if flags else '-'))
emit('-- corpus rows in window --')
for r in rows:
    if 0x7cd800 <= r[1] <= 0x7cd890:
        d = []
        for g in GLOBALS:
            if tok_re(g).search(r[5].lower()):
                d.append('%x:%s' % (g, direction(r, g)))
        emit('  line %d 0x%x %s %s %s %s' % (r[0], r[1], r[2], r[4], r[5], ','.join(d)))
s80, prev80, next80 = bounds(0x7cd80f)
emit('-- minimal ret-bounded interval containing 0x7cd80f --')
emit('  start-after-previous-ret=%s previous-ret=%s next-ret=%s'
     % (('0x%x' % s80) if s80 is not None else 'NONE',
        ('0x%x' % prev80) if prev80 is not None else 'NONE',
        ('0x%x' % next80) if next80 is not None else 'NONE'))
emit('  0x7cd80f exact corpus instruction address present: %s' % (0x7cd80f in by_addr))
if 0x7cd80f in by_addr:
    r = by_addr[0x7cd80f]
    emit('  row at 0x7cd80f: line %d bytes %s %s %s' % (r[0], r[2], r[4], r[5]))
emit('  interval-start equals 0x7cd80f: %s' % (s80 == 0x7cd80f))
emit('')

emit('== 4. E8 REL32 DIRECT CALLS TO TARGETS ==')
call_hits = {t: [] for t in TARGETS}
pe_calls = {t: [] for t in TARGETS}
e8_total = 0
for r in rows:
    if r[4].lower() == 'call' and len(r[3]) >= 5 and r[3][0] == 0xe8:
        e8_total += 1
        tgt = (r[1] + 5 + int.from_bytes(r[3][1:5], 'little', signed=True)) & 0xffffffff
        if tgt in call_hits:
            call_hits[tgt].append(r)
emit('total e8 rel32 call rows in corpus: %d' % e8_total)
for i in range(0, text.SizeOfRawData - 5):
    if pe_data[tx + i] != 0xe8:
        continue
    va = base + text.VirtualAddress + i
    tgt = (va + 5 + int.from_bytes(pe_data[tx + i + 1:tx + i + 5], 'little', signed=True)) & 0xffffffff
    if tgt in pe_calls:
        pe_calls[tgt].append((va, hx(pe_data[tx + i:tx + i + 5])))
for val in TARGETS:
    emit('-- target 0x%x: corpus direct calls %d ; PE .text byte-scan e8 calls %d --'
         % (val, len(call_hits[val]), len(pe_calls[val])))
    for va, bh in pe_calls[val]:
        emit('  PE-scan call at 0x%x bytes %s ; corpus row present: %s' % (va, bh, va in by_addr))
    for r in call_hits[val][:12]:
        st, pv, nx = bounds(r[1])
        emit('  call at 0x%x line %d bytes %s target 0x%x caller ret-bounds start=%s prev-ret=%s next-ret=%s'
             % (r[1], r[0], r[2], val,
                ('0x%x' % st) if st is not None else 'NONE',
                ('0x%x' % pv) if pv is not None else 'NONE',
                ('0x%x' % nx) if nx is not None else 'NONE'))
        idx = r[0] - 1
        for rr in rows[max(0, idx - 12):min(len(rows), idx + 13)]:
            emit('    %s line %d 0x%x %s %s %s'
                 % ('>>' if rr is r else '  ', rr[0], rr[1], rr[2], rr[4], rr[5]))
    if len(call_hits[val]) > 12:
        emit('  ... additional corpus hits suppressed: %d' % (len(call_hits[val]) - 12))
    if not call_hits[val] and not pe_calls[val]:
        emit('  ZERO direct e8 calls in both corpus and PE .text byte scan for 0x%x.' % val)
    emit('')

emit('== 4b. INDIRECT CALLS INSIDE 0x7cd868 CALLER BODIES (H2 CHECK) ==')
regions = []
for r in call_hits[0x7cd868]:
    st, pv, nx = bounds(r[1])
    regions.append((st, nx, 'corpus call at 0x%x' % r[1]))
for va, _ in pe_calls[0x7cd868]:
    st, pv, nx = bounds(va)
    regions.append((st, nx, 'PE-scan call at 0x%x' % va))
if not regions:
    st, pv, nx = bounds(0x7cd868)
    regions.append((st, nx, 'no direct call; ret-bounds around 0x7cd868 itself'))
seen, vt_total = set(), 0
for st, nx, why in regions:
    key = (st, nx)
    if key in seen:
        continue
    seen.add(key)
    emit('-- region start=%s end-ret=%s reason=%s'
         % (('0x%x' % st) if st is not None else 'NONE',
            ('0x%x' % nx) if nx is not None else 'NONE', why))
    ind = []
    for r in rows:
        if st is not None and r[1] < st:
            continue
        if nx is not None and r[1] > nx:
            continue
        mn = r[4].lower()
        if mn.startswith('call') and not (len(r[3]) > 0 and r[3][0] == 0xe8):
            op = r[5].lower()
            is_vt = bool(re.search(r'\[\s*(eax|ebx|ecx|edx|esi|edi|ebp|esp)\s*(\+|-)', op))
            ind.append((r, is_vt))
    vt = sum(1 for _, v in ind if v)
    vt_total += vt
    emit('  indirect call rows: %d ; register-relative vtable-slot-pattern rows: %d' % (len(ind), vt))
    for r, is_vt in ind[:40]:
        emit('    line %d 0x%x %s %s %s vtable-slot-pattern=%s'
             % (r[0], r[1], r[2], r[4], r[5], is_vt))
emit('total vtable-slot-pattern indirect calls in listed regions: %d' % vt_total)
emit('')

emit('== 5. PE-WIDE LE 32-BIT CONSTANT SCAN + CORPUS OPERAND SEARCH ==')
reloc = {}
for blk in getattr(pe, 'DIRECTORY_ENTRY_BASERELOC', []):
    for e in blk.entries:
        reloc[e.rva] = getattr(e, 'name', str(e.type))
pat_ranges = {}
for val in (0x7cd80f, 0x7cd868):
    le = struct.pack('<I', val)
    pr = []
    for r in rows:
        if le in r[3]:
            pr.append((r[1], r[1] + len(r[3])))
        if tok_re(val).search(r[5].lower()):
            pr.append((r[1], r[1] + len(r[3])))
    pat_ranges[val] = pr
    emit('-- constant 0x%x: instruction-VA ranges with raw or operand match: %d --' % (val, len(pr)))
const_summary = {}
for val in (0x7cd80f, 0x7cd868):
    pat = struct.pack('<I', val)
    occ, pos = [], 0
    while True:
        i = pe_data.find(pat, pos)
        if i < 0:
            break
        occ.append(i)
        pos = i + 1
    const_summary[val] = len(occ)
    emit('-- constant 0x%x: PE-wide LE occurrences %d --' % (val, len(occ)))
    for off in occ:
        sec = section_of_off(off)
        rva = rva_of_off(off)
        rt = reloc.get(rva) if rva is not None else None
        in_insn = bool(rva is not None and any(lo <= rva < hi for lo, hi in pat_ranges.get(val, [])))
        nbr = 0
        for d in range(-4, 5):
            p = off + 4 * d
            if 0 <= p <= len(pe_data) - 4:
                v = struct.unpack('<I', pe_data[p:p + 4])[0]
                if 0x400000 <= v <= 0x10000000:
                    nbr += 1
        emit('  file offset 0x%x section %s rva %s reloc %s aligned4 %s in-corpus-insn %s image-range-neighbours %d/9'
             % (off, sec, ('0x%x' % rva) if rva is not None else 'N/A',
                str(rt) if rt else 'NONE', off % 4 == 0, in_insn, nbr))
        lo = max(0, off - 16)
        emit('    nearby32 %s' % hx(pe_data[lo:off + 20]))
    nrp = tok_re(val)
    hits = [r for r in rows if nrp.search(r[5].lower())]
    emit('  corpus operand-text hits: %d' % len(hits))
    for r in hits[:40]:
        emit('    line %d 0x%x %s %s %s' % (r[0], r[1], r[2], r[4], r[5]))
    emit('')

emit('== 6. POSITIVE AND NEGATIVE CONTROLS ==')
for va in (0x7cf6c2, 0x7cf6ca):
    off = off_of(va)
    code = pe_data[off:off + 16] if off is not None else b''
    ins = next(iter(md.disasm(code, va, count=1)), None)
    r = by_addr.get(va)
    emit('control VA 0x%x file offset 0x%x' % (va, off if off is not None else -1))
    if ins:
        emit('  capstone single-point: bytes %s mnemonic %s operands %s'
             % (hx(ins.bytes), ins.mnemonic, ins.op_str))
    else:
        emit('  capstone single-point: DECODE FAILED')
    if r:
        emit('  corpus row: line %d bytes %s %s %s' % (r[0], r[2], r[4], r[5]))
    else:
        emit('  corpus row: ABSENT')
wcnt = {}
for g in GLOBALS:
    n, sample = 0, []
    nr = tok_re(g)
    for r in rows:
        p = r[5].lower().split(',', 1)
        if nr.search(p[0]) and r[4].lower() not in ('cmp', 'test', 'push'):
            n += 1
            if len(sample) < 6:
                sample.append('0x%x' % r[1])
    wcnt[g] = n
    emit('corpus writes to 0x%x: %d ; sample addresses %s' % (g, n, ','.join(sample)))
off401 = off_of(0x401000)
b401 = pe_data[off401:off401 + 16]
bad = []
for val in TARGETS:
    if struct.pack('<I', val) in b401:
        bad.append('0x%x-bytes' % val)
    if ('%x' % val) in b401.hex().lower():
        bad.append('0x%x-text' % val)
emit('negative control 0x401000 first 16 bytes: %s' % hx(b401))
emit('contains any target address encoding: %s' % (','.join(bad) if bad else 'NO'))
emit('')

emit('== 7. DECISION INPUTS ==')
start_ok = (s80 == 0x7cd80f)
direct_80f = bool(call_hits[0x7cd80f] or pe_calls[0x7cd80f])
direct_868 = bool(call_hits[0x7cd868] or pe_calls[0x7cd868])
c80f, c868 = const_summary[0x7cd80f], const_summary[0x7cd868]
emit('0x7cd80f interval-start=%s direct-e8-call=%s LE-constant-count=%d'
     % (start_ok, direct_80f, c80f))
emit('0x7cd868 direct-e8-call=%s LE-constant-count=%d' % (direct_868, c868))
emit('vtable-slot-pattern indirect calls in listed regions: %d' % vt_total)

if start_ok and (direct_80f or c80f > 0):
    conclusion = 'Conclusion: H1 supported.'
elif (not direct_80f) and c80f == 0 and vt_total > 0 and (not direct_868 or c868 == 0):
    conclusion = 'Conclusion: H2 supported.'
else:
    conclusion = 'Conclusion: H3, statically indistinguishable among the three evidence classes.'
tail = [
    '',
    '== DECISION ==',
    'H1 means 0x7cd80f is a normal ret-bounded function entry with a direct call or a real 32-bit address constant.',
    'H2 means no direct call and no real address constant, but a register-relative indirect call from an object vtable slot exists inside the caller body of 0x7cd868.',
    'H3 means statically indistinguishable; the missing evidence types are listed below.',
    conclusion,
    'Evidence used: 0x7cd80f interval-start=%s direct-call=%s LE-constant-count=%d; 0x7cd868 direct-call=%s LE-constant-count=%d; vtable-slot-pattern indirect calls=%d.'
    % (start_ok, direct_80f, c80f, direct_868, c868, vt_total),
    'Still not excluded: dynamic registration through a runtime-computed pointer; pointers constructed arithmetically rather than stored as 32-bit immediates; an address table whose bytes are transformed or located outside the scanned image constant patterns; a call target produced by a jump or tail-call instead of e8.',
    '',
    '== REPRODUCIBLE COMMAND ==',
    'python3 ' + ROOT + '/_r340/cardA/collect_A.py',
    'The collector streams insn.tsv, reads the PE with pefile, uses capstone only on the 0x7cd800..0x7cd890 window and single control points, and performs a raw e8 byte scan over the .text section.',
    'insn.tsv sha256: ' + tsv_sha,
    'PE sha256: ' + pe_sha,
    'Corpus search hit counts: 0x7cd80f=%d, 0x7cd810=%d, 0x7cd83f=%d, 0x7cd868=%d.'
    % (search_summary[0x7cd80f], search_summary[0x7cd810], search_summary[0x7cd83f], search_summary[0x7cd868]),
    'Direct-call hit counts (corpus/PE byte scan): 0x7cd80f=%d/%d, 0x7cd83f=%d/%d, 0x7cd868=%d/%d.'
    % (len(call_hits[0x7cd80f]), len(pe_calls[0x7cd80f]),
       len(call_hits[0x7cd83f]), len(pe_calls[0x7cd83f]),
       len(call_hits[0x7cd868]), len(pe_calls[0x7cd868])),
    'PE LE constant counts: 0x7cd80f=%d, 0x7cd868=%d.' % (c80f, c868),
    'Write counts to globals: 0xb78b9c=%d, 0xb78b98=%d.' % (wcnt[0xb78b9c], wcnt[0xb78b98]),
]
header = [
    '# R340 Card A: 0x7cd80f static references and 0x7cd83f to 0x7cd868 initialization chain',
    '',
    'Static-only forensics. No gamemd.exe launch, no dynamic inference, no full-text detail disassembly.',
    '',
]
with open(OUT, 'w', encoding='utf-8') as f:
    f.write('\n'.join(header + [l.rstrip('\n') for l in open(DRAFT, encoding='utf-8')] + tail) + '\n')
emit('REPORT WRITTEN: ' + OUT)
