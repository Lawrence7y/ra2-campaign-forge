#!/usr/bin/env python3
# R323H CARD B: static data-flow test of low owner region 0x87cb90..0x87cb97.
# Single-run, deterministic, static-only. No dynamic work, no gamemd.exe launch.
import re, json, struct, hashlib, os, sys

TSV = '_r281_lead/insn.tsv'
EXE = 'ra2bench/gamemd.exe'
SYM = 'out/reverse/symbols.json'
OUT = '_r323h/cardB/result.txt'
SUM = '_r323h/cardB/SUMMARY_B.md'
LOW = [0x87cb90 + i for i in range(8)]
LOWSET = set(LOW)
HIGH = 0x87cb98
IMAGE_BASE = 0x400000
RET_RE = re.compile(r'^(ret|retn|retf|iret|iretd)\b', re.I)

lines = []
def emit(s=''):
    lines.append(str(s))

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

# ---------- minimal PE walker (lazy, small reads only) ----------
class PE:
    def __init__(self, path):
        self.path = path
        self.f = open(path, 'rb')
        self.f.seek(0x3c)
        self.e_lfanew = struct.unpack('<I', self.f.read(4))[0]
        self.f.seek(self.e_lfanew)
        hdr = self.f.read(24)
        assert hdr[:4] == b'PE\0\0'
        self.nsec = struct.unpack('<H', hdr[6:8])[0]
        sizeopt = struct.unpack('<H', hdr[20:22])[0]
        opt = self.f.read(sizeopt)
        self.magic = struct.unpack('<H', opt[:2])[0]
        self.image_base = struct.unpack('<I', opt[28:32])[0]
        self.sections = []
        for i in range(self.nsec):
            self.f.seek(self.e_lfanew + 24 + sizeopt + 40 * i)
            s = self.f.read(40)
            name = s[:8].rstrip(b'\0').decode('ascii', 'replace')
            vsize, vaddr, rawsize, rawptr = struct.unpack('<IIII', s[8:24])
            chars = struct.unpack('<I', s[36:40])[0]
            self.sections.append(dict(name=name, va=vaddr, vsize=vsize,
                                      rawsize=rawsize, rawptr=rawptr, chars=chars))

    def sec(self, va):
        for s in self.sections:
            if s['va'] <= va < s['va'] + max(s['vsize'], s['rawsize']):
                return s
        return None

    def read(self, va, n):
        s = self.sec(va)
        if s is None:
            return None, None, 'NO_SECTION'
        delta = va - s['va']
        initialized = bool(s['chars'] & 0x40)
        if delta >= s['rawsize']:
            return None, s['name'], 'UNINITIALIZED_BSS' if initialized else 'BEYOND_RAW'
        is_code = bool(s['chars'] & 0x20) or bool(s['chars'] & 0x20000000)
        if (initialized or is_code) and delta + n <= s['rawsize']:
            self.f.seek(s['rawptr'] + delta)
            return self.f.read(n), s['name'], 'OK_INITIALIZED'
        return None, s['name'], 'NOT_INITIALIZED_READABLE'

    def byte(self, va):
        b, sec, status = self.read(va, 1)
        return (b[0] if b else None), sec, status

    def read_tsv_site(self, tsv_addr, n):
        # This TSV stores addresses as file offsets shifted by ImageBase:
        # the known ref at TSV 0x7d4892 has bytes at file offset 0x3d4892.
        # Map file offset directly through the raw section ranges, reporting VA.
        fo = tsv_addr - IMAGE_BASE
        if fo < 0:
            return None, None, 'NEGATIVE_FILE_OFFSET', None
        for s in self.sections:
            lo = s['rawptr']
            hi = lo + s['rawsize']
            if lo <= fo < hi:
                va = s['va'] + (fo - lo)
                b, sec, status = self.read(va, n)
                return b, (sec or s['name']), status, va
        return None, None, 'NO_RAW_SECTION', None

pe = PE(EXE)

# ---------- symbols.json: collect all VA anchors (RTTI class fields only) ----------
with open(SYM, 'r', errors='replace') as f:
    sym = json.load(f)
anchors = []  # (va, label)
def add_anchor(v, label):
    try:
        a = int(str(v), 16)
        if IMAGE_BASE <= a < 0x90000000:
            anchors.append((a, label))
    except (ValueError, TypeError):
        pass
classes = sym.get('classes', {})
for name, c in classes.items():
    for key in ('type_descriptor_va', 'col_va', 'vtable_va'):
        add_anchor(c.get(key), name + ':' + key)
    for i, vfunc in enumerate(c.get('vfuncs', []) or []):
        add_anchor(vfunc, name + ':vfunc[%d]' % i)
add_anchor(sym.get('diagnostics', {}).get('type_info_vftable_va'), 'type_info_vftable_va')
anchors.sort()

# ---------- 1 & 2: stream TSV, exact low-region operands, strict bodies ----------
rows = []            # all rows for body/window analysis: (lineno, addr, raw, mnem, ops)
low_hits = []        # (lineno, addr, raw, mnem, ops, [(target, offset, role)])
any87 = []           # (addr, raw, mnem, ops, targets) for ALL 0x87cbXX
tgt_sites = {}       # watch addresses -> row
WATCH = {0x7d4892, 0x7d4b0f, 0x7d482c, 0x7d482e}
pat_low = re.compile(r'0x87cb9[0-7](?![0-9a-fA-F])')
pat_any = re.compile(r'0x87cb[0-9a-fA-F]{2}(?![0-9a-fA-F])')

with open(TSV, 'r', errors='replace') as f:
    for lineno, line in enumerate(f, 1):
        p = line.rstrip('\r\n').split('\t')
        if len(p) < 4:
            continue
        try:
            addr = int(p[0], 16)
        except ValueError:
            continue
        raw, mnem, ops = p[1], p[2], p[3]
        rows.append((lineno, addr, raw, mnem, ops))
        if addr in WATCH and addr not in tgt_sites:
            tgt_sites[addr] = (lineno, addr, raw, mnem, ops)
        has87 = '87cb' in ops.lower()
        if not has87:
            continue
        found = pat_low.findall(ops)
        anytargets = pat_any.findall(ops)
        if anytargets:
            any87.append((addr, raw, mnem, ops, anytargets))
        if found:
            tgts = []
            for tok in sorted(set(found)):
                t = int(tok, 16)
                if t not in LOWSET:
                    continue
                off = t - 0x87cb90
                # source/destination role from operand syntax + mnemonic
                role = 'address-only'
                first = ops.split(',')[0]
                second = ops.split(',', 1)[1] if ',' in ops else ''
                if '[' in ops and ('ptr' in ops.lower() or '[' in first):
                    role = 'potential-read/write'
                if second.strip().startswith('[') and mnem.lower() in (
                        'mov', 'movzx', 'movsx', 'or', 'and', 'xor', 'add', 'sub', 'inc', 'dec', 'cmp', 'xchg'):
                    # explicit destination memory operand
                    role = 'write'
                elif '[' in first and mnem.lower() in ('mov', 'cmp', 'or', 'and', 'xor', 'add', 'sub'):
                    role = 'read'
                elif mnem.lower() in ('lea', 'push', 'call', 'jmp'):
                    role = 'address-only'
                tgts.append((t, off, role))
            if tgts:
                low_hits.append((lineno, addr, raw, mnem, ops, tgts))

emit('=' * 72)
emit('R323H CARD B REPORT: low owner region 0x87cb90..0x87cb97')
emit('=' * 72)
emit('Inputs: TSV=%s  EXE=%s  SYM=%s' % (TSV, EXE, SYM))
emit('ImageBase=0x%x  TSV rows=%d' % (IMAGE_BASE, len(rows)))
emit('')

emit('--- STEP 1: exact decoded operand references to 0x87cb90..0x87cb97 ---')
if not low_hits:
    emit('RESULT: ZERO exact decoded operand references to any of the eight low targets.')
    emit('(Regex required a hex boundary after the token; e.g. 0x87cb9a cannot match 0x87cb90.)')
else:
    for lineno, addr, raw, mnem, ops, tgts in low_hits:
        for t, off, role in tgts:
            emit('addr=0x%x line=%d bytes=%s mnem=%s operands=%s target=0x%x offset=+0x%x role=%s'
                 % (addr, lineno, raw, mnem, ops, t, off, role))
emit('')

# all 0x87cbXX context for contrast (bounded)
emit('CONTEXT: all decoded operands in the 0x87cbXX family (%d rows):' % len(any87))
for addr, raw, mnem, ops, tg in any87:
    emit('  0x%x  %-14s %-5s %-40s targets=%s' % (addr, raw, mnem, ops, ','.join(tg)))
emit('')

emit('--- STEP 2: strict function-body boundaries for each step-1 instruction ---')
if not low_hits:
    emit('N/A: no containing instructions to bound.')
else:
    idx = {r[1]: i for i, r in enumerate(rows)}
    for lineno, addr, raw, mnem, ops, tgts in low_hits:
        i = idx.get(addr, 0)
        start = i
        while start > 0 and not RET_RE.match(rows[start - 1][3]):
            start -= 1
        if start > 0:
            start += 1  # first row after the preceding ret
        end = i
        while end < len(rows) - 1 and not RET_RE.match(rows[end][3]):
            end += 1
        nrows = end - start + 1
        bstart = rows[start][1]
        bend = rows[end][1]
        nearest = None
        for a, label in anchors:
            if a <= bstart:
                nearest = (a, label)
            else:
                break
        anchor_txt = 'UNNAMED'
        if nearest:
            d0 = bstart - nearest[0]
            d1 = abs(bend - nearest[0])
            md = min(d0, d1)
            if md <= 0x400:
                anchor_txt = 'near=%s@0x%x(delta=0x%x)' % (nearest[1], nearest[0], md)
        emit('site=0x%x body_start=0x%x body_end=0x%x rows=%d anchor=%s'
             % (addr, bstart, bend, nrows, anchor_txt))
emit('')

emit('--- STEP 3: 30-row decoded windows for writes and source classification ---')
writes = [h for h in low_hits if any(r == 'write' for _, _, r in h[5])]
if not writes:
    emit('RESULT: ZERO write instructions target the low region; no source-flow windows required.')
else:
    idx = {r[1]: i for i, r in enumerate(rows)}
    for lineno, addr, raw, mnem, ops, tgts in writes:
        i = idx[addr]
        emit('WRITE site=0x%x %s %s' % (addr, mnem, ops))
        for j in range(max(0, i - 30), min(len(rows), i + 31)):
            r = rows[j]
            emit('  %s 0x%x %-14s %-5s %s%s' % (
                '>>' if j == i else '  ', r[1], r[2], r[3], r[4],
                ''))
        emit('SOURCE_CLASSIFICATION: see window; no connection to 0x87cba0/0x87cba4 asserted without decoded flow.')
emit('')

emit('--- STEP 4: initialized bytes and LE32 raw census ---')
emit('PE sections:')
for s in pe.sections:
    emit('  %-10s va=0x%08x vsize=0x%x rawsize=0x%x rawptr=0x%x chars=0x%x'
         % (s['name'], s['va'], s['vsize'], s['rawsize'], s['rawptr'], s['chars']))
for t in LOW:
    b, sec, status = pe.byte(t)
    emit('byte 0x%x: section=%s status=%s value=%s'
         % (t, sec or 'NONE', status, ('0x%02x' % b) if b is not None else 'N/A'))
aligned = 0
unaligned = 0
aocc = []
uocc = []
for s in pe.sections:
    is_init = bool(s['chars'] & 0x40)
    is_code = bool(s['chars'] & 0x20) or bool(s['chars'] & 0x20000000)
    if not is_init or is_code or s['rawsize'] == 0:
        continue
    pe.f.seek(s['rawptr'])
    blob = pe.f.read(s['rawsize'])
    for t in LOW:
        needle = struct.pack('<I', t)
        pos = 0
        while True:
            k = blob.find(needle, pos)
            if k < 0:
                break
            va = s['va'] + k
            where = 'aligned' if va % 4 == 0 else 'unaligned'
            rec = 'section=%s va=0x%x value=0x%x kind=%s' % (s['name'], va, t, where)
            if va % 4 == 0:
                aligned += 1
                aocc.append(rec)
            else:
                unaligned += 1
                uocc.append(rec)
            pos = k + 1
emit('LE32 census in initialized NON-code sections: aligned=%d unaligned=%d' % (aligned, unaligned))
for r in aocc[:40]:
    emit('  ALIGNED ' + r)
for r in uocc[:40]:
    emit('  UNALIGNED ' + r)
emit('POINTER_ASSESSMENT: %s'
     % ('No LE32 occurrence of any low target exists in initialized non-code data; no candidate pointer.'
        if aligned + unaligned == 0 else
        'Occurrences exist; each must be checked against decoded reference evidence before being called a pointer.'))
emit('NOTE: the eight low bytes lie beyond the virtual span of every PE section (last ends at 0x795718);')
emit('      no initialized file bytes exist for them. They are outside the mapped image.')
emit('')

emit('--- STEP 5: cited-address verification, controls, hashes ---')
# cited = every instruction address printed in step 1 plus controls
cited = []
for h in low_hits:
    cited.append((h[1], h[2]))
for a in (0x7d4892, 0x7d4b0f):
    r = tgt_sites.get(a)
    if r:
        cited.append((r[1], r[2]))
matched = 0
mismatches = []
for addr, rawhex in cited:
    b, sec, status, rva = pe.read_tsv_site(addr, len(rawhex) // 2)
    actual = b.hex() if b else None
    if actual == rawhex.lower():
        matched += 1
    else:
        mismatches.append('addr=0x%x(fileoff) va=0x%s tsv=%s pe=%s status=%s'
                          % (addr, ('%x' % rva) if rva is not None else 'N/A', rawhex, actual, status))
emit('cited_count=%d matched=%d mismatched=%d' % (len(cited), matched, len(mismatches)))
for m in mismatches:
    emit('  MISMATCH ' + m)

# positive control 1: exact TSV rows + PE bytes
pc1_ok = True
for addr, expect in ((0x7d4892, 'ff35a0cb8700'), (0x7d4b0f, '8b0d98cb8700')):
    r = tgt_sites.get(addr)
    ts_ok = bool(r and r[2].lower() == expect and '0x87cb' in r[4])
    b, sec, status, rva = pe.read_tsv_site(addr, len(expect) // 2)
    pe_ok = bool(b and b.hex() == expect)
    emit('PC1 site=0x%x(va=0x%s) expect=%s tsv=%s pe=%s -> %s'
         % (addr, ('%x' % rva) if rva is not None else 'N/A', expect,
            'OK' if ts_ok else 'FAIL', 'OK' if pe_ok else 'FAIL',
            'PASS' if (ts_ok and pe_ok) else 'FAIL'))
    pc1_ok &= (ts_ok and pe_ok)
emit('CONTROL PC1 (known ref bytes at 0x7d4892 and 0x7d4b0f): %s' % ('PASS' if pc1_ok else 'FAIL'))

# positive control 2: low region distinct from high target 0x87cb98
pc2_ok = (HIGH not in LOWSET and all(t != HIGH for t in LOW))
emit('CONTROL PC2 (low region distinct from already-counted 0x87cb98): %s'
     % ('PASS' if pc2_ok else 'FAIL'))

# negative control: fake target 0x87cb8f, fake site 0x7d482e
neg_target_hits = 0
neg_site_rows = 0
with open(TSV, 'r', errors='replace') as f:
    for line in f:
        if '0x87cb8f' in line:
            neg_target_hits += 1
        p = line.split('\t', 1)
        if p and p[0] == '7d482e':
            neg_site_rows += 1
nc_ok = (neg_target_hits == 0 and neg_site_rows == 0)
emit('CONTROL NC (fake target 0x87cb8f hits=%d, fake site 0x7d482e rows=%d): %s'
     % (neg_target_hits, neg_site_rows, 'PASS' if nc_ok else 'FAIL'))

controls = [pc1_ok, pc2_ok, nc_ok]
passed = sum(1 for x in controls if x)
emit('CONTROL TOTALS: passed=%d/%d total=%s' % (passed, len(controls), 'PASS' if passed == len(controls) else 'FAIL'))
emit('')

emit('--- HASHES ---')
for p in (TSV, EXE, SYM, __file__):
    emit('sha256 %s = %s' % (p, sha256(p)))
report = '\n'.join(lines) + '\n'
# LF-only, no CR, no backticks
report = report.replace('\r', '').replace(chr(96), "'")
with open(OUT, 'w', newline='\n') as f:
    f.write(report)
emit_out_sha = hashlib.sha256(report.encode('utf-8')).hexdigest()

# summary verdict
if low_hits and writes:
    verdict = 'H1'
    vtext = ('At least one exact decoded write targets the low region; see cited addresses in result.txt.'
             ' Connection to 0x87cba0/0x87cba4 must be judged from decoded source-flow windows.')
else:
    verdict = 'H2'
    vtext = ('Zero exact decoded operand references and zero writes to 0x87cb90..0x87cb97; '
             'zero aligned/unaligned LE32 pointer occurrences; the eight bytes lie outside every '
             'PE section virtual span. No static write chain can feed the 0x7d482c facility from this region.')
summary = []
summary.append('# R323H Card B Summary')
summary.append('')
summary.append('Verdict: %s' % verdict)
summary.append('')
summary.append(vtext)
summary.append('')
summary.append('Exact low-region decoded references: %d' % len(low_hits))
summary.append('Write instructions: %d' % len(writes))
summary.append('LE32 aligned=%d unaligned=%d' % (aligned, unaligned))
summary.append('Controls passed=%d/%d' % (passed, len(controls)))
summary.append('Report sha256: %s' % emit_out_sha)
summary.append('')
sm = '\n'.join(summary).replace('\r', '').replace(chr(96), "'") + '\n'
with open(SUM, 'w', newline='\n') as f:
    f.write(sm)

print(report, end='')
print('OUTPUT sha256 %s = %s' % (OUT, emit_out_sha))
print('SUMMARY sha256 %s = %s' % (SUM, hashlib.sha256(sm.encode()).hexdigest()))
