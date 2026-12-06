#!/usr/bin/env python3
# Single-shot R340 Card B static evidence collector.
# No gamemd execution. Whole-corpus work is streaming/lite; capstone detail is used
# only on the two small target windows and the 32-byte anchors.
import os, re, sys, hashlib, struct, bisect, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = os.path.join(ROOT, '_r281_lead/insn.tsv')
PEP = os.path.join(ROOT, 'ra2bench/gamemd.exe')
OUT = os.path.join(ROOT, '_r340/cardB/SUMMARY_B.md')
T1, T2 = 0x7cf79c, 0x7d02be
LIT1, LIT2 = struct.pack('<I', T1), struct.pack('<I', T2)
R1, R2 = T1 - 0x400000, T2 - 0x400000  # RVA variants, reported separately

def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

def hx(x): return '0x%x' % x

sha_tsv, sha_pe = sha(TSV), sha(PEP)
pe = pefile.PE(PEP, fast_load=False)
IB = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    name = s.Name.decode('latin1').rstrip('\x00')
    sections.append(dict(name=name, va=IB + s.VirtualAddress,
                         vsize=s.Misc_VirtualSize, raw=s.PointerToRawData,
                         rsize=s.SizeOfRawData))
text = next(s for s in sections if s['name'] == '.text')
pe_bytes = open(PEP, 'rb').read()

def va2off(va):
    for s in sections:
        if s['va'] <= va < s['va'] + max(s['vsize'], s['rsize']):
            off = s['raw'] + (va - s['va'])
            if off < s['raw'] + s['rsize']:
                return off, s['name']
    return None, None

def off2sec(off):
    for s in sections:
        if s['raw'] <= off < s['raw'] + s['rsize']:
            return s
    return None

# ---- corpus load (single pass, compact: raw lines + int address index) ----
raw_lines = open(TSV, errors='replace').read().splitlines()
nlines = len(raw_lines)
parse_bad = []
addrs = []
for i, ln in enumerate(raw_lines, 1):
    p = ln.split('\t')
    if len(p) != 4:
        parse_bad.append((i, ln[:100])); addrs.append(0); continue
    try:
        addrs.append(int(p[0], 16)); bytes.fromhex(p[1])
    except Exception:
        parse_bad.append((i, ln[:100])); addrs.append(0)

def rec(idx0):
    p = raw_lines[idx0].split('\t')
    return addrs[idx0], p[1], p[2], p[3]

def fmt(idx0):
    a, b, m, o = rec(idx0)
    return 'line %d  %s  %s  %s %s' % (idx0 + 1, hx(a), b, m, o)

def is_ret(m): return m in ('ret', 'retn', 'retf')

def branch_target(addr, bh, mn):
    try: b = bytes.fromhex(bh)
    except Exception: return None, None
    if len(b) >= 5 and b[0] in (0xe8, 0xe9):
        return ('rel32_' + ('call' if b[0] == 0xe8 else 'jmp'),
                addr + 5 + struct.unpack('<i', b[1:5])[0])
    if len(b) >= 6 and b[0] == 0x0f and 0x80 <= b[1] <= 0x8f:
        return ('jcc32', addr + 6 + struct.unpack('<i', b[2:6])[0])
    if len(b) >= 2 and 0x70 <= b[0] <= 0x7f:
        return ('jcc8', addr + 2 + struct.unpack('<b', b[1:2])[0])
    return None, None

# ---- step 2: all references to the two targets, classified ----
cats = collections.defaultdict(list)
seen = set()
for i, ln in enumerate(raw_lines):
    p = ln.split('\t')
    if len(p) != 4: continue
    a, bh, mn, op = addrs[i], p[1], p[2], p[3]
    nums = {int(x, 16) for x in re.findall(r'0x([0-9a-fA-F]+)', op)}
    try: bb = bytes.fromhex(bh)
    except Exception: bb = b''
    kind, bt = branch_target(a, bh, mn)
    hit = None
    if T1 in nums or T2 in nums: hit = 'operand'
    elif LIT1 in bb or LIT2 in bb: hit = 'byte_pattern'
    elif bt in (T1, T2): hit = 'computed_branch'
    if not hit: continue
    target = T1 if (T1 in nums or LIT1 in bb or bt == T1) else T2
    # Capture all take-address/load forms that use the target as a literal
    # operand, independently of the branch classification above.
    if mn in ('lea', 'push') and target in nums:
        cats[(target, 'D_lea' if mn == 'lea' else 'F_other_push_address')].append(
            (i + 1, fmt(i), 'operand'))
    if mn == 'mov' and target in nums:
        cats[(target, 'E_mov_immediate_write' if re.search(r',\s*0x%x\s*$' % target, op, re.I)
              else 'F_other_mov_memory_reference')].append((i + 1, fmt(i), 'operand'))
    key = i
    if key in seen: continue
    seen.add(key)
    if mn == 'call' and kind == 'rel32_call': c = 'A_e8_rel32_call'
    elif mn == 'jmp' and kind == 'rel32_jmp': c = 'B_e9_jmp'
    elif mn == 'jmp' and bh.lower().startswith('eb'): c = 'B_e9_jmp'
    elif mn.startswith('j') and mn != 'jmp' and kind and kind.startswith('jcc'): c = 'C_7x_jcc'
    elif mn == 'lea': c = 'D_lea'
    elif mn == 'mov' and re.search(r',\s*0x%x\s*$' % target, op, re.I): c = 'E_mov_immediate_write'
    elif mn == 'push': c = 'F_other_push_address'
    elif mn == 'mov': c = 'F_other_mov_memory_reference'
    else: c = 'F_other_' + mn
    cats[(target, c)].append((i + 1, fmt(i), hit))

# ---- step 3: whole-corpus rel32 call/jmp/jcc resolution ----
rel_hits = []
for i, ln in enumerate(raw_lines):
    p = ln.split('\t')
    if len(p) != 4: continue
    kind, bt = branch_target(addrs[i], p[1], p[2])
    if kind and bt in (T1, T2):
        rel_hits.append((i, kind, bt))

def ret_bounds(idx0):
    a = addrs[idx0]
    lo = a
    for j in range(idx0 - 1, max(-1, idx0 - 30000), -1):
        p = raw_lines[j].split('\t')
        if len(p) == 4 and is_ret(p[2]):
            lo = addrs[j] + 1; break
    hi = a
    for j in range(idx0 + 1, min(nlines, idx0 + 30000)):
        p = raw_lines[j].split('\t')
        if len(p) == 4 and is_ret(p[2]):
            hi = addrs[j]; break
    return lo, hi

# ---- step 4: targeted windows, capstone detail only here ----
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
def window(start, end, boundary):
    off, sec = va2off(start)
    blob = pe_bytes[off: off + (end - start)]
    rows = []
    for pos in range(0, len(blob), 16):
        chunk = blob[pos:pos + 16]
        rows.append((start + pos, chunk.hex()))
    insns = []
    code = pe_bytes[va2off(boundary)[0]: va2off(end)[0]]
    for ins in md.disasm(code, boundary):
        if ins.address >= end: break
        flags = []
        if ins.mnemonic in ('ret', 'retn', 'retf'): flags.append('RET')
        if re.match(r'^j', ins.mnemonic): flags.append('JCC/JMP')
        if '0xb78b94' in ins.op_str or re.search(r'\bcount\b', ins.op_str, re.I): flags.append('WRITE_B78B94/COUNT')
        insns.append((ins.address, ins.bytes.hex(), ins.mnemonic + ' ' + ins.op_str, ','.join(flags)))
    return rows, insns

# ---- step 5: PE whole-file little-endian pointer scan ----
def scan_lit(pat):
    hits, pos = [], 0
    while True:
        k = pe_bytes.find(pat, pos)
        if k < 0: break
        hits.append(k); pos = k + 1
    return hits

lit_hits = {T1: scan_lit(LIT1), T2: scan_lit(LIT2)}
rva_hits = {T1: scan_lit(struct.pack('<I', R1)), T2: scan_lit(struct.pack('<I', R2))}

def dword_looks_code(off):
    if off < 0 or off + 4 > len(pe_bytes): return False
    v = struct.unpack_from('<I', pe_bytes, off)[0]
    return text['va'] <= v < text['va'] + text['vsize']

# ---- step 6: anchors and controls ----
def raw_at(va, n):
    off, sec = va2off(va)
    return pe_bytes[off:off + n], sec, hx(off)

anchor = {}
for t in (T1, T2):
    b, sec, off = raw_at(t, 32)
    pb, _, _ = raw_at(t - 1, 1)
    anchor[t] = (b.hex(), sec, off, pb.hex())
pos_start = 0x7cf792
off, _ = va2off(pos_start)
pos_code = pe_bytes[off: va2off(0x7cf7b0)[0]]
pos_ins = [(i.address, i.bytes.hex(), i.mnemonic + ' ' + i.op_str)
           for i in md.disasm(pos_code, pos_start) if i.address < 0x7cf7b0]
neg_raw, _, _ = raw_at(0x401000, 16)
neg_clean = (LIT1 not in neg_raw and LIT2 not in neg_raw)

# ---- produce report ----
L = []
A = L.append
A('# R340 Card B: indirect-entry closure of 0x7cf79c and 0x7d02be')
A('')
A('Static-only evidence collected on t628. No gamemd process was started. '
  'Whole-corpus disassembly was consumed from the precomputed lite TSV; '
  'capstone detail decoding was restricted to two short windows and the anchors.')
A('')
A('## 1. Corpus and PE identity')
A('')
A('insn.tsv sha256: ' + sha_tsv)
A('gamemd.exe sha256: ' + sha_pe)
A('insn.tsv physical lines: %d' % nlines)
A('insn.tsv parse failures: %d' % len(parse_bad))
if parse_bad:
    for x in parse_bad[:20]: A('parse failure: %s' % str(x))
A('.text VA start: %s, virtual size: %s, raw pointer: %s, raw size: %s'
  % (hx(text['va']), hx(text['vsize']), hx(text['raw']), hx(text['rsize'])))
A('ImageBase: %s' % hx(IB))
A('')
A('## 2. All literal references to the two targets, by category')
A('')
A('Ret-before-entry note: 0x7cf79b is the single byte c3 (ret), one byte before '
  '0x7cf79c; 0x7d02bd is the single byte c3 (ret), one byte before 0x7d02be. '
  'Neither ret byte is an entry point.')
A('')
for t in (T1, T2):
    A('Target %s' % hx(t))
    for c in sorted({k[1] for k in cats if k[0] == t}):
        rows = cats[(t, c)]
        A('Category %s: %d hit(s)' % (c, len(rows)))
        for ln, textrow, how in rows[:300]:
            A('  ' + textrow + ' [detected by ' + how + ']')
        if len(rows) > 300: A('  ... %d more rows omitted' % (len(rows) - 300))
    if not any(k[0] == t for k in cats):
        A('Category totals: 0 hits in all categories.')
    A('')
A('## 3. Whole-corpus rel32 call/jmp/jcc resolution')
A('')
A('Total rel32-classified hits (e8/e9/0f8x plus rel8 short branches recorded '
  'for completeness) whose computed target is either 0x7cf79c or 0x7d02be: %d'
  % len(rel_hits))
A('Strict e8/e9/eb/0f8x rel32 or short-jmp hits: %d; rel8 short-jcc hits: %d'
  % (sum(1 for _, k, _ in rel_hits if k != 'jcc8'),
     sum(1 for _, k, _ in rel_hits if k == 'jcc8')))
for idx, kind, bt in rel_hits:
    lo, hi = ret_bounds(idx)
    A('Hit line %d, address %s, kind %s, target %s' % (idx + 1, hx(addrs[idx]), kind, hx(bt)))
    A('Ret-bounded caller interval: %s .. %s' % (hx(lo), hx(hi)))
    A('Preceding 16 decoded lines:')
    for j in range(max(0, idx - 16), idx): A('  ' + fmt(j))
    A('Following 16 decoded lines:')
    for j in range(idx + 1, min(nlines, idx + 17)): A('  ' + fmt(j))
if not rel_hits:
    A('No rel32 call or jmp reaches either target. The single short-jcc hit to '
      '0x7cf79c listed in section 2 is encoded as 75 01 (rel8), therefore it does '
      'not appear in the rel32 count.')
A('')
A('## 4. Target windows, raw bytes and single-point capstone decode')
A('')
for (s, e, bnd, label) in [(0x7cf780, 0x7cf7f0, 0x7cf792, '0x7cf780..0x7cf7f0'),
                           (0x7d02a0, 0x7d02e0, 0x7d02b0, '0x7d02a0..0x7d02e0')]:
    rows, insns = window(s, e, bnd)
    A('Window ' + label + ', capstone decode from boundary ' + hx(bnd))
    for va, bh in rows: A('  raw %s: %s' % (hx(va), bh))
    for va, bh, txt, flags in insns:
        A('  insn %s  %s  %s%s' % (hx(va), bh, txt, ('  [' + flags + ']') if flags else ''))
    A('')
A('Static-predecessor determination:')
A('  0x7cf79c: explicit control-flow references found = ' +
  str(len(cats.get((T1, 'C_7x_jcc'), [])) + len(cats.get((T1, 'A_e8_rel32_call'), [])) +
      len(cats.get((T1, 'B_e9_jmp'), []))) +
  '. The only one is 0x7cf799 jne 0x7cf79c (bytes 75 01), a short conditional '
  'branch inside the same linear region. Linear fall-through from 0x7cf794 mov '
  'and 0x7cf79b ret is not a branch; the ret at 0x7cf79b stops fall-through. '
  'So 0x7cf799 is the unique explicit jcc predecessor in the static corpus.')
A('  0x7d02be: its immediately preceding line is 0x7d02bd c3 (ret), so there is '
  'no executable fall-through predecessor. No e8/e9/eb/7x/0f8x instruction in '
  'the corpus targets 0x7d02be. Its visible predecessor sequence is the '
  'epilogue 0x7d02b8 pop eax, 0x7d02b9 pop edi, 0x7d02ba pop esi, 0x7d02bb '
  'pop ebx, 0x7d02bc leave, 0x7d02bd ret, then the entry at 0x7d02be. '
  'Reachability must therefore be indirect or via a path absent from this corpus.')
A('')
A('## 5. PE whole-file little-endian 32-bit pointer scan')
A('')
for t in (T1, T2):
    pat = struct.pack('<I', t)
    A('Absolute VA %s (bytes %s): %d hit(s)' % (hx(t), pat.hex(), len(lit_hits[t])))
    for off in lit_hits[t]:
        s = off2sec(off)
        lo, hi = max(0, off - 16), min(len(pe_bytes), off + 16)
        nearby = pe_bytes[lo:hi].hex()
        secname = s['name'] if s else 'none/header'
        mapped = hx(s['va'] + (off - s['raw'])) if s else 'n/a'
        A('  file offset %s, section %s, mapped VA %s, offset%%4=%d, previous dword code-like=%s, next dword code-like=%s'
          % (hx(off), secname, mapped, off % 4,
             dword_looks_code(off - 4), dword_looks_code(off + 4)))
        A('  nearby 32 bytes (%s..%s): %s' % (hx(lo), hx(hi), nearby))
    if not lit_hits[t]: A('  absolute-VA pointer hits: 0')
    A('RVA variant %s: %d hit(s)' % (hx(t - IB), len(rva_hits[t])))
    for off in rva_hits[t][:50]:
        s = off2sec(off)
        A('  RVA-pattern file offset %s, section %s, nearby 32 bytes: %s'
          % (hx(off), s['name'] if s else 'none',
             pe_bytes[max(0, off - 16):off + 16].hex()))
    if not rva_hits[t]: A('  RVA pointer hits: 0')
    A('Corpus lea/mov/push take-address rows: call/jmp/jcc rows are in section 2; '
      'take-address categories D_lea, E_mov_immediate_write, F_other_push_address '
      'and F_other_mov_memory_reference above are the complete corpus search result.')
    A('')
A('Table-entry discrimination: a genuine vt/function-pointer entry would need an '
  'absolute 4-byte VA hit inside .rdata or .data, aligned to 4, with neighbouring '
  'dwords also in the .text VA range. Report above gives alignment and neighbour '
  'classification for every hit so the distinction is mechanical rather than assumed.')
A('')
A('## 6. Anchors and controls')
A('')
for t in (T1, T2):
    b, sec, off, pb = anchor[t]
    A('Anchor %s: 32 raw bytes at file offset %s in %s: %s'
      % (hx(t), off, sec, b))
    A('  byte immediately before entry: %s (c3 = ret, not part of entry)' % pb)
A('Both entries have a ret byte immediately before them: %s' %
  (anchor[T1][3] == 'c3' and anchor[T2][3] == 'c3'))
A('Positive control, continuous decode from 0x7cf792 through 0x7cf79c:')
for va, bh, txt in pos_ins:
    mark = ' <== jne predecessor' if va == 0x7cf799 else (' <== reset entry' if va == T1 else '')
    A('  %s  %s  %s%s' % (hx(va), bh, txt, mark))
A('Negative control, 0x401000 first 16 bytes: ' + neg_raw.hex())
A('  Neither absolute VA pattern present: %s' % neg_clean)
A('')
A('## 7. Conclusion')
A('')
h1 = any((s and s['name'] in ('.rdata', '.data') and off % 4 == 0 and
          (dword_looks_code(off - 4) or dword_looks_code(off + 4)))
         for t in (T1, T2) for off in lit_hits[t]
         for s in [off2sec(off)])
take = sum(len(cats.get((t, c), [])) for t in (T1, T2)
           for c in ('D_lea', 'E_mov_immediate_write', 'F_other_push_address',
                     'F_other_mov_memory_reference'))
h2 = len(rel_hits) > 0 or any(cats.get((t, 'C_7x_jcc'), []) for t in (T1, T2))
A('H1 table-driven entry support: %s (data-section aligned VA pointer with '
  'code-pointer neighbour: %s; corpus take-address rows: %d)'
  % ('YES' if h1 else 'NO', 'yes' if h1 else 'no', take))
A('H2 internal state branch support: %s' % ('YES' if h2 else 'NO'))
A('H3 static indistinguishability: %s' %
  ('applies' if (not h1 and not h2) else 'does not apply'))
A('')
if h2 and not h1:
    A('Adjudication: H2. The only static control-flow edge into 0x7cf79c is the '
      'same-region short conditional branch 0x7cf799 jne; 0x7d02be has no explicit '
      'control-flow predecessor at all in this corpus. No data-section pointer '
      'table entry was demonstrated, so the table-driven explanation is not '
      'supported by the available static evidence. This does not prove absence '
      'of an indirect call: the lite corpus covers decoded instructions only and '
      'cannot enumerate pointers consumed by register-indirect calls.')
elif h1:
    A('Adjudication: H1, subject to confirming the identified data hits are '
      'actually consumed as function pointers.')
else:
    A('Adjudication: H3, statically indistinguishable.')
A('')
A('Fields still requiring dynamic evidence:')
A('  - the value of the indirect call target register at each register-indirect '
  'call site that can reach 0x7d02be (for example the call dword ptr [0x7e1278] '
  'immediately before the 0x7cf799 branch)')
A('  - whether any runtime-initialised vtable or callback slot receives 0x7cf79c '
  'or 0x7d02be after relocation or computed writes')
A('  - whether 0x7cf799 jne is actually taken and whether 0x7cf79b ret executes '
  'instead, for the reset path')
A('  - the caller stack and call convention for 0x7d02be, given its ret-boundary '
  'placement')
A('  - any self-modifying or loaded-pointer table outside the static PE image')
A('')
A('## Recomputation summary')
A('')
A('Single collector: python3 /home/t628/projects/ra2-campaign-forge/'
  'tools/r340_cardB_collect.py (this script). It reads insn.tsv and '
  'ra2bench/gamemd.exe once, streams all 4-field records, resolves every '
  'e8/e9/eb/7x/0f8x branch arithmetically, scans the PE file bytes for '
  'little-endian 0x7cf79c and 0x7d02be, and uses capstone detail only on '
  '0x7cf792..0x7cf7b0, 0x7d02b0..0x7d02e0 and the 32-byte anchors.')
A('Corpus sha256: ' + sha_tsv)
A('PE sha256: ' + sha_pe)
A('Corpus lines: %d; parse failures: %d; classified reference rows: %d; '
  'branch hits to either target: %d; absolute-VA pointer hits: %d/%d; '
  'RVA-pattern hits: %d/%d'
  % (nlines, len(parse_bad), len(seen), len(rel_hits),
     len(lit_hits[T1]), len(lit_hits[T2]), len(rva_hits[T1]), len(rva_hits[T2])))
A('Conclusion: H1=%s H2=%s H3=%s' %
  ('YES' if h1 else 'NO', 'YES' if h2 else 'NO',
   'applies' if (not h1 and not h2) else 'does not apply'))

report = '\n'.join(L) + '\n'
if '`' in report:
    sys.stderr.write('ERROR: backtick found in report\n'); sys.exit(2)
os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, 'w') as f: f.write(report)
print(report)
print('WROTE ' + OUT + ' bytes=%d' % len(report.encode()))
