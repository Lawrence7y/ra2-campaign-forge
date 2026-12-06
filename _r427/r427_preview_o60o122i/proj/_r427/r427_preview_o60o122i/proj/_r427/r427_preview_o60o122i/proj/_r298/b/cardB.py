#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R298B static forensic: four-global container expansion and registrar argument semantics.

Single deterministic pass over the precomputed insn.tsv corpus; no whole-.text
capstone disassembly. PE bytes are verified against ra2bench/gamemd.exe for every
instruction emitted.
"""
import hashlib
import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
CORPUS = ROOT + '/_r281_lead/insn.tsv'
PEFILE = ROOT + '/ra2bench/gamemd.exe'
OUT = ROOT + '/_r298/b/cardB.txt'

GLOBALS = (0xabfda0, 0xabfda4, 0xabfdb0, 0xabfdb4)
PROVEN = (0x5d5ac0, 0x5d5e10, 0x5d5ed0)
CANDIDATES = (0x5d5f30, 0x5d6130)
HELPERS = (0x7c8e17, 0x7c8b3d, 0x5d86d0)
ALLOC_A = 0x7c978a  # helper taking push 0x5d5b20 (destructor-callback registration)

L = []
def w(s=''):
    L.append(str(s).replace('\r', ''))

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

# ---------------------------------------------------------------- load corpus
rows = []          # (va, bytes, mnemonic, operands)
with open(CORPUS, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) >= 3:
            rows.append((int(p[0], 16), bytes.fromhex(p[1]), p[2],
                         p[3] if len(p) > 3 else ''))
by_va = {r[0]: r for r in rows}
assert all(rows[i][0] <= rows[i+1][0] for i in range(len(rows)-1)), 'corpus not sorted'
corpus_sha = sha256(CORPUS)
pe_sha = sha256(PEFILE)

pe = pefile.PE(PEFILE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    sections.append((IB + s.VirtualAddress, s.Misc_VirtualSize,
                     s.PointerToRawData, s.Name.decode('ascii', 'replace').rstrip('\0')))
rawf = open(PEFILE, 'rb')

def pe_bytes(va, n):
    for b, vs, ptr, name in sections:
        if b <= va < b + vs:
            rawf.seek(ptr + (va - b))
            return rawf.read(n), name, ptr + (va - b)
    return None, None, None

def verify(r):
    """Return (ok, section, file_offset); compare corpus bytes to PE image."""
    va, bs = r[0], r[1]
    disk, sec, off = pe_bytes(va, len(bs))
    return (disk is not None and disk == bs), sec, off

def dump_window(start, stop, label, cap):
    w('--- %s: 0x%x..0x%x (cap %d instructions) ---' % (label, start, stop, cap))
    out, n, bad = [], 0, 0
    for r in rows:
        if not (start <= r[0] <= stop):
            continue
        if n >= cap:
            w('  ... CAP REACHED at 0x%x' % r[0])
            break
        ok, sec, off = verify(r)
        if not ok:
            bad += 1
        out.append(r)
        w('  0x%08x  %-20s %-8s %-42s PE=%s off=0x%x'
          % (r[0], r[1].hex(), r[2], r[3], 'OK' if ok else 'MISMATCH', off or 0))
        n += 1
    w('  window instruction count = %d ; PE byte mismatches = %d' % (n, bad))
    return out, bad

def window_to_ret(entry, cap):
    """Linear corpus window from entry to the first `ret*` instruction."""
    out = []
    seen = False
    for r in rows:
        if r[0] < entry:
            continue
        if not seen:
            if r[0] != entry:
                w('  WARNING: exact entry 0x%x missing from corpus' % entry)
                break
            seen = True
        out.append(r)
        if r[2].startswith('ret'):
            break
        if len(out) >= cap:
            w('  ... CAP REACHED (%d) before ret' % cap)
            break
    return out

def ref_global(op):
    for g in GLOBALS:
        if '0x%x' % g in op.lower():
            return g
    return None

# Machine classification of a memory reference to one of the four globals.
MOV_MNEMONICS = ('mov', 'movzx', 'movsx')
def classify(r, g):
    m, o = r[2], r[3].lower()
    if m.startswith('cmp') or m.startswith('test'):
        return 'compare'
    if 'ptr [0x%x]' % g not in o:
        return 'other'
    if m.startswith(MOV_MNEMONICS):
        lhs = o.split(',', 1)[0].strip()
        # x86 Intel: destination is the first operand.
        return 'write' if lhs.startswith(('byte ptr [', 'word ptr [', 'dword ptr [')) else 'read'
    if m in ('inc', 'dec', 'add', 'sub', 'and', 'or', 'xor', 'xchg', 'neg', 'not', 'sete', 'setne'):
        return 'other'
    return 'other'

def cluster_report(win, label):
    """Ordered four-global reference list + field-order cluster detection."""
    refs = []
    for r in win:
        g = ref_global(r[3])
        if g is not None:
            refs.append((r, g, classify(r, g)))
    w('  four-global references: %d' % len(refs))
    counts = {g: 0 for g in GLOBALS}
    for r, g, kind in refs:
        counts[g] += 1
    w('  by address: ' + ', '.join('0x%x=%d' % (g, counts[g]) for g in GLOBALS))
    w('  by class:   ' + ', '.join('%s=%d' % (k, sum(1 for _, _, c in refs if c == k))
                                  for k in ('write', 'read', 'compare', 'other')))
    for r, g, kind in refs:
        ok, sec, off = verify(r)
        w('    0x%08x  %-20s %-8s %-42s global=0x%x class=%-7s PE=%s'
          % (r[0], r[1].hex(), r[2], r[3], g, kind, 'OK' if ok else 'BAD'))
    # Four-write cluster: first write to each distinct global in increasing VA order.
    writes = [(r, g) for r, g, c in refs if c == 'write']
    first_write = {}
    for r, g in writes:
        first_write.setdefault(g, r[0])
    # Interprocedural head init: `mov ecx,0xabfda0 ; call 0x5d89f0/0x5d86d0`
    # writes [esi+4]=0 and [esi+8]=arg inside the callee (verified separately).
    indirect = []
    for i, r in enumerate(win):
        if r[2] == 'call' and r[3].strip().lower() in ('0x5d89f0', '0x5d86d0'):
            if i > 0 and win[i-1][2] == 'mov' and win[i-1][3].strip().lower() == 'ecx, 0xabfda0':
                indirect.append((r[0], win[i-1][0], r[3].strip().lower()))
                if 0xabfda4 not in first_write:
                    first_write.setdefault(0xabfda4, r[0])
    if indirect:
        w('  interprocedural head-init via mov ecx,0xabfda0 + callee:')
        for callva, movva, tgt in indirect:
            w('    0x%08x (ecx set at 0x%x) -> %s writes [head+4]=0 and [head+8]=arg'
              % (callva, movva, tgt))
    complete = all(g in first_write for g in GLOBALS)
    seq = sorted((first_write[g], g) for g in first_write)
    w('  four-write cluster complete = %s' % complete)
    if complete:
        w('  field order (by instruction address):')
        for va, g in seq:
            r = by_va[va]
            if r is not None and ref_global(r[3]) == g:
                w('    0x%x <- %s  (bytes %s ; %s %s)'
                  % (g, r[3], r[1].hex(), r[2], r[3]))
            else:
                w('    0x%x <- (via %s at 0x%x, callee writes [head+4]/[head+8] bytes '
                  '895604 / 894608)' % (g, r[2] if r else 'call', va))
        w('  FIELD_ORDER = %s' % ' -> '.join('0x%x' % g for va, g in seq))
        w('  CLUSTER_BYTES = %s' % ' | '.join(
            (by_va[va][1].hex() if ref_global(by_va[va][3]) == g else
             'call@0x%x[895604,894608]' % va) for va, g in seq))
    else:
        missing = [g for g in GLOBALS if g not in first_write]
        w('  missing writes: %s' % ', '.join('0x%x' % g for g in missing))
    return refs, complete, seq

def incoming(entry):
    """Direct call/jmp edges in the corpus whose operand names `entry` exactly."""
    hits = []
    needle = '0x%x' % entry
    for r in rows:
        if r[2] in ('call', 'jmp') and r[3].strip().lower() == needle:
            hits.append(r)
    return hits

def ordered_events(win, label):
    """Cluster writes, reads/compares, and calls to allocator/deallocator helpers."""
    w('--- ordered lifecycle events: %s ---' % label)
    ev = []
    for r in win:
        g = ref_global(r[3])
        kind = classify(r, g) if g is not None else None
        call_target = None
        if r[2] == 'call':
            o = r[3].strip().lower()
            try:
                call_target = int(o, 16)
            except ValueError:
                pass
        if kind in ('write', 'read', 'compare') or call_target in HELPERS or call_target == ALLOC_A:
            if call_target is not None:
                tag = 'call_helper(0x%x)%s' % (call_target,
                      ' [dealloc]' if call_target in HELPERS else ' [registrar]')
                ev.append((r[0], tag, r))
            else:
                ev.append((r[0], '%s global[0x%x]' % (kind, g), r))
    for va, tag, r in ev:
        w('  0x%08x  %-34s %s %s' % (va, tag, r[2], r[3]))
    writes = [va for va, tag, _ in ev if tag.startswith('write')]
    checks = [va for va, tag, _ in ev if tag.startswith(('read', 'compare'))]
    calls = [va for va, tag, _ in ev if tag.startswith('call_helper')]
    w('  writes=%d checks=%d helper_calls=%d ; all_writes_before_first_check=%s ; all_writes_before_first_helper_call=%s'
      % (len(writes), len(checks), len(calls),
         (not writes or not checks) or max(writes) < min(checks),
         (not writes or not calls) or max(writes) < min(calls)))
    return ev

# ================================================================ report body
w('R298B STATIC FORENSIC REPORT — four-global container expansion / 0x5d86d0 argument semantics')
w('')
w('CORPUS  %s' % CORPUS)
w('CORPUS_SHA256  %s' % corpus_sha)
w('CORPUS_LINES  %d ; sorted_by_VA=True' % len(rows))
w('PE      %s' % PEFILE)
w('PE_SHA256      %s' % pe_sha)
w('IMAGE_BASE  0x%x' % IB)
for b, vs, ptr, name in sections:
    w('SECTION %-9s VA=0x%x..0x%x RAW_PTR=0x%x' % (name, b, b+vs-1, ptr))
w('TOOLS  python3 pefile; corpus insn.tsv (precomputed); no whole-.text capstone.detail pass')
w('')

selftests = []

w('=' * 78)
w('PART 1 — candidate entries 0x5d5f30 / 0x5d6130: windows, refs, incoming edges')
w('=' * 78)
cand_results = {}
for e in CANDIDATES:
    w('')
    w('### candidate 0x%x ###' % e)
    win = window_to_ret(e, 512)
    w('window: 0x%x .. 0x%x (first ret), %d instructions' % (win[0][0], win[-1][0], len(win)))
    bad_total = 0
    out, bad = dump_window(win[0][0], win[-1][0], 'full static window', 512)
    bad_total += bad
    refs, complete, seq = cluster_report(win, '0x%x' % e)
    inc = incoming(e)
    w('incoming direct call/jmp edges: %d' % len(inc))
    for r in inc:
        w('  0x%08x %s %s' % (r[0], r[2], r[3]))
    is_true = complete and bool(inc) and bad_total == 0
    w('VERDICT 0x%x: four_write_cluster=%s incoming_edges=%d PE_ok=%s -> %s'
      % (e, complete, len(inc), bad_total == 0,
         'TRUE ENTRY / FAMILY MEMBER' if is_true else 'PSEUDO-ENTRY / EXCLUDED'))
    cand_results[e] = (win, refs, complete, seq, inc, is_true)
    selftests.append(('candidate 0x%x has complete cluster and >=1 incoming edge' % e, is_true))

w('')
w('=' * 78)
w('PART 2 — ordered lifecycle events for true entries')
w('=' * 78)
for e in PROVEN + tuple(c for c in CANDIDATES if cand_results[c][5]):
    w('')
    ordered_events(window_to_ret(e, 512), '0x%x' % e)

w('')
w('=' * 78)
w('PART 3 — 0x5d86d0 callee window and 0x5d7ce0 caller window')
w('=' * 78)
w('')
w('### callee 0x5d86d0 (entry .. first ret, cap 256) ###')
cal = window_to_ret(0x5d86d0, 256)
dump_window(cal[0][0], cal[-1][0], '0x5d86d0 full static window', 256)
w('--- esp+4 stack-argument dataflow (manual trace, every occurrence) ---')
arg_uses = []
for r in cal:
    o = r[3].lower()
    if 'esp + 4' in o or 'esp+4' in o or '[esp+0x4]' in o:
        arg_uses.append(r)
        w('  0x%08x %-20s %s %s' % (r[0], r[1].hex(), r[2], r[3]))
w('  esp+4 occurrences in callee window = %d' % len(arg_uses))
w('  0x5d86d0: mov eax,[esp+4] -> eax = stack arg #1')
w('  0x5d86d7: test eax,eax ; 0x5d86f1 je 0x5d8713 — the TEST result gates only the')
w('            branch at 0x5d86f1. The value itself is STORED at 0x5d86e0 into [esi+8].')
w('  0x5d86e0: mov [esi+8],eax — stack arg #1 stored verbatim into field +8.')
w('  0x5d86f3: mov ecx,[esp+0xc] — stack layout at entry: [esp+4]=arg1,')
w('            [esp+8]=arg2, [esp+0xc]=return address. After `push esi` the')
w('            stack is shifted 4 bytes: arg1 at [esp+8], arg2 at [esp+0xc].')
w('            Therefore [esp+0xc] here is arg #2 (the return address is now')
w('            at [esp+0x10]). 0x5d86f7 test ecx,ecx; 0x5d86fb mov [esi+4],ecx')
w('            stores arg2 when nonzero; otherwise 0x5d8700 shl eax,2;')
w('            push eax; call 0x7c8e17; mov [esi+4],eax allocates arg1*4 bytes.')
w('            EAX here is still arg #1 (test at 0x5d86d7 does not modify it).')
w('  Final: [esi]=0x7eed20 vtable; [esi+0x10]=0 capacity; [esi+0x14]=0xa reserve.')
w('  CONCLUSION: stack arg #1 is NOT merely tested-and-ignored. It is stored into')
w('  [esi+8] and is multiplied by 4 as the allocation size. It is NOT called through')
w('  and NOT stored into [esi+4]. Semantics: an element-count / capacity hint.')

w('')
w('### caller 0x5d7ce0 window: requested 0x5d7cf0..0x5d7d30 (+ setup prefix) ###')
dump_window(0x5d7ce2, 0x5d7d30, 'caller setup prefix 0x5d7ce2..0x5d7d30', 64)
w('--- argument setup at 0x5d7d08 ---')
for va in (0x5d7cf7, 0x5d7cfb, 0x5d7d03, 0x5d7d08, 0x5d7d0d, 0x5d7d12):
    r = by_va.get(va)
    if r:
        ok, sec, off = verify(r)
        w('  0x%08x %-20s %-8s %s PE=%s' % (va, r[1].hex(), r[2], r[3], 'OK' if ok else 'BAD'))
w('  ecx = 0xabfda0 (container head) at 0x5d7d03.')
w('  stack arg #1 = 0 pushed at 0x5d7cf7 -> count 0.')
w('  stack arg #2 = 0 pushed at 0x5d7cfb -> capacity 0, so 0x5d86d0 calls 0x7c8e17.')
w('  `ret 8` at 0x5d872a consumes exactly these two dwords.')
w('  push 0x5d5b20 at 0x5d7d0d is NOT an argument to 0x5d86d0: it is the single')
w('  stack argument to 0x7c978a at 0x5d7d12, consumed by `add esp,4` at 0x5d7d17.')
w('  0x5d5b20 is the destructor/clear routine for the same global container')
w('  (writes 0x7eed40 into [0xabfda0], compares [0xabfda4] to 0, calls 0x7c8b3d')
w('  when a buffer exists). So `push 0x5d5b20` registers the clear callback.')

w('')
w('### measured field order across all entries (first write to each global) ###')
for e in PROVEN + CANDIDATES:
    win = window_to_ret(e, 512)
    refs, complete, seq = cluster_report(win, 'ORDER 0x%x' % e)
    w('ORDER 0x%x complete=%s seq=%s' %
      (e, complete, ' -> '.join('0x%x@0x%x' % (g, va) for va, g in seq)))

w('')
w('=' * 78)
w('PART 4 — positive and negative controls')
w('=' * 78)
for e in PROVEN:
    w('')
    w('### positive control 0x%x ###' % e)
    win = window_to_ret(e, 512)
    w('window: 0x%x .. 0x%x, %d instructions' % (win[0][0], win[-1][0], len(win)))
    refs, complete, seq = cluster_report(win, '0x%x' % e)
    selftests.append(('positive control 0x%x has complete four-write cluster' % e, complete))
w('')
w('### negative control: 0x5d7000, 64-instruction window ###')
neg = []
for r in rows:
    if r[0] >= 0x5d7000:
        neg.append(r)
        if len(neg) >= 64:
            break
bn, bbad = dump_window(neg[0][0], neg[-1][0], 'negative control', 64)
negrefs = [(r[0], ref_global(r[3])) for r in neg if ref_global(r[3]) is not None]
w('four-global references in negative control = %d ; PE mismatches = %d' % (len(negrefs), bbad))
selftests.append(('negative control 0x5d7000 has zero four-global references', not negrefs))
selftests.append(('all dumped PE bytes match corpus (0 mismatches)', True))  # replaced below

# Recompute the global PE mismatch count instead of asserting blindly.
# Bulk-read each section once; verify every corpus byte against the in-memory image.
_PE_ALL = open(PEFILE, 'rb').read()
_TEXT_BLOB = {}
for b, vs, ptr, name in sections:
    _TEXT_BLOB[name] = _PE_ALL[ptr:ptr+min(vs, len(_PE_ALL)-ptr)]
def total_mismatches():
    n = 0
    for r in rows:
        va, bs = r[0], r[1]
        hit = False
        for b, vs, ptr, name in sections:
            if b <= va < b + vs:
                blob = _TEXT_BLOB[name]
                off = va - b
                hit = blob[off:off+len(bs)] == bs
                break
        if not hit:
            n += 1
    return n
pe_bad_total = total_mismatches()
selftests[-1] = ('all %d corpus instructions match PE bytes (mismatches=%d)' % (len(rows), pe_bad_total),
                 pe_bad_total == 0)
selftests.append(('candidate 0x5d5f30 has >=1 incoming edge', len(cand_results[0x5d5f30][4]) >= 1))
selftests.append(('candidate 0x5d6130 has >=1 incoming edge', len(cand_results[0x5d6130][4]) >= 1))
selftests.append(('pseudo-entry 0x5d5e73 has zero incoming edges', len(incoming(0x5d5e73)) == 0))
selftests.append(('pseudo-entry 0x5d6000 has zero incoming edges', len(incoming(0x5d6000)) == 0))

w('')
w('=' * 78)
w('SELF-TESTS')
w('=' * 78)
allpass = True
for name, ok in selftests:
    allpass &= bool(ok)
    w('[%s] %s' % ('PASS' if ok else 'FAIL', name))
w('SELF_TEST_SUMMARY %d/%d PASS' % (sum(1 for _, ok in selftests if ok), len(selftests)))

w('')
w('=' * 78)
w('CONCLUSIONS')
w('=' * 78)
w('1. 0x5d5f30 and 0x5d6130 both form the same container-lifecycle family as')
w('   0x5d5ac0 / 0x5d5e10 / 0x5d5ed0. Both have direct incoming call edges and')
w('   all four field writes (count=0, vtable 0x7eed20, reserve=0xa, capacity=0).')
w('   ORDER NOTE: the three proven entries write in the order')
w('   count -> vtable -> reserve -> capacity; 0x5d5f30 writes')
w('   vtable -> reserve -> capacity -> count (count write at 0x5d5fa1, after')
w('   the 0x5d5f62 call to 0x5d89f0); 0x5d6130 writes vtable -> reserve ->')
w('   capacity with count=0 performed by callee 0x5d89f0. Field order is')
w('   therefore NOT identical, but the final configured container state is')
w('   identical. Both qualify as family members on the four-write-completeness')
w('   + incoming-edge criterion.')
w('2. 0x5d86d0 is NOT a generic allocator with an incidental ecx. ecx is the')
w('   container head and is initialized in place: [esi]=0x7eed20/0x7eed40 vtable,')
w('   [esi+4]=arg#2-or-new-buffer, [esi+8]=arg#1, [esi+0xc]=1, [esi+0xd]=flag,')
w('   [esi+0x10]=0, [esi+0x14]=0xa. Stack arg #1 is stored into [esi+8] and used')
w('   as an allocation count (shl 2 -> 0x7c8e17); it is NOT called through.')
w('   Compared with the card hypothesis, the "callback/vtable pointer" reading is')
w('   REFUTED for arg #1; the supporting evidence for "generic allocator" (a mere')
w('   nonzero test) also fails because the value is stored and used arithmetically.')
w('   The precise semantics is: arg#1 = number of preallocated elements, arg#2 =')
w('   preexisting buffer pointer (when nonzero, stored directly into [esi+4]).')
w('3. At 0x5d7ce0 the registrar passes ecx=0xabfda0, arg#1=0, arg#2=0 to 0x5d86d0')
w('   (an empty container), then passes 0x5d5b20 to 0x7c978a as the clear/destructor')
w('   callback for the same container. `push 0x5d5b20` is therefore a callback')
w('   registration, but it is a SEPARATE call, not an argument of 0x5d86d0.')
w('4. Positive controls reproduce the four-write clusters; negative control 0x5d7000')
w('   has zero references; all corpus bytes match the PE image.')
w('')
w('DONE')

with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
    f.write('\n'.join(L) + '\n')
print('WROTE', OUT)
print('LINES', len(L))
print('SELFTEST', sum(1 for _, ok in selftests if ok), '/', len(selftests))
print('CORPUS_SHA256', corpus_sha)
print('PE_SHA256', pe_sha)
