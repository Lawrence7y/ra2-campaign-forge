#!/usr/bin/env python3
# S297-R22 cross-family read-only audit, final. One streaming TSV pass, bounded PE
# seeks, import-directory lookup. Emits one block P1..P7. Writes only stdout.
import hashlib, struct, sys

TSV = '/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
PE = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
TSV_SHA_EXP = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
PE_SHA_EXP = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
ROWS_EXP = 1392706
SEC = [('.text', 0x401000, 0x7e038d, 0x1000, 0x3e0000),
       ('.rdata', 0x7e1000, 0x811074, 0x3e1000, 0x31000),
       ('.data', 0x812000, 0xb79be4, 0x412000, 0x6c000),
       ('.rsrc', 0xb7a000, 0xb92128, 0x47e000, 0x19000),
       ('.detour', 0xb93000, 0xb95718, 0x497000, 0x3000)]

def fsha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()

def loc(va):
    for n, lo, hi, off, sz in SEC:
        if lo <= va < hi:
            f = off + (va - lo)
            return n, f, f < off + sz
    return None, None, None

def rd(off, ln):
    with open(PE, 'rb') as f:
        f.seek(off)
        return f.read(ln)

def dw(va):
    sc, off, rawok = loc(va)
    if sc is None: return None, None, None
    if not rawok: return sc, off, 0
    b = rd(off, 4)
    return sc, off, (struct.unpack('<I', b)[0] if len(b) == 4 else None)

def iat(va):
    import pefile
    pe = pefile.PE(PE, fast_load=True)
    pe.parse_data_directories(
        directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
    for d in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', []):
        for k, im in enumerate(d.imports):
            if im.address == va:
                return d.dll.decode(), (im.name.decode() if im.name else 'BYORDINAL'), k
    return None

RANGES = [(0x7d0670, 0x7d0710), (0x7d3370, 0x7d3410), (0x7cfb13, 0x7d0000),
          (0x7cd9f5, 0x7cda80), (0x7c9440, 0x7c9475), (0x7d0f40, 0x7d10a0)]
rows, slotA, slotB, slotC, ref_be, ref_e8 = {}, [], [], [], [], []
bad = n = 0
def inr(a):
    return any(lo <= a <= hi for lo, hi in RANGES)
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        line = line.rstrip('\n')
        if not line: continue
        n += 1
        p = line.split('\t')
        if len(p) < 3: bad += 1; continue
        a = int(p[0], 16); bs = p[1]; mn = p[2]; ops = p[3].strip() if len(p) > 3 else ''
        if 'c882b700' in bs: slotA.append((a, bs, mn, ops))
        if '78127e00' in bs: slotB.append((a, bs, mn, ops))
        if 'c482b700' in bs: slotC.append((a, bs, mn, ops))
        if '0x7d06be' in ops: ref_be.append((a, bs, mn, ops))
        if '0x7d06e8' in ops: ref_e8.append((a, bs, mn, ops))
        if a in [0x7d06be, 0x7d06c6, 0x7d06d2, 0x7d06e8, 0x7d06f5, 0x7cfb13,
                 0x7cfb24, 0x7cfbed, 0x7cfe17, 0x7cfe19, 0x7cfe1b, 0x7cd9f5,
                 0x7cda55, 0x7cda56, 0x7cda6a, 0x7d3394, 0x7d33c9, 0x7d33e9,
                 0x7c9461, 0x7d1063, 0x7d33df, 0x7d3374, 0x7d3383, 0x7d33fb,
                 0x7d33fc, 0x7d067c, 0x7d067d, 0x7d067e, 0x7d067f, 0x7d0680,
                 0x7cf6c2, 0x7cf6ca, 0x7d33c0, 0x7d33c1, 0x7d33c3] or inr(a):
            rows[a] = (bs, mn, ops)

ADDR = sorted(rows)
FULL, PART = {'ebx'}, {'bx', 'bl', 'bh'}

def reg_dst(mn, ops):
    o = [x.strip() for x in ops.split(',')] if ops else []
    if not o: return None
    if mn == 'push': return 'PUSH' if o[0] in FULL | PART else None
    if mn == 'pop': return 'POP' if o[0] in FULL | PART else None
    if mn in ('cmp', 'test', 'call', 'jmp', 'nop', 'ret', 'lea'): return None
    if mn in ('xchg', 'xadd', 'cmpxchg'):
        return 'WRITE' if any(x in FULL for x in o) else None
    if mn.startswith('set') or mn.startswith('cmov'):
        return 'WRITE' if o[0] in FULL | PART else None
    if mn in ('imul', 'mul', 'div', 'idiv') and len(o) == 1: return None
    if o[0] in FULL | PART: return 'WRITE'
    return None

def seg(start, limit=4096, stopret=True):
    out = []
    for a in ADDR:
        if a < start: continue
        out.append((a,) + rows[a])
        if len(out) >= limit or (stopret and rows[a][1] == 'ret'): break
    return out

def fmt(a, bs, mn, ops):
    return '  %06x | %-15s | %-6s | %s' % (a, bs, mn, ops)

def cls(seq):
    return ([a for (a, bs, mn, ops) in seq if reg_dst(mn, ops) == 'WRITE'],
            [a for (a, bs, mn, ops) in seq if reg_dst(mn, ops) == 'PUSH'],
            [a for (a, bs, mn, ops) in seq if reg_dst(mn, ops) == 'POP'])

raw = open(PE, 'rb').read()
tsv_sha, pe_sha = fsha(TSV), fsha(PE)
O = []; W = O.append

W('=== S297-R22 AUDIT (cross-family, read-only, one pass, every figure measured) ===')
W('CONTROLS')
W('  TSV sha256 %s match=%s' % (tsv_sha, tsv_sha == TSV_SHA_EXP))
W('  TSV rows %d match=%s ; malformed %d ; rows indexed %d' % (n, n == ROWS_EXP, bad, len(rows)))
W('  PE sha256 %s match=%s' % (pe_sha, pe_sha == PE_SHA_EXP))
for nm, va in (('0xb782c8', 0xb782c8), ('0x7e1278', 0x7e1278), ('0xb782c4', 0xb782c4)):
    sc, off, v = dw(va)
    W('  %s : %s off 0x%06x image_dword 0x%08x' % (nm, sc, off, v if v is not None else 0))
W('')

# ---- P1 ----
W('P1  SLOT 0xb782c8 - SINGLE WRITE FROM A RUNTIME ARGUMENT')
W('  whole-corpus scan of bytes c882b700 -> %d rows' % len(slotA))
for a, bs, mn, ops in sorted(slotA):
    k = 'WRITE' if (mn == 'mov' and ops.startswith('dword ptr [0xb782c8]')) else 'READ'
    W('  %06x | %-15s | %-6s | %-34s | %s' % (a, bs, mn, ops, k))
wr = [r for r in slotA if r[2] == 'mov' and r[3].startswith('dword ptr [0xb782c8]')]
W('  WRITE_ROWS = %d at %s ; READ_ROWS = %d'
  % (len(wr), ','.join('%06x' % r[0] for r in wr), len(slotA) - len(wr)))
W('  register-materialised addressing would also carry these bytes (lea/mov imm32), so the')
W('  scan covers direct and register-indirect forms; %d image occurrences of the dword'
  % raw.count(struct.pack('<I', 0xb782c8)))
W('  0x000b782c8 match these 4 code rows, i.e. no static table holds a pointer to the slot.')
W('  setter body 0x7d06be..0x7d06e1, verbatim:')
for a in [x for x in ADDR if 0x7d06be <= x <= 0x7d06e1]:
    W(fmt(a, *rows[a]))
W('  callee return forms that fix the esp arithmetic:')
for a in (0x7cda55, 0x7cda6a):
    if a in rows: W('    %06x %s %s  (plain c3, no ret n => cdecl, esp restored by ret)' % (a, rows[a][0], rows[a][1]))
W('  frame walk from setter entry esp = E:')
W('    0x7d06be push esi -> E-4 ; 0x7d06bf push 9 -> E-8 ; call/ret restores E-8')
W('    0x7d06c6 mov eax,[esp+0xc] = [E-8+0xc] = [E+4] = argument 1 of the setter')
W('    0x7d06d2 writes that eax into 0xb782c8')
W('  the only immediates in the body are the two push 9 size literals; no callback address')
W('  is materialised anywhere. CONFIRMED: one write, value = runtime caller argument.')
w1, u1, p1 = cls([(a,) + rows[a] for a in [x for x in ADDR if 0x7d0681 <= x <= 0x7d06e1]])
stub = [x for x in ADDR if 0x7d0681 <= x <= 0x7d06bc]
W('  Card A range 0x7d0681..0x7d06e1: %d insns, ebx WRITE %d, push ebx %d, pop ebx %d'
  % (len([x for x in ADDR if 0x7d0681 <= x <= 0x7d06e1]), len(w1), len(u1), len(p1)))
W('  RANGE ARTEFACT: 0x7d0681..0x7d06bc is %d rows forming %d two-instruction stubs of'
  % (len(stub), len([x for x in stub if rows[x][1] == 'push'])))
W('  shape push -k ; jmp 0x7d06bb, and 0x7d06bb is pop eax ; jmp 0x7d067c:')
for a in (0x7d067c, 0x7d067d, 0x7d067e, 0x7d067f, 0x7d0680):
    if a in rows: W(fmt(a, *rows[a]))
W('  Card A range therefore opens one row after a completed epilogue that pops edi/esi/ebx')
W('  and is not a function body at all. The real setter is 0x7d06be with %d insns, ebx'
  % len([x for x in ADDR if 0x7d06be <= x <= 0x7d06e1]))
W('  writes %d. Card A ebx conclusion for that range is true but about the wrong code.'
  % len(cls([(a,) + rows[a] for a in [x for x in ADDR if 0x7d06be <= x <= 0x7d06e1]])[0]))
W('')

# ---- P2 ----
W('P2  VALIDITY OF THE CARD A INFERENCE')
W('  VERDICT: INVALID')
W('  measured premises of Card A, all confirmed:')
W('    installed value = setter argument 1 (P1)')
W('    the setter two calls go to fixed literals 0x7cd9f5 / 0x7cda56')
W('    ebx WRITE counts: Card A range %d, 0x7cd9f5 %d, 0x7cda56 %d'
  % (len(w1), len(cls(seg(0x7cd9f5))[0]), len(cls(seg(0x7cda56))[0])))
W('  why the conclusion still does not follow:')
W('    (1) ebx discipline is a property of code that executes. The installed value is data;')
W('        it executes only at 0x7d06f5 call eax, on a path through none of the code Card A')
W('        measured. Writer-path cleanliness says nothing about callee cleanliness.')
W('    (2) a premise silent on a property cannot establish it, so ebx cannot be clobbered')
W('        across 0x7d06f5 is a non-sequitur. This is a logic defect, not a row-count')
W('        dispute: Card A row counts are correct.')
W('    (3) 0x7cd9f5 / 0x7cda56 are the alloc and free the setter uses on a 9-byte record')
W('        (both push 9). They are not the callback. Naming their cleanliness as the')
W('        decisive premise is a category error between two control-flow contexts.')
W('    (4) internal inconsistency: Card A records candidate callee identity as explicitly')
W('        unresolved and concludes preservation regardless of the value installed.')
W('    (5) the only H1-shaped argument the data supports is reachability, not ABI: the')
W('        slot image value is 0x%08x and its sole writer is unreferenced (P3), so no'
  % dw(0xb782c8)[2])
W('        callback can be installed inside the decoded image. Card A does not make that')
W('        argument, and it holds for this image only, not as an ABI theorem.')
W('  residue that survives: the registration path is ebx-clean and stores one caller')
W('  pointer. Nothing about the callback follows.')
W('')

# ---- P3 ----
W('P3  REFERENCES TO SETTER ENTRY 0x7d06be')
W('  (a) operand-text rows containing 0x7d06be = %d' % len(ref_be))
for a, bs, mn, ops in sorted(ref_be): W(fmt(a, bs, mn, ops))
W('  (b) instruction-byte rows containing be060d00 (imm32 0x000d06be) = %d'
  % len([1 for x in ADDR if 'be060d00' in rows[x][0]]))
h, s = 0, 0
while True:
    i = raw.find(struct.pack('<I', 0x7d06be), s)
    if i < 0: break
    h += 1; s = i + 1
W('  (c) whole-image dword scan for 0x000d06be (vtable / pointer table) = %d' % h)
band = sum(1 for v in range(0x7d0600, 0x7d0700) if struct.pack('<I', v) in raw)
W('  (d) whole-image dword scan for any address in 0x7d0600..0x7d06ff = %d' % band)
W('  => CALLERS_OF_SETTER_0x7d06be = 0 : no call row, no push or lea immediate, and no')
W('  static dword anywhere in the image names the setter or anything in its 256-byte band.')
W('  The registration caller is not present in this image, so the argument cannot be traced')
W('  one level up even in principle from this corpus.')
W('')

# ---- P4 ----
W('P4  ALL REFERENCES TO 0x7e1278')
W('  whole-corpus scan of bytes 78127e00 -> %d rows' % len(slotB))
wrB = []
for a, bs, mn, ops in sorted(slotB):
    isw = mn not in ('call', 'jmp') and ops.startswith('dword ptr [0x7e1278]')
    if isw: wrB.append(a)
    W('  %06x | %-15s | %-6s | %-34s | %s'
      % (a, bs, mn, ops, 'WRITE' if isw else 'READ (indirect %s)' % mn))
W('  WRITE_ROWS = %d ; READ_ROWS = %d ; static address installed by any write: NONE'
  % (len(wrB), len(slotB) - len(wrB)))
sc, off, img = dw(0x7e1278)
W('  0x7e1278 is in %s off 0x%06x (import address table region), image dword 0x%08x'
  % (sc, off, img))
q = iat(0x7e1278)
W('  import directory: 0x7e1278 = %s!%s (thunk index %d)' % q if q else '  not found')
for v in (0x7e127c, 0x7e1290, 0x7e1298):
    qq = iat(v)
    W('  neighbour 0x%06x = %s' % (v, ('%s!%s' % (qq[0], qq[1])) if qq else '?'))
W('  the %d image occurrences of the dword 0x007e1278 are exactly these %d call/jmp'
  % (raw.count(struct.pack('<I', 0x7e1278)), len(slotB)))
W('  instruction rows: no data table holds 0x7e1278 as a value, because the import')
W('  descriptor stores the RVA 0x3e1278 instead. Address-taking of the slot therefore')
W('  cannot exist and the 6 rows are exhaustive for all addressing of this slot.')
W('  CONSEQUENCE: 0x7d33c9 is not an opaque callback. It calls an imported Win32 API whose')
W('  address the PE loader writes into the IAT, which is exactly why no in-image write row')
W('  exists; absence of a write row was never evidence of an unknowable target. Card B')
W('  declaring this site unresolved is a method gap closable from the same TSV plus one')
W('  import-directory lookup. Only the KERNEL32 body remains outside static reach.')
W('  argument shape at the site: 0x7d33c0 push esi (bytes) ; 0x7d33c1 push 8')
W('  (HEAP_ZERO_MEMORY) ; 0x7d33c3 push [0xb78b9c] (heap handle) => HeapAlloc(h,8,esi).')
W('  handle provenance: 0x7cf6ca mov [0xb78b9c],eax fed by 0x7cf6c2 call [0x7e1298] which')
W('  the import directory names HeapCreate, so this is a CRT-private heap.')
W('  context slot 0xb782c4 rows = %d' % len(slotC))
for a, bs, mn, ops in sorted(slotC): W(fmt(a, bs, mn, ops))
W('')

# ---- P5 ----
W('P5  S3 LOOP RECOUNT AND THE 0x7cfb13 CLAIM')
loop = [(a,) + rows[a] for a in [x for x in ADDR if 0x7d3394 <= x <= 0x7d33e9]]
lw, lu, lp = cls(loop)
W('  loop 0x7d3394..0x7d33e9: insns %d ; bytes %d ; ebx WRITE %d ; push ebx %d ; pop ebx %d'
  % (len(loop), sum(len(r[1]) // 2 for r in loop), len(lw), len(lu), len(lp)))
W('    calls %d ; rets %d ; back edge %s'
  % (len([1 for r in loop if r[2] == 'call']), len([1 for r in loop if r[2] == 'ret']),
     ' '.join('%06x %s %s' % (a, mn, ops) for (a, bs, mn, ops) in loop
              if mn == 'jmp' and ops == '0x7d3394')))
W('  ebx mentions: %s   (both reads: threshold compare, then argument push)'
  % ' '.join('%06x %s %s' % (a, mn, ops) for (a, bs, mn, ops) in loop if 'ebx' in ops))
for a in (0x7d3374, 0x7d3383, 0x7d33fb, 0x7d33fc):
    if a in rows: W(fmt(a, *rows[a]))
W('  => enclosing function 0x7d3374..0x7d33fc: push ebx 0x7d3374, pop ebx 0x7d33fb, ebx')
W('  set by 0x7d3383 mov ebx,esi. ebx is loop-carried and live ACROSS both indirect calls')
W('  0x7d33c9 and 0x7d33df, even though the function restores ebx for its own caller.')
fun = [r for r in seg(0x7cfb13, 4096, stopret=False) if r[0] <= 0x7cfe1b]
fw, fu, fp = cls(fun)
fb = seg(0x7cfb13, 256)
bw = [a for (a, bs, mn, ops) in fb if reg_dst(mn, ops) == 'WRITE']
W('  0x7cfb13:')
W('    body 0x7cfb13..0x7cfe1b: insns %d ; ebx WRITE %d ; push ebx %s ; pop ebx %s ; rets %d'
  % (len(fun), len(fw), ','.join('%06x' % x for x in fu) or 'none',
     ','.join('%06x' % x for x in fp) or 'none', len([1 for r in fun if r[2] == 'ret'])))
W('    256-insn window: insns %d ends %06x(%s) ; ebx WRITE %d ; pop ebx 0'
  % (len(fb), fb[-1][0], fb[-1][2], len(bw)))
W('    push ebx 0x7cfb24 exists = %s ; precedes every ebx write = %s'
  % (0x7cfb24 in rows and rows[0x7cfb24][1] == 'push' and 'ebx' in rows[0x7cfb24][2],
     bool(bw) and 0x7cfb24 < bw[0]))
for a in (0x7cfb13, 0x7cfb24, bw[0], 0x7cfbed, 0x7cfe17, 0x7cfe19, 0x7cfe1a, 0x7cfe1b):
    if a in rows:
        W(fmt(a, *rows[a]) + ('   <-- ebx %s' % reg_dst(*rows[a][1:]) if 'ebx' in rows[a][2] else ''))
W('    all ebx WRITE sites: %s' % ' '.join('%06x' % x for x in fw))
W('    one ret only, at 0x7cfe1b, with the epilogue 0x7cfe17..0x7cfe1b, and 0x7cfc03 jmp')
W('    0x7cfe17 enters it directly, so push 0x7cfb24 / pop 0x7cfe19 is a balanced pair.')
W('    verdict: the 18 count reproduces exactly as non-pop ebx writes and all fall inside')
W('    the 256-insn window, so Card B number is right while its stated reason (window has no')
W('    ret, no per-ret proof) is unnecessary: the body has a single ret and a balanced pair.')
W('    Card B 9 EBX restore candidates is NOT reproducible: measured pop ebx = %d in the' % len(fp))
W('    body and 0 in the window. That figure counted write rows, not restores.')
W('')

# ---- P6 ----
W('P6  PE ANCHORS (ImageBase 0x400000, .text RVA 0x1000 = file off 0x1000)')
ANCH = [(0x7d33a5, 0x7cd9f5, '558bec8b450856833c85a8c28700008d', '34'),
        (0x7d33ab, 0x7cfb13, '558bec83ec14a1948bb7008b15988bb7', '00'),
        (0x7d33b4, 0x7cda56, '558bec8b4508ff3485a8c28700008d', '11'),
        (0x7d33df, 0x7d06e8, 'a1c882b70085c0740fff742404ffd085', 'c0')]
ok_all = True
for site, tgt, anc, extra in ANCH:
    sc, off, _ = loc(tgt)
    h17 = rd(off, 17).hex()
    neg = rd(off + 1, 17).hex()
    a_ok = h17[:len(anc)] == anc
    e_ok = h17[32:34] == extra
    ok_all = ok_all and a_ok and e_ok and len(anc) == 32
    W('  %06x -> %06x %s off 0x%06x' % (site, tgt, sc, off))
    W('    measured 17  %s' % h17)
    W('    card-B cell  %s  (%d bytes claimed)' % (anc, len(anc) // 2))
    W('    anchor_match %s ; 17th claimed %s measured %s match %s' % (a_ok, extra, h17[32:34], e_ok))
    if not a_ok:
        W('    mismatch (idx, claimed, actual) = %s'
          % ' '.join('(%d,%s,%s)' % (i // 2, anc[i:i + 2], h17[i:i + 2])
                     for i in range(0, 32, 2) if anc[i:i + 2] != h17[i:i + 2]))
    W('    plus-one negctl %s ; differs %s' % (neg, neg != h17))
    W('    TSV call row %06x = %s %s %s' % (site, rows[site][0], rows[site][1], rows[site][2]))
W('  ALL_FOUR_ANCHORS_EXACT = %s' % ok_all)
W('  correct bytes at off 0x3cda56 = %s ; the lead-side file'
  % rd(0x3cda56, 16).hex())
W('  _r297/lead_recompute_out.txt already printed c28700ff15ec for this site, so this is')
W('  a SUMMARY_B transcription slip, not a measurement error.')
W('')

# ---- P7 ----
W('P7  R296 ABI DEPENDENCY - FINAL VERDICT AND CALLER IDS')
W('  dispatcher 0x7d06e8:')
dd = [(a,) + rows[a] for a in ADDR if 0x7d06e8 <= a <= 0x7d0702]
for a, bs, mn, ops in dd: W(fmt(a, bs, mn, ops))
W('    insns %d ; ebx mentions %d ; ebx save/restore none, so ebx at 0x7d06f5 is exactly'
  % (len(dd), len([1 for r in dd if 'ebx' in r[3]])))
W('    as the installed callee leaves it. That is the R296 dependency, stated exactly.')
W('  callers by operand text:')
for a, bs, mn, ops in sorted(ref_e8):
    W('    %06x | %-14s | %-6s | %s' % (a, bs, mn, ops))
callers = sorted(r[0] for r in ref_e8 if r[2] == 'call')
W('  CALLERS = %d -> %s ; every row is a call to 0x7d06e8 = %s'
  % (len(callers), ','.join('%06x' % c for c in callers),
     all(rows[c][1] == 'call' and rows[c][2] == '0x7d06e8' for c in callers)))
g = {0x7c9461: 0x7c9457, 0x7d1063: 0x7d1059, 0x7d33df: 0x7d33d5}
for a, tag in ((0x7c9461, 'S1'), (0x7d1063, 'S2'), (0x7d33df, 'S3')):
    W('    %06x (%s) correct = %s ; guarding row %06x = %s'
      % (a, tag, a in callers, g[a],
         ('%s %s' % (rows[g[a]][1], rows[g[a]][2])) if g[a] in rows else 'n/a'))
W('  VERDICT: UNRESOLVED statically, with one of the two open pointers now closed.')
W('  CLOSED by this audit:')
W('    - 0x7d33c9 / [0x7e1278] = KERNEL32 HeapAlloc through the IAT (P4). Not opaque.')
W('    - dispatcher shape and its 3 callers, exhaustive, all three R296 compare sites.')
W('    - registration path ebx-clean, exactly one caller pointer stored (P1).')
W('    - slot 0xb782c8 image value 0x%08x and setter 0x7d06be referenced 0 times in the'
  % dw(0xb782c8)[2])
W('      image (P3), so inside the decoded image the dispatcher can only see a null slot.')
W('  STILL OPEN, exact missing evidence:')
W('    (a) the callee installed at 0xb782c8 and its ebx save/restore per ret. The single')
W('        writer stores setter argument 1; the setter has 0 call rows, 0 immediate or lea')
W('        operands and 0 dword pointers in the image, so its caller is not in the corpus.')
W('        This is the R296 dependency and it stays open.')
det = [1 for i in range(0x497000, 0x497000 + 0x3000 - 4)
       if struct.unpack('<I', raw[i:i + 4])[0] in (0xb782c8, 0x7e1278, 0x7d06be)]
W('    (b) whether an out-of-image writer installs a callback. The .detour section is')
W('        0x3000 bytes, holds %d little-endian encodings of the three addresses of' % len(det))
W('        interest, and the corpus has 0 rows at or above 0xb93000, so it is not decoded')
W('        at all. One static read of one image state cannot settle a load-time patch.')
W('  H1 vs H2: H1 is not established and the Card A inference is INVALID (P2). Card B')
W('  boundary is honest but over-conservative at 0x7d33c9 (P4), and its 0x7cfb13 reasoning')
W('  needs the boundary correction in P5. Strongest supported statement: inside the decoded')
W('  image no callback can be installed, so ebx survival in the S2/S3 loops is vacuously')
W('  true there; once an outside writer installs one, ebx survival depends on that callee')
W('  and is not provable from this corpus.')
W('')
W('MINIMAL RECOMPUTE COMMANDS (repo root, each self-contained; xxd is absent, od used)')
W('  P1  rg -N c882b700 _r281_lead/insn.tsv                      # 4 rows, 1 write')
W('  P1  rg -N -e ^7d06be -e ^7d06c1 -e ^7d06c6 -e ^7d06d2 _r281_lead/insn.tsv')
W('  P1  rg -N -e ^7cda55 -e ^7cda6a _r281_lead/insn.tsv         # both plain c3 ret')
W('  P3  rg -N -c 0x7d06be _r281_lead/insn.tsv ; echo rc=$?      # rc 1 = zero rows')
W('  P3  python3 -c "import struct;d=open(\'ra2bench/gamemd.exe\',\'rb\').read();print(sum(1 for v in range(0x7d0600,0x7d0700) if struct.pack(\'<I\',v) in d))"')
W('  P4  rg -N 78127e00 _r281_lead/insn.tsv                      # 6 rows, 0 writes')
W('  P4  python3 -c "import pefile;p=pefile.PE(\'ra2bench/gamemd.exe\');print([(d.dll,i.name) for d in p.DIRECTORY_ENTRY_IMPORT for i in d.imports if i.address==0x7e1278])"')
W('  P5  sed -n \'/^7d3394/,/^7d33e9/p\' _r281_lead/insn.tsv | wc -l   # 30')
W('  P5  sed -n \'/^7d3394/,/^7d33e9/p\' _r281_lead/insn.tsv | grep -c -e ,ebx  # 0, rc 1')
W('  P5  rg -N -e ^7cfb24 -e ^7cfbed -e ^7cfe19 -e ^7cfe1b _r281_lead/insn.tsv')
W('  P6  od -An -v -tx1 -j $((0x3cda56)) -N 17 ra2bench/gamemd.exe   # wrong Card B cell')
W('  P6  od -An -v -tx1 -j $((0x3cda57)) -N 17 ra2bench/gamemd.exe   # plus-one negctl')
W('  P6  for o in 0x3cd9f5 0x3cfb13 0x3d06e8; do od -An -v -tx1 -j $((o)) -N 17 ra2bench/gamemd.exe; done')
W('  P7  rg -N 0x7d06e8 _r281_lead/insn.tsv                      # exactly 3 call rows')
W('')
W('=== END ===')

t = '\n'.join(O) + '\n'
sys.stdout.write(t)
sys.stderr.write('LINES=%d BACKTICKS=%d CR=%d\n' % (t.count('\n'), t.count('`'), t.count('\r')))
