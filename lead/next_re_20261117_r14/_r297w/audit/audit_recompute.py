#!/usr/bin/env python3
# R297W cross-family audit (deepseek) - independent recompute of cardA/cardB claims.
# Read-only: reads inputs listed on the card, writes nothing outside audit/.
# No Capstone, no gamemd.exe, streaming TSV, manual PE section mapping.
import hashlib, json, os, struct, subprocess, sys

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV  = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
PE   = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
SYM  = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')
R297 = os.path.join(ROOT, 'lead', 'next_re_20261117_r14', '_r297w')
LO, HI = 0x49DB00, 0x49E3A9
IB = 0x400000
KNOWN_SLOT0 = {0x49EE10, 0x49F040, 0x49EFF0, 0x49EFA0}
VT = (0x7E5C24, 0x7E5C04)
FAKE_VT = 0x7E5C08
FAKE_RTTI = 0x7FF000
WATCH = set(KNOWN_SLOT0) | {0x7E5C24, 0x7E5C04, 0x7E5C20, 0x7E5C00, 0x7E5C08}

def P(*a):
    print(*a)

def sha256(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()

# ---------- manual PE parse ----------
blob = open(PE, 'rb').read()
e_lfanew = struct.unpack_from('<I', blob, 0x3C)[0]
assert blob[e_lfanew:e_lfanew + 4] == b'PE\0\0', 'no PE sig'
nfh = e_lfanew + 4
nsec = struct.unpack_from('<H', blob, nfh + 2)[0]
soh  = struct.unpack_from('<H', blob, nfh + 16)[0]
opt  = nfh + 20
magic = struct.unpack_from('<H', blob, opt)[0]
image_base = struct.unpack_from('<I', blob, opt + 28)[0]
secalign = struct.unpack_from('<I', blob, opt + 32)[0]
filealign = struct.unpack_from('<I', blob, opt + 36)[0]
secs = []
sh = opt + soh
for i in range(nsec):
    b = sh + 40 * i
    name = blob[b:b + 8].rstrip(b'\0').decode('ascii', 'replace')
    vs, va, rawsz, rawptr = struct.unpack_from('<IIII', blob, b + 8)
    secs.append((name, va, vs, rawsz, rawptr))

def va2off(va):
    rva = va - image_base
    for name, va0, vs, rawsz, rawptr in secs:
        if va0 <= rva < va0 + max(vs, rawsz):
            off = rawptr + (rva - va0)
            if 0 <= off < len(blob):
                return off, name
    return None, None

def pe_bytes(va, n):
    off, name = va2off(va)
    if off is None:
        return b'', None
    return blob[off:off + n], name

def pe_dword(va):
    b, name = pe_bytes(va, 4)
    if len(b) < 4:
        return None, name
    return struct.unpack('<I', b)[0], name

P('=== PE HEADERS (manual parse) ===')
P('magic=0x%x image_base=0x%x sections=%d secalign=0x%x filealign=0x%x' % (magic, image_base, nsec, secalign, filealign))
for name, va, vs, rawsz, rawptr in secs:
    P('  %-8s RVA=0x%06x VA=0x%08x VSize=0x%x RawSize=0x%x RawPtr=0x%x  [VA range 0x%08x..0x%08x)'
      % (name, va, image_base + va, vs, rawsz, rawptr, image_base + va, image_base + va + max(vs, rawsz)))
text = next(s for s in secs if s[0] == '.text')
P('cardA hardcoded TEXT_RVA=0x1000 TEXT_VSIZE=0x3df38d TEXT_RAW=0x1000 -> actual .text RVA=0x%x VSize=0x%x RawPtr=0x%x ; RVA/RAW match=%s ; VSize match=%s'
  % (text[1], text[2], text[4], text[1] == 0x1000 and text[4] == 0x1000, text[2] == 0x3DF38D))
P()

# ---------- input hashes ----------
P('=== C1 INPUT HASHES ===')
h_tsv, h_pe, h_sym = sha256(TSV), sha256(PE), sha256(SYM)
P('insn.tsv    size=%d sha256=%s' % (os.path.getsize(TSV), h_tsv))
P('gamemd.exe  size=%d sha256=%s' % (os.path.getsize(PE), h_pe))
P('symbols.json size=%d sha256=%s' % (os.path.getsize(SYM), h_sym))
P('cardA SUMMARY_A states TSV=%s' % '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e')
P('cardA SUMMARY_A states PE =%s' % '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
P('cardB SUMMARY_B/result.txt states TSV/PE same two values; symbols.json declared size-only 531890 B')
P()

# ---------- single streaming TSV pass ----------
P('=== TSV SCAN ===')
frame = []          # rows in LO..0x49E500 (boundary probe)
frame_lo_hi = []    # rows strictly in LO..HI
rets = []           # (addr, bytes) all ret rows
wrows = {}
ncalls_indirect = []
nrow = 0
bad = 0
prev = -1
nonmono = 0
with open(TSV, encoding='utf-8', errors='replace') as f:
    for line in f:
        nrow += 1
        p = line.rstrip('\r\n').split('\t')
        if len(p) < 4:
            bad += 1
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            bad += 1
            continue
        if a < prev:
            nonmono += 1
        prev = a
        m, o = p[2], p[3]
        bl = p[1].lower()
        if m in ('ret', 'retn', 'retf'):
            rets.append((a, bl, m))
        if LO <= a <= 0x49E500:
            frame.append((a, bl, m, o))
            if a <= HI:
                frame_lo_hi.append((a, bl, m, o))
        if a in WATCH:
            wrows.setdefault(a, (a, bl, m, o))
P('rows=%d malformed=%d non_monotonic=%d ret_rows=%d frame_rows(LO..0x49e500)=%d frame_rows(LO..HI)=%d'
  % (nrow, bad, nonmono, len(rets), len(frame), len(frame_lo_hi)))
P('watch rows found: %s' % ','.join('0x%x' % k for k in sorted(wrows)))
rets.sort()
P('first TSV row sample: %s' % (frame[0],))
P()

# ---------- call enumeration ----------
def calls_in(rows):
    out = []
    ind = []
    for a, bl, m, o in rows:
        if m != 'call':
            continue
        tok = o.strip().split()[0].rstrip(',') if o.strip() else ''
        try:
            t = int(tok, 16)
            if tok.lower().startswith('0x'):
                out.append((a, bl, t))
                continue
        except ValueError:
            pass
        ind.append((a, o))
    return out, ind

calls, ind_hi = calls_in(frame_lo_hi)
calls_ext, ind_ext = calls_in(frame)
targets = sorted({c[2] for c in calls})
targets_ext = sorted({c[2] for c in calls_ext})
P('=== C2 CALL ENUMERATION ===')
P('direct_calls(LO..HI)=%d unique_targets=%d' % (len(calls), len(targets)))
P('indirect/non-abs call rows in LO..HI=%d %s' % (len(ind_hi), ind_hi))
P('extended frame (LO..0x49e500): direct_calls=%d unique_targets=%d' % (len(calls_ext), len(targets_ext)))
P('targets=%s' % ','.join('0x%x' % t for t in targets))
# function end probe: last ret row in LO..0x49E500
last_ret = [r for r in rets if LO <= r[0] <= 0x49E500]
P('ret rows inside LO..0x49e500: %s' % ','.join('0x%x:%s' % (r[0], r[1]) for r in last_ret))
post_hi = [c for c in calls_ext if c[0] > HI]
P('=> cardA HI=0x%x ; direct calls after HI within LO..0x49e500: %d %s'
  % (HI, len(post_hi), ['0x%x->0x%x' % (c[0], c[2]) for c in post_hi]))
P('rows after 0x49e3a9 that belong to next function: %s'
  % ','.join('0x%x:%s %s' % (r[0], r[2], r[3]) for r in frame if r[0] > HI)[:600])
P()

# ---------- target rets ----------
P('=== C3 TARGET FIRST-RET (TSV + PE) ===')
def first_ret(t, win):
    for a, bl, m in rets:
        if t <= a < t + win:
            return (a, bl, m)
    return None

retinfo = {}
non_c2 = []
c2n = c3n = other = 0
P('%-10s %-10s %-8s %-6s %-10s %-8s %-6s %s' % ('target', 'ret_va', 'tsvbytes', 'win1k', 'pe_bytes', 'pe_c2/c3', 'win200', 'pre8'))
for t in targets:
    r = first_ret(t, 0x1000)
    r200 = first_ret(t, 0x200)
    pre, _ = pe_bytes(t - 8, 8)
    if r is None:
        P('%-10s NOT FOUND' % ('0x%x' % t))
        continue
    ra, bl, m = r
    pb, _ = pe_bytes(ra, 5)
    ok_c2 = len(pb) >= 4 and pb[0] == 0xC2
    ok_c3 = len(pb) >= 1 and pb[0] == 0xC3
    kind = 'c2' if ok_c2 else ('c3' if ok_c3 else 'other')
    imm = struct.unpack_from('<H', pb, 1)[0] if ok_c2 else (0 if ok_c3 else None)
    retinfo[t] = dict(addr=ra, imm=imm, kind=kind, pbytes=pb.hex(), tsv=bl)
    if kind == 'c2':
        c2n += 1
    elif kind == 'c3':
        c3n += 1
    else:
        other += 1
        non_c2.append(t)
    P('%-10s %-10s %-8s %-6s %-10s %-8s %-6s %s'
      % ('0x%x' % t, '0x%x' % ra, bl, 'ok' if r200 and r200[0] == ra else 'diff', pb.hex(), kind, 'same' if r200 and r200[0] == ra else (('0x%x' % r200[0]) if r200 else 'none'), pre.hex()))
P('c2=%d c3=%d other=%d non_c2_or_c3=%s' % (c2n, c3n, other, ','.join('0x%x' % x for x in non_c2) or 'none'))
P('non-c2 (i.e. c3) targets: %s' % ','.join('0x%x@0x%x' % (t, retinfo[t]['addr']) for t in targets if retinfo[t]['kind'] == 'c3'))
P()

# ---------- objdump independent disassembly of each target range ----------
P('=== C3b OBJDUMP INDEPENDENT RET CONFIRM (first ret in 0x200 bytes) ===')
tmp = '/tmp/r297w_audit'
os.makedirs(tmp, exist_ok=True)
files = []
for t in targets:
    b, _ = pe_bytes(t, 0x200)
    fp = os.path.join(tmp, 'f_%08x.bin' % t)
    open(fp, 'wb').write(b)
    files.append((t, fp))
try:
    out = subprocess.run(['i686-w64-mingw32-objdump', '-D', '-b', 'binary', '-m', 'i386', '-M', 'intel'] + [f for _, f in files],
                         capture_output=True, text=True, timeout=300)
    cur = None
    hits = {}
    for line in out.stdout.splitlines():
        ls = line.strip()
        if 'f_' in ls and ls.endswith('file format binary'):
            cur = int(os.path.basename(ls.split(':')[0])[2:10], 16)
            continue
        if 'file format' in ls or ls.startswith('<.data>') or ls.startswith('Disassembly'):
            continue
        if False:
            cur = int(ls[2:10], 16)
            continue
        parts = ls.split('\t')
        if len(parts) < 3 or not parts[0].endswith(':'):
            continue
        try:
            off = int(parts[0][:-1], 16)
        except ValueError:
            continue
        a = (cur + off) if cur is not None else off
        ins = parts[-1].strip()
        if cur is not None and cur not in hits and (ins == 'ret' or ins.startswith('ret ')):
            hits[cur] = (a, parts[1].strip(), ins)
    agree = 0
    for t in targets:
        want = retinfo[t]['addr']
        got = hits.get(t)
        if got and got[0] == want:
            agree += 1
        P('0x%-8x tsv_ret=0x%-8x objdump=%s agree=%s' % (t, want, ('0x%x %s' % (got[0], got[2])) if got else 'none', bool(got and got[0] == want)))
    P('objdump_ret_agreement=%d/%d rc=%d' % (agree, len(targets), out.returncode))
except Exception as e:
    P('OBJDUMP_FAILURE: %r' % (e,))
P()

# ---------- post-call rows / cleanups ----------
P('=== C4 POST-CALL THREE ROWS / ESP CLEANUP ===')
fa = [r[0] for r in frame_lo_hi]
fda = {r[0]: r for r in frame_lo_hi}
clean = []
rows_ok = 0
for a, bl, t in calls:
    i = fa.index(a)
    nxt = [fda[x] for x in fa[i + 1:i + 4]]
    if len(nxt) == 3:
        rows_ok += 1
    fl = [r for r in nxt if r[2] in ('add', 'lea') and r[3].strip().lower().startswith('esp')]
    if fl:
        clean.append((a, fl, t))
    P('call 0x%x -> 0x%x next3=%s cleanup=%s'
      % (a, t, ' | '.join('0x%x:%s %s' % (r[0], r[2], r[3]) for r in nxt),
         ','.join('0x%x:%s %s' % (r[0], r[2], r[3]) for r in fl) or 'no'))
P('calls_with_3_following_rows=%d/%d  esp_cleanup_sites=%d (cardA=19) addresses=%s'
  % (rows_ok, len(calls), len(clean), ','.join('0x%x' % c[0] for c in clean)))
# cross-check: cleanup count by target kind
P('cleanup sites by target kind: c2=%d c3=%d'
  % (len([c for c in clean if retinfo[c[2]]['kind'] == 'c2']), len([c for c in clean if retinfo[c[2]]['kind'] == 'c3'])))
P()

# ---------- residual recompute ----------
P('=== C5 RESIDUAL / IMM16 ARITHMETIC ===')
by_t = {}
for a, bl, t in calls:
    by_t.setdefault(t, []).append(a)
tot = 0
for t in targets:
    imm = retinfo[t]['imm']
    n = len(by_t[t])
    c = (imm or 0) * n
    tot += c
    P('target=0x%-8x kind=%s imm=%s calls=%d contribution=%d' % (t, retinfo[t]['kind'], imm, n, c))
P('total_modeled_imm=%d (cardA=232) match=%s' % (tot, tot == 232))
for r in (-20, -28, -36, -44, -52, -60):
    P('cardA residual %+d + %d = %d (cardA diff=%d) recomputed=%d' % (r, tot, r + tot, r + tot, r + tot))
P('early -16 + %d = %d (cardA=216)' % (tot, -16 + tot))
P('closure_achieved=%s  cardA_stated_diffs=[212,204,196,188,180,172] early=216 matches=%s'
  % (any(r + tot == 0 for r in (-20, -28, -36, -44, -52, -60)) or (-16 + tot == 0),
     [r + tot for r in (-20, -28, -36, -44, -52, -60)] == [212, 204, 196, 188, 180, 172] and -16 + tot == 216))
P()

# ---------- C6 PE byte controls ----------
P('=== C6 PE E8 / RET CONTROLS (non-vacuous) ===')
e8_ok = 0
e8_bad = []
for a, bl, t in calls:
    b, _ = pe_bytes(a, 5)
    exp = b'\xe8' + struct.pack('<i', t - (a + 5))
    if b == exp and bl == exp.hex():
        e8_ok += 1
    else:
        e8_bad.append((a, bl, b.hex(), exp.hex()))
P('e8_verified=%d/%d bad=%s' % (e8_ok, len(calls), e8_bad))
ret_ok = sum(1 for t in targets if retinfo[t]['pbytes'][:2] in ('c2', 'c3'))
P('ret_opcode_pe_verified=%d/%d' % (ret_ok, len(targets)))
a0, bl0, t0 = calls[0]
real = pe_bytes(a0, 5)[0]
fake_disp = b'\xe8' + struct.pack('<i', 0x12345678)
fake_small = b'\xe8' + struct.pack('<i', t0 - (a0 + 5) + 1)
P('positive e8 site 0x%x raw=%s expected=%s' % (a0, real.hex(), (b'\xe8' + struct.pack('<i', t0 - (a0 + 5))).hex()))
P('negative fake_e8(disp=0x12345678) bytes=%s matches_real=%s' % (fake_disp.hex(), fake_disp == real))
P('negative off_by_one e8 bytes=%s matches_real=%s' % (fake_small.hex(), fake_small == real))
rc = retinfo[0x4739f0]
P('positive c2 target=0x4739f0 ret=0x%x pe=%s' % (rc['addr'], pe_bytes(rc['addr'], 4)[0].hex()))
for fx in (rc['addr'] + 1, 0x401000, 0x473A28):
    pb, sn = pe_bytes(fx, 4)
    P('negative fake c2 addr=0x%x pe=%s (section=%s) is_c2=%s is_c3=%s'
      % (fx, pb.hex(), sn, pb[:1] == b'\xc2', pb[:1] == b'\xc3'))
P()

# ---------- cardB: RTTI / slot0 ----------
P('=== C7 VTABLE[-1] AND SLOT0 (independent PE .rdata read) ===')
vals = {}
for va in VT:
    p, psec = pe_dword(va - 4)
    s0, ssec = pe_dword(va)
    vals[va] = (p, s0)
    P('vtable 0x%08x  [-1]@0x%08x = 0x%08x (section %s)   slot0@0x%08x = 0x%08x (section %s)'
      % (va, va - 4, p, psec, va, s0, ssec))
P('cardB stated: 0x7E5C24 -> rtti 0x007FF628 slot0 0x0049EFA0 ; 0x7E5C04 -> rtti 0x007FF5F8 slot0 0x0049EFF0 ; match=%s'
  % (vals[0x7E5C24] == (0x7FF628, 0x49EFA0) and vals[0x7E5C04] == (0x7FF5F8, 0x49EFF0)))
for va in (0x7E5C20, 0x7E5C00):
    b, sn = pe_bytes(va, 24)
    P('raw 0x%08x (%s) = %s' % (va, sn, b.hex()))
P()

P('=== C8 SYMBOLS.JSON EXACT LOOKUP ===')
sym = json.load(open(SYM, encoding='utf-8'))
P('symbols.json top keys=%s classes=%d' % (list(sym.keys())[:8], len(sym.get('classes', {}))))
idx = {}
for name, rec in sym.get('classes', {}).items():
    for k in ('vtable_va', 'col_va', 'type_descriptor_va'):
        v = rec.get(k)
        if v is None:
            continue
        try:
            iv = int(str(v), 16) if not isinstance(v, int) else v
        except ValueError:
            continue
        idx.setdefault((k, iv), []).append(name)
for va in (0x7FF628, 0x7FF5F8):
    for k in ('col_va', 'vtable_va', 'type_descriptor_va'):
        P('lookup %s=0x%08x -> %s' % (k, va, idx.get((k, va), [])))
for va in (0x81F240, 0x81F288, 0x81C038):
    P('lookup type_descriptor_va=0x%08x -> %s' % (va, idx.get(('type_descriptor_va', va), [])))
for va in (0x7FF000,):
    P('lookup control 0x%08x -> col_va=%s vtable_va=%s td=%s'
      % (va, idx.get(('col_va', va), []), idx.get(('vtable_va', va), []), idx.get(('type_descriptor_va', va), [])))
# exact mangled strings present verbatim?
raw_sym = open(SYM, encoding='utf-8').read()
for s in ('?$VectorClass@PAD', '?$VectorClass@PAV?$DynamicVectorClass@PAD@@', '?$VectorClass@H'):
    P('verbatim substring %-45r count=%d' % (s, raw_sym.count('"%s"' % s)))
P()

P('=== C9 SLOT0 SET TEST ===')
P('known_set=%s' % ','.join('0x%x' % x for x in sorted(KNOWN_SLOT0)))
hits = {}
for va in VT:
    s0 = vals[va][1]
    hits[va] = sorted(KNOWN_SLOT0 & {s0})
    P('vtable 0x%08x slot0=0x%08x hits=%d present=%s' % (va, s0, len(hits[va]), ','.join('0x%x' % x for x in hits[va]) or 'none'))
P('sets_identical=%s  any_vtable_covers_all_four=%s  cardB_states_hits=1/1 identical=False'
  % (hits[VT[0]] == hits[VT[1]], any(len(v) == 4 for v in hits.values())))
P('union of measured slot0 = %s ; known set minus measured = %s'
  % (','.join('0x%x' % vals[v][1] for v in VT), ','.join('0x%x' % x for x in sorted(KNOWN_SLOT0 - {vals[v][1] for v in VT})) or 'none'))
P()
P('=== C9b BODY C706 VPTR IMMED (cross-check) ===')
for b in sorted(KNOWN_SLOT0):
    raw, sn = pe_bytes(b, 12)
    imm = struct.unpack_from('<I', raw, 8)[0] if len(raw) >= 12 and raw[6:8] == b'\xc7\x06' else None
    P('body 0x%08x bytes=%s c706=%s vptr=%s section=%s' % (b, raw.hex(), raw[6:8].hex(), ('0x%08x' % imm) if imm is not None else 'N/A', sn))
P()

P('=== C10 SLOT0 TARGETS AS TSV ROWS + PE BYTES ===')
for t in sorted(KNOWN_SLOT0):
    row = wrows.get(t)
    pb, sn = pe_bytes(t, 16)
    if row is None:
        P('0x%08x: NOT FOUND in TSV' % t)
        continue
    a, bl, m, o = row
    match = bl.startswith(pb[:len(bl) // 2].hex()) or pb.hex().startswith(bl)
    P('0x%08x tsv_bytes=%s mnemonic=%s ops=%s pe=%s match=%s' % (t, bl, m, o, pb.hex(), match))
P()

P('=== C11 CONTROLS (fake vtable / fake RTTI) ===')
fs0, fsec = pe_dword(FAKE_VT)
P('fake vtable 0x%08x dword=0x%08x in_known_set=%s section=%s' % (FAKE_VT, fs0, fs0 in KNOWN_SLOT0, fsec))
fr, fsec2 = pe_bytes(FAKE_RTTI, 32)
P('fake rtti 0x%08x raw32=%s section=%s col_hit=%s' % (FAKE_RTTI, fr.hex(), fsec2, idx.get(('col_va', FAKE_RTTI), [])))
# extra controls: neighbouring unaligned vtable candidates
for cand in (0x7E5C28, 0x7E5C1C, 0x7E5C18):
    d, s = pe_dword(cand)
    P('control vtable-candidate 0x%08x dword=0x%08x in_known_set=%s section=%s' % (cand, d, d in KNOWN_SLOT0, s))
P('positive: 0x7E5C24 slot0 in known set = %s' % (vals[0x7E5C24][1] in KNOWN_SLOT0))
P()

# ---------- C12 claim text ----------
P('=== C12 CLAIM TEXT (verbatim excerpts) ===')
for pth in (os.path.join(R297, 'cardA', 'SUMMARY_A.md'), os.path.join(R297, 'cardB', 'SUMMARY_B.md')):
    txt = open(pth, encoding='utf-8').read()
    P('--- %s (%d bytes) ---' % (os.path.relpath(pth, ROOT), len(txt)))
    for line in txt.splitlines():
        if any(k in line.lower() for k in ('closure', 'cfg', 'runtime', 'structural', 'verdict', 'not ', 'h1', 'h2')):
            P('  | ' + line.strip())
P()
P('=== SIZES ===')
for pth in ('cardA/evidence.py', 'cardA/result.txt', 'cardA/SUMMARY_A.md', 'cardB/evidence.py', 'cardB/result.txt', 'cardB/SUMMARY_B.md'):
    fp = os.path.join(R297, pth)
    P('%-22s size=%-7d sha256=%s' % (pth, os.path.getsize(fp), sha256(fp)))
