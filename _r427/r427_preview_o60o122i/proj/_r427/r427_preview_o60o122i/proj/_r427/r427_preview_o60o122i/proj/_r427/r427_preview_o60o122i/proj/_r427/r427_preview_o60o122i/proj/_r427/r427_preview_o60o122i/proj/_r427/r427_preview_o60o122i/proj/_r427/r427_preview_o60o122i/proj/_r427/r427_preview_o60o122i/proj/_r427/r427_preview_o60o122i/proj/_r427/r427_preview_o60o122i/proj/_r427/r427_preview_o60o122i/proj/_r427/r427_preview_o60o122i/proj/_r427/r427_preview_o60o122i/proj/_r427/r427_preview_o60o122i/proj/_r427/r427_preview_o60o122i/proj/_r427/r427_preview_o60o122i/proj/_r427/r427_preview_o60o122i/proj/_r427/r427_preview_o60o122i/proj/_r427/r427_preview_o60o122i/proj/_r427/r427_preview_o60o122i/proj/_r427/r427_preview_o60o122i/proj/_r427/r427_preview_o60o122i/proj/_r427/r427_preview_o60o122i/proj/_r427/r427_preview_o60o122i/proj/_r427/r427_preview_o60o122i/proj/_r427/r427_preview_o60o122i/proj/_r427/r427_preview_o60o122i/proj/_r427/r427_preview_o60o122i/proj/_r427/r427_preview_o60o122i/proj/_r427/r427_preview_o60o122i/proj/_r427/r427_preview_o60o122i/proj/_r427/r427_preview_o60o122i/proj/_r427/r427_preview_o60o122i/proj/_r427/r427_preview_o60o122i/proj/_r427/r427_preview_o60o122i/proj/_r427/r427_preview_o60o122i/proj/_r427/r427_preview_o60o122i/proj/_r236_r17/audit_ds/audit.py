#!/usr/bin/env python3
"""R236 cross-family read-only audit (deepseek, family=deepseek role=audit).
Recomputes A1-A7 and controls R1-R3 against gamemd.exe.
READ-ONLY: reads gamemd.exe + out/reverse/symbols.json; writes only audit.out here.
No detail=True bulk disasm; single-instruction point reads only (lib.insn_at).
Reuses _r232_r17/lib.py.
"""
import sys, os, json, hashlib, struct, collections
BASE = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, BASE + '/_r232_r17')
import lib
from lib import (SECS, FSIZE, sec_of, off_of, bytes_at, dword, cstr, insn_at,
                 TEXT_VA0, TEXT_VA1)
OUT = []
def P(s=''):
    OUT.append(s); print(s)

RD = [s for s in SECS if s[0] == '.rdata'][0]
DA = [s for s in SECS if s[0] == '.data'][0]

def walk(sec):
    n, sva, vs, raw, rs, base = sec
    for o in range(0, rs - 3, 4):
        yield base + o

def in_sd(va):
    return va is not None and sec_of(va) in ('.rdata', '.data')

P('=== R236 AUDIT-DS : independent recompute of 1214 COL / 260 unreg vt / 88 mismatch ===')
P('bin   ra2bench/gamemd.exe  sha256=' + hashlib.sha256(open(BASE+'/ra2bench/gamemd.exe','rb').read()).hexdigest())
P('sym   out/reverse/symbols.json sha256=' + hashlib.sha256(open(BASE+'/out/reverse/symbols.json','rb').read()).hexdigest())
for s in SECS:
    P('  SEC %-8s base=0x%08x vsize=%-9d rsize=%-8d' % (s[0], s[5], s[2], s[4]))
P('  scan span .rdata 0x%08x..0x%08x   .data 0x%08x..0x%08x  (4B step)'
  % (RD[5], RD[5]+RD[4], DA[5], DA[5]+DA[4]))
P('  FSIZE=%d ; .data vsize end 0x%08x > file end 0x%08x => .data tail is VIRTUAL-ONLY'
  % (FSIZE, DA[5]+DA[2], DA[5]+DA[4]))
P('')

# ---------------- COL predicate ----------------
def col_at(p, name_prefix, name_off=8, check_chd=True):
    if dword(p) != 0:                       return None
    td = dword(p + 0xc)
    if not in_sd(td):                        return None
    if not bytes_at(td + name_off, len(name_prefix)).startswith(name_prefix):
        return None
    chd = dword(p + 0x10)
    if check_chd:
        if not in_sd(chd):                   return None
        n = dword(chd + 8)
        if n is None or not (1 <= n <= 64):  return None
        if dword(chd + 0xc) in (None, 0):    return None
    return (td, chd)

def scan_cols(prefix, name_off=8, check_chd=True):
    out = []
    for sec in (RD, DA):
        for p in walk(sec):
            r = col_at(p, prefix, name_off, check_chd)
            if r: out.append((p, r[0], r[1]))
    return sorted(out)

# ---------------- A1 ----------------
P('--- A1 : COL count under the card predicate ---')
for lab, pfx in (('literal bytes(td+8) startswith b"?A"', b'?A'),
                 ('MSVC-correct startswith b".?A"',        b'.?A')):
    r = scan_cols(pfx)
    P('  %-42s -> %d COLs' % (lab, len(r)))
A1 = scan_cols(b'.?A')
cols = [c[0] for c in A1]; colset = set(cols)
P('  ADOPTED (b".?A"): n=%d distinct_p=%d distinct_td=%d distinct_chd=%d'
  % (len(A1), len(colset), len(set(c[1] for c in A1)), len(set(c[2] for c in A1))))
P('  section mix: COL=%s TD=%s CHD=%s'
  % (dict(collections.Counter(sec_of(c) for c in cols)),
     dict(collections.Counter(sec_of(c[1]) for c in A1)),
     dict(collections.Counter(sec_of(c[2]) for c in A1))))
nv = collections.Counter(dword(c[2]+8) for c in A1)
P('  chd.vfunc-count hist: %s' % dict(sorted(nv.items())))
P('  CONTROL: drop the chd clause -> %d COLs (chd clause removes %d)'
  % (len(scan_cols(b'.?A', 8, False)), len(scan_cols(b'.?A', 8, False)) - len(A1)))
P('  CONTROL: b".?AV" (require class not struct) -> %d' % len(scan_cols(b'.?AV')))
A1_OK = (len(A1) == 1214)
P('A1  %s  [claim 1214, mine %d ; literal "?A" reading yields 0 => predicate text is imprecise]'
  % ('PASS' if A1_OK else 'FAIL', len(A1)))
P('')

# ---------------- A2 ----------------
gaps = [cols[i+1]-cols[i] for i in range(len(cols)-1)]
viol = [(cols[i], cols[i+1]) for i in range(len(cols)-1) if gaps[i] < 0x18]
P('--- A2 : mutual non-overlap ---')
P('  pairs=%d min_gap=0x%x max_gap=0x%x  violations(<0x18)=%d' % (len(gaps), min(gaps), max(gaps), len(viol)))
P('  gap hist: %s' % dict(sorted(collections.Counter(gaps).items())))
P('  viol samples: %s' % [('0x%x'%a, '0x%x'%b) for a, b in viol[:8]])
A2_OK = not viol
P('A2  %s' % ('PASS' if A2_OK else 'FAIL'))
P('')

# ---------------- A3 ----------------
def scan_vts(require_text=True):
    out = []
    for sec in (RD, DA):
        for vt in walk(sec):
            if dword(vt - 4) not in colset:  continue
            t0 = dword(vt)
            if t0 is None:                  continue
            if require_text and not (TEXT_VA0 <= t0 < TEXT_VA1): continue
            out.append(vt)
    return sorted(out)
A3v = scan_vts(True); vtset = set(A3v)
own = collections.Counter(dword(v-4) for v in A3v)
dup = {k: c for k, c in own.items() if c > 1}
nocol = colset - set(own)
P('--- A3 : vt with dword(vt-4) in COL and slot0 in .text ---')
P('  vt=%d distinct=%d  COLs owning exactly 1 vt=%d  COLs owning >1 vt=%d  COLs owning 0 vt=%d'
  % (len(A3v), len(vtset), len(own)-len(dup), len(dup), len(nocol)))
P('  bijection COL<->vt : %s   (dups=%s, orphans=%s)'
  % (set(own) == colset and not dup, dict(list(dup.items())[:5]), ['0x%x'%x for x in sorted(nocol)[:5]]))
P('  vt section mix: %s' % dict(collections.Counter(sec_of(v) for v in A3v)))
A3_OK = (len(A3v) == 1214 and set(own) == colset and not dup)
P('A3  %s  [claim 1214]' % ('PASS' if A3_OK else 'FAIL'))
P('')

# ---------------- A4 ----------------
tds = set(dword(c+0xc) for c in cols)
by_td = collections.defaultdict(list)
for c in cols: by_td[dword(c+0xc)].append(c)
for k in by_td: by_td[k].sort()
percol = collections.Counter(dword(c+0xc) for c in cols)
P('--- A4 : distinct TypeDescriptor ---')
P('  distinct TD = %d  (claim 954) ; COL-per-TD hist = %s'
  % (len(tds), dict(sorted(collections.Counter(percol.values()).items()))))
P('  TDs with >1 COL = %d covering %d COLs' % (sum(1 for v in percol.values() if v>1), sum(v for v in percol.values() if v>1)))
A4_OK = (len(tds) == 954)
P('A4  %s' % ('PASS' if A4_OK else 'FAIL'))
P('')

# ---------------- A5 ----------------
sym = json.load(open(BASE+'/out/reverse/symbols.json'))['classes']
both = {k: v for k, v in sym.items() if v.get('vtable_va') and v.get('col_va')}
mis = [(k, int(v['vtable_va'],16), int(v['col_va'],16)) for k, v in both.items()
       if dword(int(v['vtable_va'],16)-4) != int(v['col_va'],16)]
P('--- A5 : symbols.json 954 classes / 88 mismatch / lowest-vs-highest ---')
P('  symbols classes=%d  both-non-empty=%d  (claim 954)' % (len(sym), len(both)))
P('  dword(vtable_va-4) != col_va -> %d  (claim 88)' % len(mis))
eqn = sum(1 for k, v in both.items() if dword(int(v['vtable_va'],16)-4) == int(v['col_va'],16))
P('  dword(vtable_va-4) == col_va -> %d  (954-88 = %d)' % (eqn, 954-88))
low = high = tdmatch = 0; odd = []
for k, vt, cv in mis:
    td = dword(cv+0xc); lst = by_td.get(td, [])
    if td == int(sym[k]['type_descriptor_va'],16): tdmatch += 1
    if lst and cv == lst[0]: low += 1
    if lst and dword(vt-4) == lst[-1]: high += 1
    if not (lst and cv == lst[0]): odd.append((k, '0x%x'%vt, '0x%x'%cv, len(lst)))
P('  of the %d: col_va == LOWEST COL of its TD = %d  (claim 88)' % (len(mis), low))
P('  of the %d: dword(vt-4) == HIGHEST COL of TD = %d  (claim 82)' % (len(mis), high))
P('  TD(col_va) == class type_descriptor_va = %d/%d' % (tdmatch, len(mis)))
P('  non-lowest counterexamples=%d %s' % (len(odd), odd[:6]))
six = [(k, '0x%x'%vt, '0x%x'%cv, ['0x%x'%x for x in by_td[dword(cv+0xc)]], '0x%x'%dword(vt-4))
       for k, vt, cv in mis if by_td.get(dword(cv+0xc)) and dword(vt-4) != by_td[dword(cv+0xc)][-1]]
P('  the %d whose dword(vt-4) is NOT the highest COL: %s' % (len(six), six))
P('  COLs-per-TD hist for the %d: %s' % (len(mis), dict(sorted(collections.Counter(len(by_td[dword(cv+0xc)]) for _,_,cv in mis).items()))))
P('  every col_va inside scanned COL set? %s ; every vt inside A3 set? %s'
  % (all(cv in colset for _,_,cv in mis), all(v in vtset for _,v,_ in mis)))
A5_OK = (len(both) == 954 and len(mis) == 88 and low == 88 and high == 82)
P('A5  %s' % ('PASS' if A5_OK else 'FAIL'))
P('')

# ---------------- A6 ----------------
reg = set(int(v['vtable_va'],16) for v in both.values())
unreg = sorted(vtset - reg); extra = sorted(reg - vtset)
P('--- A6 : 260 unregistered vt slots ---')
P('  1214 - 954 = %d ; measured |vtset - reg| = %d  (claim 260)' % (len(vtset)-len(reg), len(unreg)))
P('  registered vts not present in A3 set = %d %s' % (len(extra), ['0x%x'%x for x in extra[:8]]))
unreg_low = sum(1 for vt in unreg if by_td.get(dword(dword(vt-4)+0xc), [None])[0] == dword(vt-4))
P('  unregistered vt whose COL is the LOWEST COL of its TD = %d  (claim 88)' % unreg_low)
P('  so symbols.json keeps the HIGHEST COL vt; the 88 lowest are the ones dropped: %s'
  % (unreg_low == 88 == len(mis)))
A6_OK = (len(unreg) == 260 and unreg_low == 88)
P('A6  %s' % ('PASS' if A6_OK else 'FAIL'))
P('')

# ---------------- A7 ----------------
P('--- A7 : slot0 sub [esp+4],imm shape vs COL mdisp ---')
def slot0(vts, at_target):
    f83 = f81 = e83 = e81 = 0; bad = []
    for vt in vts:
        b = bytes_at(dword(vt) if at_target else vt, 8)
        if len(b) < 5: continue
        col = dword(vt-4); mdisp = dword(col+4)
        if b[:4] == b'\x83\x6c\x24\x04':
            imm = struct.unpack('<b', b[4:5])[0]; f83 += 1
            if mdisp is not None and imm == mdisp: e83 += 1
            else: bad.append(('0x%x'%vt, '83', imm, mdisp))
        elif b[:4] == b'\x81\x6c\x24\x04':
            if len(b) < 8: continue
            imm = struct.unpack('<i', b[4:8])[0]; f81 += 1
            if mdisp is not None and imm == mdisp: e81 += 1
            else: bad.append(('0x%x'%vt, '81', imm, mdisp))
    return f83, f81, e83, e81, bad
# reading A: bytes at the vt slot itself (pointer bytes)
v83, v81, ve83, ve81, _ = slot0(unreg, False)
P('  [reading A: bytes AT the vt slot] 83-form=%d 81-form=%d  (pointer bytes; shape N/A)' % (v83, v81))
# reading B (ADOPTED): bytes of the slot0 callee, i.e. bytes_at(dword(vt))
f83, f81, e83, e81, bad = slot0(unreg, True)
P('  [reading B: bytes of the slot0 function = bytes_at(dword(vt))] ADOPTED')
P('  unregistered vt = %d ; shape 83 6c 24 04 imm8 = %d ; shape 81 6c 24 04 imm32 = %d'
  % (len(unreg), f83, f81))
P('  imm == mdisp : 83-form %d/%d  ;  81-form %d/%d  ;  TOTAL %d/%d'
  % (e83, f83, e81, f81, e83+e81, f83+f81))
P('  mismatches=%d %s' % (len(bad), bad[:10]))
rf83, rf81, re83, re81, rbad = slot0(sorted(reg & vtset), True)
P('  [contrast] registered vt: 83-form %d (eq %d), 81-form %d (eq %d), mism=%d'
  % (rf83, re83, rf81, re81, len(rbad)))
P('  [contrast] all 1214 vt: 83-form %d eq %d ; 81-form %d eq %d'
  % (f83+rf83, e83+re83, f81+rf81, e81+re81))
A7_n = f83 + f81; A7_eq = e83 + e81
h = collections.Counter(bytes_at(dword(v), 4).hex() for v in unreg)
P('  slot0-callee first-4B hist of the %d unreg vt (top 8): %s' % (len(unreg), h.most_common(8)))
P('  their COL mdisp hist: %s' % collections.Counter(dword(dword(v-4)+4) for v in unreg).most_common(8))
for v in unreg[:6]:
    t = dword(v); i = insn_at(t) if t else None
    P('    vt=0x%x col=0x%x mdisp=%s slot0=0x%x -> %s' % (v, dword(v-4), dword(dword(v-4)+4), t or 0,
      ('%s %s' % (i[2], i[3])) if i else 'n/a'))
A7_OK = (A7_n > 0 and A7_n == A7_eq)
P('A7  REPORT: matched_shape=%d, imm==mdisp=%d -> %s'
  % (A7_n, A7_eq, 'PASS' if A7_OK else ('VACUOUS(the shape does not occur)' if A7_n == 0 else 'FAIL')))
P('')

# ---------------- R1 ----------------
R1 = scan_cols(b'.?A', name_off=0)
R1l = scan_cols(b'?A',  name_off=0)
P('--- R1 control: bytes(td) instead of bytes(td+8) ---')
P('  b".?A" at td : %d COLs   b"?A" at td : %d COLs   (canonical 1214)' % (len(R1), len(R1l)))
P('  sample TD raw bytes: %s' % bytes_at(dword(cols[0]+0xc), 16).hex())
R1_OK = len(R1) + len(R1l) < 24
P('R1  %s  collapse 1214 -> %d' % ('PASS' if R1_OK else 'FAIL', len(R1)))
P('')

# ---------------- R2 ----------------
R2 = scan_vts(False)
P('--- R2 control: drop the ".text slot0" clause ---')
P('  vt = %d  vs %d with the clause  (delta %+d)' % (len(R2), len(A3v), len(R2)-len(A3v)))
txt = sum(1 for v in R2 if TEXT_VA0 <= (dword(v) or 0) < TEXT_VA1)
P('  of those slot0 in .text = %d ; outside = %d' % (txt, len(R2)-txt))
P('  section of the non-.text slot0: %s'
  % dict(collections.Counter(sec_of(dword(v)) for v in R2 if not (TEXT_VA0 <= (dword(v) or 0) < TEXT_VA1))))
P('  sample rejected slot0 values: %s' % ['0x%x'%dword(v) for v in R2 if not (TEXT_VA0 <= (dword(v) or 0) < TEXT_VA1)][:8])
ex = [v for v in R2 if not (TEXT_VA0 <= (dword(v) or 0) < TEXT_VA1)]
P('  the %d extras: %s' % (len(ex), [('vt=0x%x'%v, 'col=0x%x'%dword(v-4), 'slot0=0x%x'%dword(v)) for v in ex]))
R2_OK = len(R2) > len(A3v)*1.2
P('R2  %s  measured delta %+d (%.1f%%), NOT "significantly bigger"'
  % ('PASS' if R2_OK else 'FAIL', len(R2)-len(A3v), 100.0*(len(R2)-len(A3v))/len(A3v)))
P('')

# ---------------- R3 ----------------
vt = 0x7ee8e8; cv = dword(vt-4)
td = dword(cv+0xc) if cv and in_sd(cv) else None
nm = cstr(td + 8, 64) if td else b''
P('--- R3 control: known vtable 0x7ee8e8 ---')
P('  dword(0x7ee8e8-4) = 0x%08x  is_a_COL=%s' % (cv or 0, cv in colset))
P('  COL bytes: %s' % bytes_at(cv, 0x14).hex())
P('  td=0x%08x  cstr=%r  startswith b"?A"=%s  startswith b".?A"=%s'
  % (td or 0, nm, nm.startswith(b'?A'), nm.startswith(b'.?A')))
P('  TD raw: %s' % bytes_at(td, 24).hex())
i0 = insn_at(vt)
P('  slot0 slot bytes: %s -> 0x%x' % (bytes_at(vt, 8).hex(), dword(vt)))
P('  vfunc_count(dword(CHD+8)) = %d ; immediate(mdisp) = %d' % (dword(dword(cv+0x10)+8), dword(cv+4)))
R3_OK = (cv in colset) and nm.startswith(b'.?A')
P('R3  %s' % ('PASS' if R3_OK else 'FAIL'))
P('')

rows = [('A1', A1_OK, '%d COLs' % len(A1)),
        ('A2', A2_OK, 'min_gap=0x%x viol=%d' % (min(gaps), len(viol))),
        ('A3', A3_OK, '%d vt, bijective=%s' % (len(A3v), set(own) == colset and not dup)),
        ('A4', A4_OK, '%d TDs' % len(tds)),
        ('A5', A5_OK, 'both=%d mis=%d low=%d high=%d' % (len(both), len(mis), low, high)),
        ('A6', A6_OK, 'unreg=%d unreg_low=%d' % (len(unreg), unreg_low)),
        ('A7', A7_OK, 'shape=%d eq=%d' % (A7_n, A7_eq)),
        ('R1', R1_OK, '%d' % len(R1)),
        ('R2', R2_OK, '%d -> %d (+%d)' % (len(A3v), len(R2), len(R2)-len(A3v))),
        ('R3', R3_OK, 'dword(0x7ee8e4)=0x%x' % (cv or 0))]
P('=== VERDICT TABLE ===')
for k, ok, d in rows:
    lab = 'PASS' if ok else ('VACUOUS' if (k == 'A7' and A7_n == 0) else 'FAIL')
    P('  %-3s %-4s  %s' % (k, lab, d))
P('FAILS=%d / %d' % (sum(1 for _, ok, _ in rows if not ok), len(rows)))
P('DONE')
open(BASE+'/_r236_r17/audit_ds/audit.out', 'w').write('\n'.join(OUT)+'\n')
