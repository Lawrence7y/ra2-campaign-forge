"""R250-E1: independent census of vptr install displacements + stack-base attribution.

Falsification criterion (from card, verbatim in spirit):
  If mismatching install sites are overwhelmingly esp/ebp-based, the mismatch is about
  stack temporaries/local buffers, not class layout, and the RTTI position model stands.
  If they concentrate on esi/edi-style object registers, the install displacement
  conflicts with the RTTI position model and must be registered as counterevidence.

Anti-OOM: capstone disasm_lite only, 64KB chunks over .text raw bytes, no detail,
chunk objects released each iteration.
"""
import sys, re, collections, random

R = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, R + '/_r244_r17/m')
sys.path.insert(0, R + '/_r232_r17')
from m1_common import COLS, VTS, P, rd32, cstr_at, nm
import lib
import capstone

# --- authoritative vftable set and claim(V) ------------------------------------
VT = set()
claim = collections.defaultdict(set)
for c, vs in VTS.items():
    off = COLS[c]['mdisp']
    for v in vs:
        VT.add(v)
        claim[v].add(off)

print('material: P=%d COLS=%d VTS=%d vftable_VAs=%d' % (len(P), len(COLS), len(VTS), len(VT)))

# --- disassembly sweep ---------------------------------------------------------
REGS = r'(?:eax|ebx|ecx|edx|esi|edi|ebp|esp)'
# single base register, optional constant disp, no index
RX_SINGLE = re.compile(r'^dword ptr \[' + REGS + r'(?:\s*\+\s*(0x[0-9a-fA-F]+|\d+))?\]$')
# indexed form: [reg + reg*n (+ disp)] or [reg + reg (+ disp)] or [reg*n + reg (+ disp)]
RX_INDEX = re.compile(r'^dword ptr \[.*\+.*\]$')

TEXT = lib.TEXT
tva = TEXT[5]
tvs, tpr, tsr = TEXT[2], TEXT[3], TEXT[4]
# iterate over raw size (the instructions physically present in the file)
span = tsr
CH = 0x10000
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = False

TARGETS = {'real': VT}
# negative control A: 1214 .rdata addresses not in VT
rd = [s for s in lib.SECS if s[0] == '.rdata'][0]
rd_lo, rd_hi = rd[5], rd[5] + max(rd[2], rd[4])
pool = list(range(rd_lo, rd_hi, 4))
rndA = random.Random(250)
fake = set(rndA.sample([v for v in pool if v not in VT], 1214))
TARGETS['fake'] = fake

nins = 0
sites_real = []
sites_fake = []
for base in range(tva, tva + span, CH):
    off = tpr + (base - tva)
    blk = lib.DATA[off:off + CH]
    for a, sz, mn, ops in md.disasm_lite(blk, base):
        nins += 1
        if mn != 'mov' or ', 0x' not in ops:
            continue
        lhs, rhs = ops.rsplit(', ', 1)
        if not rhs.startswith('0x'):
            continue
        try:
            imm = int(rhs, 16)
        except ValueError:
            continue
        is_real = imm in VT
        is_fake = imm in fake
        if not (is_real or is_fake):
            continue
        m = RX_SINGLE.match(lhs)
        if m:
            reg = m.group(0)[m.group(0).index('[') + 1:m.group(0).index(']')].split('+')[0].strip()
            d = int(m.group(1), 0) if m.group(1) else 0
            kind = 'single'
        elif RX_INDEX.match(lhs):
            reg, d = None, None
            kind = 'indexed'
        else:
            reg, d = None, None
            kind = 'other'
        rec = (a, imm, kind, reg, d, lhs)
        if is_real:
            sites_real.append(rec)
        if is_fake:
            sites_fake.append(rec)
    del blk  # release each chunk immediately

print('sweep: .text bytes=%d instructions=%d' % (span, nins))

# --- item 2: installation site counts ------------------------------------------
all_install = len(sites_real)
single = [s for s in sites_real if s[2] == 'single']
indexed = [s for s in sites_real if s[2] == 'indexed']
other = [s for s in sites_real if s[2] == 'other']
print('\n[2] install sites (imm in VT) total=%d' % all_install)
print('    single-base [reg]/[reg+D] = %d ; indexed [reg+reg*n+D] = %d ; other = %d'
      % (len(single), len(indexed), len(other)))
if other:
    print('    other samples:', [(hex(s[0]), s[5]) for s in other[:10]])

# --- item 3: D histogram of single-base sites ----------------------------------
hist = collections.Counter(s[4] for s in single)
D_SLOTS = (0, 4, 8, 0xc, 0x10, 0x14, 0x18)
print('\n[3] single-base D histogram on slots 0,4,8,0xc,0x10,0x14,0x18:')
for d in D_SLOTS:
    print('    D=%-4s : %6d' % (hex(d), hist.get(d, 0)))
print('    distinct D=%d ; full top12=%s' % (len(hist), [(hex(k), v) for k, v in hist.most_common(12)]))

# --- item 4: D in claim(V) ------------------------------------------------------
agree = sum(1 for s in single if s[4] in claim[s[1]])
disagree = len(single) - agree
ratio = agree / len(single) if single else 0.0
print('\n[4] D in claim(V): %d / %d = %.6f (%.2f%%)' % (agree, len(single), ratio, ratio * 100))

# --- item 5: mismatch sites by base register -----------------------------------
mm = [s for s in single if s[4] not in claim[s[1]]]
byreg = collections.Counter(s[3] for s in mm)
stack = byreg['esp'] + byreg['ebp']
rest = len(mm) - stack
print('\n[5] mismatch (%d sites) by base register: %s' % (len(mm), dict(sorted(byreg.items()))))
print('    esp+ebp = %d (%.2f%%) ; others = %d (%.2f%%)'
      % (stack, 100.0 * stack / len(mm) if mm else 0.0,
         rest, 100.0 * rest / len(mm) if mm else 0.0))

# --- item 6: negative control A -------------------------------------------------
print('\n[6] negative control A: 1214 fake .rdata immediates -> install hits = %d'
      % len(sites_fake))
if sites_fake:
    print('    samples:', [(hex(s[0]), s[5]) for s in sites_fake[:10]])

# --- item 7: negative control B (shuffle mdisp across COLs) ---------------------
# claimB(V) built from the same V->COL membership, but each COL uses a shuffled mdisp.
cols = list(COLS)
mdvals = [COLS[c]['mdisp'] for c in cols]
rndB = random.Random(250)
shuffled = list(mdvals)
rndB.shuffle(shuffled)
col2mdB = {c: v for c, v in zip(cols, shuffled)}
claimB = collections.defaultdict(set)
for c, vs in VTS.items():
    for v in vs:
        claimB[v].add(col2mdB[c])
agreeB = sum(1 for s in single if s[4] in claimB[s[1]])
ratioB = agreeB / len(single) if single else 0.0
print('\n[7] negative control B (seed=250 shuffled mdisp): %d / %d = %.6f (%.2f%%)'
      % (agreeB, len(single), ratioB, ratioB * 100))
print('    delta = ratioB - ratio = %.6f (%.2f pp)' % (ratioB - ratio, (ratioB - ratio) * 100))

# --- assertions ----------------------------------------------------------------
print('\n=== ASSERTIONS ===')
chk = []
chk.append(('instruction total == 1150117', nins == 1150117, nins))
chk.append(('negative control A hits == 0', len(sites_fake) == 0, len(sites_fake)))
chk.append(('negative control B ratio clearly below true', ratioB < ratio - 0.05,
            'true=%.6f shuffled=%.6f' % (ratio, ratioB)))
for name, ok, val in chk:
    print('  %s : %s (%s)' % ('PASS' if ok else 'FAIL', name, val))
print('OVERALL: %s' % ('PASS' if all(ok for _, ok, _ in chk) else 'FAIL'))
