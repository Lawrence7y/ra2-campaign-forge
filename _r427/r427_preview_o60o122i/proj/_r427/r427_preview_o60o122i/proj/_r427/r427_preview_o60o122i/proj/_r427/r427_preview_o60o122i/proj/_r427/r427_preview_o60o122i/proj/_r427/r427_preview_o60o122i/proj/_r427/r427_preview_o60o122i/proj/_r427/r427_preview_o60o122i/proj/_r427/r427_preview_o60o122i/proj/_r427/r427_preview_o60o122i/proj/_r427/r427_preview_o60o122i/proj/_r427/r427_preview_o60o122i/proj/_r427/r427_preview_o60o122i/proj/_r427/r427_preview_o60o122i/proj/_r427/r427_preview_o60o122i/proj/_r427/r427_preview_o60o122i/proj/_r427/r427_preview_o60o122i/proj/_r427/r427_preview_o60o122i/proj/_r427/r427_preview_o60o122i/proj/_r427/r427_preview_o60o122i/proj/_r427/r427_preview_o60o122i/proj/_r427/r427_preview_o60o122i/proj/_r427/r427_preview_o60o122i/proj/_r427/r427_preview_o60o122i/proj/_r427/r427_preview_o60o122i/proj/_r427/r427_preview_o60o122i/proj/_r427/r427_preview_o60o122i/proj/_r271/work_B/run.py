#!/usr/bin/env python3
# R271-B exec: leftovers / zero-class slots / single-ret index forensics.
# One command reproduces every number in REPORT.md and regenerates TSVs.
import hashlib, struct, random, sys
from collections import Counter, defaultdict
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_AC_WRITE
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

BASE = '/home/t628/projects/ra2-campaign-forge'
SAMPLE = BASE + '/ra2bench/gamemd.exe'
OUT = BASE + '/_r271/work_B'
IB = 0x400000
DL, DH = 0x7e1000, 0xc00000
TABLE_VA, TABLE_END = 0x812000, 0x815da4
BSS_LIMIT = 0x87e000
SHA_EXPECT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
UNIT_HASHES = ['1c653082','66a9ac4d','66a9ac4d','d9404a93','d9404a93','d9404a93',
               'd537233f','952b2a35','180ff474','5a23253f','f56efa76','74f05d1b','e18c6cc5']
DC_HASH = 'dc074ca5'
RET_HASH = '85e4aea1'
X87 = {'fst','fstp','fbstp','fist','fistp','fisttp'}

def sha256_file(p):
    h = hashlib.sha256()
    with open(p,'rb') as f:
        for b in iter(lambda: f.read(1<<20), b''):
            h.update(b)
    return h.hexdigest()

sha = sha256_file(SAMPLE)
print('SHA256', sha)
print('SHA_MATCH', sha == SHA_EXPECT)
if sha != SHA_EXPECT:
    sys.exit('sample SHA mismatch; stop')

raw = open(SAMPLE,'rb').read()
pe = pefile.PE(SAMPLE, fast_load=True)
secs = [(s.VirtualAddress+IB, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData,
         s.Name.decode('latin1').rstrip('\x00')) for s in pe.sections]
def r2o(va):
    for v, vs, pr, rs, n in secs:
        if v <= va < v + rs:
            return pr + (va - v)
    return None
def rd(va, n):
    o = r2o(va)
    return raw[o:o+n] if o is not None else b''

tbln = (TABLE_END - TABLE_VA)//4       # 3945 dwords: sentinel + 3944 entries
TAB = list(struct.unpack_from('<%dI' % tbln, raw, r2o(TABLE_VA)))
N = tbln - 1                                # 3944 entries
E = TAB[1:]
print('TBL_DWORDS', len(TAB), 'ENTRIES', N, 'TAB0', hex(TAB[0]),
      'FIRST', hex(E[0]), 'LAST', hex(E[-1]),
      'INCREASING', all(E[i] < E[i+1] for i in range(N-1)),
      'ALL_IN_TEXT', all(0x401000 <= v < 0x7e1000 for v in E),
      'RAW_DATA_LIMIT', hex(IB + [s for s in pe.sections if s.Name.decode().rstrip('\x00')=='.data'][0].VirtualAddress
                            + [s for s in pe.sections if s.Name.decode().rstrip('\x00')=='.data'][0].SizeOfRawData))

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def parse(s, e, cap=0x4000):
    out = []
    for i in md.disasm(rd(s, min(e-s, cap)), s):
        out.append(i)
        if i.mnemonic.startswith('ret') or i.mnemonic in ('int3','iret','retf'):
            break
    return out

def sig_token(ins):
    tok = []
    for i in ins:
        t = [i.mnemonic]
        for op in i.operands:
            if op.type == X86_OP_MEM:
                m = op.mem
                t.append('D' if (m.base==0 and m.index==0 and DL <= m.disp < DH)
                         else 'M%x/%x/%d/%x' % (m.base, m.index, m.scale, m.disp))
            elif op.type == X86_OP_IMM:
                v = op.imm
                t.append('D' if DL <= v < DH else ('K%x' % v if 0x401000 <= v < 0x7e1000 else 'I%x' % v))
            elif op.type == X86_OP_REG:
                t.append('R%d' % op.reg)
            else:
                t.append('?')
        tok.append(' '.join(t))
    return '|'.join(tok)

def shorthash(s):
    return hashlib.sha256(s.encode()).hexdigest()[:8]

def writes(ins):
    return [op.mem.disp for i in ins for op in i.operands
            if op.type == X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0
            and DL <= op.mem.disp < DH
            and (bool(op.access & CS_AC_WRITE) or i.mnemonic in X87)]

I = {}
for k in range(1, N+1):
    s = E[k-1]
    e = E[k] if k < N else 0x816000
    ins = parse(s, e)
    st = sig_token(ins)
    I[k] = (s, ins, shorthash(st), st, writes(ins))
print('PARSED', len(I), 'ALL_SIG_CLASSES', len(set(v[2] for v in I.values())))

heads = [k for k in range(1, N-11)
         if all((k+j) in I and I[k+j][2] == UNIT_HASHES[j] for j in range(13))]
headset = set(heads)
heads_strict = sum(1 for h in heads if not any(h-d in headset for d in range(1,13)))
cov = set(h+j for h in heads for j in range(13))
left = [k for k in range(1, N+1) if k not in cov]
print('B1_UNITS', len(heads), 'UNIT_STRICT_MAXIMAL', heads_strict,
      'COV', len(cov), 'LEFT', len(left), 'SELF_CONSISTENT', len(heads)*13 + len(left) == N)

cls = defaultdict(list)
for k in left:
    cls[I[k][2]].append(k)
cls = {h: sorted(v) for h, v in cls.items()}
sizes = Counter(len(v) for v in cls.values())
print('B1_LEFT_CLASSES', len(cls), 'LEFT_CLASS_SIZES', sorted(sizes.items()),
      'SUM_ITEMS', sum(len(v) for v in cls.values()))

with open(OUT+'/leftovers.tsv','w',encoding='utf-8') as f:
    f.write('class_hash\tn\tidx_list\tsig\tslot_count\n')
    for h in sorted(cls, key=lambda x: (-len(cls[x]), x)):
        v = cls[h]
        f.write('%s\t%d\t%s\t%s\t%d\n' % (h, len(v), ' '.join(map(str,v)),
                I[v[0]][3], len(v)*4))

dc = cls[DC_HASH]
rets = cls[RET_HASH]
print('B1_DC_N', len(dc), 'DC_FIRST30', dc[:30])
print('B1_DC_SLOTS3', [I[k][4] for k in dc[:3]])
print('B1_DC_IDX_STEP_HIST', sorted(Counter(b-a for a,b in zip(dc,dc[1:])).items()))
print('B1_DC_SIG', I[dc[0]][3])
print('B1_RET_N', len(rets), 'RET_IDXS', rets, 'RET_SIG', I[rets[0]][3])

# ---- Q1: zero-class slot envelope ----
blocks = []
bad4 = []
for k in dc:
    w = sorted(I[k][4])
    if len(w) != 4 or w != list(range(w[0], w[0]+16, 4)):
        bad4.append((k, [hex(x) for x in w]))
    blocks.append((w[0], k))
blocks.sort()
starts = [b[0] for b in blocks]
gaps = [b-a for a,b in zip(starts, starts[1:])]
gh = Counter(gaps)
allslots = sorted(set(w for k in dc for w in I[k][4]))
holes = []
for a,b in zip(allslots, allslots[1:]):
    if b-a != 4:
        holes.append((a, b, b-a-4))
exp = [starts[0]+16*i for i in range(312)]
run = 1
best = (1, starts[0], starts[0])
for i in range(1, len(starts)):
    if starts[i] == starts[i-1]+16:
        run += 1
    else:
        run = 1
    if run > best[0]:
        best = (run, starts[i-run+1], starts[i])
unit_slots = sorted(set(w for k in cov for w in I[k][4]))
left_slots = sorted(set(w for k in left for w in I[k][4]))
all_slots = sorted(set(w for k in range(1,N+1) for w in I[k][4]))
print('B2_BLOCKS', len(blocks), 'UNIQ_STARTS', len(set(starts)),
      'MIN_START', hex(starts[0]), 'MAX_START', hex(starts[-1]))
print('B2_START_GAP_HIST', sorted(gh.items()))
print('B2_GAP_N', len(gaps), 'GAP_EQ16', sum(1 for g in gaps if g==16),
      'GAP_MULT16', sum(1 for g in gaps if g%16==0),
      'GAP_MULT4', sum(1 for g in gaps if g%4==0),
      'GAP_MIN', min(gaps), 'GAP_MAX', max(gaps))
print('B2_ALIGN16', sum(1 for x in starts if x%16==0),
      'ALIGN4_ONLY', sum(1 for x in starts if x%16!=0 and x%4==0),
      'ALIGN_OTHER', sum(1 for x in starts if x%4!=0))
print('B2_SLOTS_UNIQ', len(allslots), 'MIN', hex(allslots[0]), 'MAX', hex(allslots[-1]),
      'FILE', sum(1 for x in allslots if x < BSS_LIMIT),
      'BSS', sum(1 for x in allslots if x >= BSS_LIMIT),
      'SPAN', allslots[-1]-allslots[0]+4,
      'DENSITY', round(len(allslots)/(allslots[-1]-allslots[0]+4), 8))
print('B2_HOLES', len(holes), 'MAX_HOLE_BYTES', max(h[2] for h in holes),
      'HOLE_BYTES_TOTAL', sum(h[2] for h in holes))
print('B2_HOLES_FIRST12', [(hex(a),hex(b),n) for a,b,n in holes[:12]])
print('B2_HOLES_ALL', ','.join('%x-%x:+%d' % (a,b,n) for a,b,n in holes))
print('B2_STEP16_MODEL_LAST', hex(exp[-1]), 'MISSING', len(set(exp)-set(allslots)),
      'EXTRA', len(set(allslots)-set(exp)), 'EXACT_CONTIGUOUS', exp==allslots)
print('B2_BAD4', len(bad4), bad4[:8])
print('B2_LOCAL16_MAXRUN', best[0], 'RUN_FROM', hex(best[1]), 'RUN_TO', hex(best[2]),
      'RUN_IDXS', [k for s,k in blocks if best[1] <= s <= best[2]])
print('B2_UNIT_BAND', hex(unit_slots[0]), hex(unit_slots[-1]),
      'CARD_UNIT_MAX', hex(0xb780a8),
      'UNIT_SLOTS_ABOVE_CARDMAX', sum(1 for x in unit_slots if x > 0xb780a8),
      'DC_VS_UNIT_INTER', len(set(allslots) & set(unit_slots)),
      'DC_MIN_MINUS_BSS', hex(starts[0]-BSS_LIMIT),
      'DC_MAX_MINUS_UNITMAX', hex(allslots[-1]-unit_slots[-1]))

# ---- Q2: single-ret index context ----
ub = {}
for ui,h in enumerate(heads):
    for j in range(13):
        ub[h+j] = (ui,j)
left_runs = []
for k in left:
    if left_runs and left_runs[-1][1] == k-1:
        left_runs[-1][1] = k
    else:
        left_runs.append([k,k])
with open(OUT+'/rets.tsv','w',encoding='utf-8') as f:
    f.write('idx\tentry_va\tentry_mod16\tidx_mod13\tdprev\tnext\tprev_unit\tnext_unit\t'
            'left_run_start\tleft_run_end\tpos_in_run\tsig\n')
    for k in rets:
        dprev = min([d for d in range(1,60) if k-d in ub]+[999])
        dnext = min([d for d in range(1,60) if k+d in ub]+[999])
        pv = (k-dprev,)+ub[k-dprev] if dprev<999 else (-1,-1,-1)
        nx = (k+dnext,)+ub[k+dnext] if dnext<999 else (-1,-1,-1)
        run0 = next(r for r in left_runs if r[0] <= k <= r[1])
        f.write('%d\t0x%x\t%d\t%d\t%d\t%d\t%s\t%s\t%d\t%d\t%d\t%s\n' %
                (k, E[k-1], E[k-1]%16, k%13, dprev, dnext,
                 '%d/%d/%d'%pv, '%d/%d/%d'%nx, run0[0], run0[1],
                 k-run0[0], I[k][2]))
        print('B3_RET', k, hex(E[k-1]), 'mod16', E[k-1]%16, 'mod13', k%13,
              'dprev', dprev, pv, 'dnext', dnext, nx,
              'left_run', tuple(run0), 'pos', k-run0[0])
near1 = sum(1 for k in rets if min(min([d for d in range(1,60) if k-d in ub]+[999]),
                                   min([d for d in range(1,60) if k+d in ub]+[999])) == 1)
near2 = sum(1 for k in rets if min(min([d for d in range(1,60) if k-d in ub]+[999]),
                                   min([d for d in range(1,60) if k+d in ub]+[999])) <= 2)
print('B3_RET_COUNT', len(rets), 'NEAR1', near1, 'NEAR2', near2,
      'MOD13_ZERO', sum(1 for k in rets if k%13==0),
      'MOD16_ZERO', sum(1 for k in rets if E[k-1]%16==0),
      'ALL_3944_MOD16_ZERO', sum(1 for k in range(1,N+1) if E[k-1]%16==0))
rruns = []
for k in rets:
    if rruns and rruns[-1][1] == k-1:
        rruns[-1][1] = k
    else:
        rruns.append([k,k])
print('B3_RET_RUNS', rruns, 'RUNS_GE2', sum(1 for r in rruns if r[1]>r[0]),
      'MAX_RUN', max(r[1]-r[0]+1 for r in rruns),
      'IN_RUNS_GE2', sum(r[1]-r[0]+1 for r in rruns if r[1]>r[0]),
      'RUN_EDGE', sum(1 for k in rets for r in left_runs
                      if r[0] <= k <= r[1] and (k==r[0] or k==r[1])))
allmod13 = sum(1 for k in range(1,N+1) if k%13==0)
r18 = random.Random(271).sample(range(1,N+1),18)
print('B3_RANDOM18_MOD13', sum(1 for k in r18 if k%13==0), r18,
      'ALL_MOD13', allmod13, 'EXPECT18', round(18*allmod13/N,4))
sim = random.Random(271)
trials = 20000
run4 = ge2 = inrun = 0
for _ in range(trials):
    s = sorted(sim.sample(range(1,N+1),18))
    runs = []
    for k in s:
        if runs and runs[-1][1] == k-1:
            runs[-1][1] = k
        else:
            runs.append([k,k])
    if any(r[1]-r[0]+1 >= 4 for r in runs): run4 += 1
    if sum(1 for r in runs if r[1]>r[0]) >= 5: ge2 += 1
    if sum(r[1]-r[0]+1 for r in runs if r[1]>r[0]) >= 13: inrun += 1
print('B3_SIM_TRIALS', trials, 'RUN4_FRAC', run4/trials,
      'RUNS_GE5_FRAC', ge2/trials, 'INRUN_GE13_FRAC', inrun/trials)

# ---- B4: remaining small classes ----
small = {h:v for h,v in cls.items() if h not in (DC_HASH, RET_HASH)}
env0, env1 = allslots[0], allslots[-1]
sm_items = sum(len(v) for v in small.values())
sm_writes = sum(len(I[k][4]) for h,v in small.items() for k in v)
sm_in = sum(1 for h,v in small.items() for k in v for w in I[k][4] if env0 <= w <= env1)
sm_slots = sorted(set(w for v in small.values() for k in v for w in I[k][4]))
print('B4_CLASSES', len(small), 'ITEMS', sm_items,
      'SIZES', sorted(Counter(len(v) for v in small.values()).items()),
      'WRITES', sm_writes, 'IN_DC_ENV', sm_in, 'OUT_DC_ENV', sm_writes-sm_in,
      'UNIQ_SLOTS', len(sm_slots),
      'DC_OVERLAP', len(set(sm_slots)&set(allslots)),
      'UNIT_OVERLAP', len(set(sm_slots)&set(unit_slots)))
for h in sorted(small, key=lambda x: (-len(small[x]), x))[:10]:
    v = small[h]
    print('B4_TOP', h, len(v), v[:20], 'WRITES', sum(len(I[k][4]) for k in v),
          'SIG', I[v[0]][3][:160])

# ---- B5: whole-table slot space ----
print('B5_ALL_SLOTS', len(all_slots), 'MIN', hex(all_slots[0]), 'MAX', hex(all_slots[-1]),
      'FILE', sum(1 for x in all_slots if x < BSS_LIMIT),
      'BSS', sum(1 for x in all_slots if x >= BSS_LIMIT))
print('B5_UNIT_SLOTS', len(unit_slots), 'LEFT_SLOTS', len(left_slots),
      'INTER', len(set(unit_slots)&set(left_slots)),
      'SUM', len(unit_slots)+len(left_slots),
      'UNION', len(set(unit_slots)|set(left_slots)))
print('N2_POSITIVE_UNIT_1_13', [k for k in range(1,14) if k in cov],
      'SLOTS', [hex(x) for x in sorted(set(w for k in range(1,14) for w in I[k][4]))],
      'IN_LEFT_SLOTS', sum(1 for k in range(1,14) for w in I[k][4] if w in set(left_slots)))

# ---- N1: random 312 gap/align control ----
rnd = random.Random(271).sample(range(1,N+1),312)
rstarts = sorted(min(I[k][4]) for k in rnd if I[k][4])
rgaps = [b-a for a,b in zip(rstarts,rstarts[1:])]
print('N1_RANDOM_N', len(rstarts), 'GAP_HIST_TOP12', sorted(Counter(rgaps).items())[:12],
      'GAP_EQ16', sum(1 for g in rgaps if g==16),
      'GAP_MULT16', sum(1 for g in rgaps if g%16==0),
      'GAP_MULT4', sum(1 for g in rgaps if g%4==0),
      'ALIGN', sorted(Counter(x%16 for x in rstarts).items()),
      'MOD4_ZERO_FRAC', round(sum(1 for x in rstarts if x%4==0)/len(rstarts),4))
print('N1_TRUE_MOD4_ZERO_FRAC', round(sum(1 for x in starts if x%4==0)/len(starts),4),
      'TRUE_MULT16_FRAC', round(sum(1 for g in gaps if g%16==0)/len(gaps),4),
      'RAND_MULT16_FRAC', round(sum(1 for g in rgaps if g%16==0)/len(rgaps),4))
print('DONE')
