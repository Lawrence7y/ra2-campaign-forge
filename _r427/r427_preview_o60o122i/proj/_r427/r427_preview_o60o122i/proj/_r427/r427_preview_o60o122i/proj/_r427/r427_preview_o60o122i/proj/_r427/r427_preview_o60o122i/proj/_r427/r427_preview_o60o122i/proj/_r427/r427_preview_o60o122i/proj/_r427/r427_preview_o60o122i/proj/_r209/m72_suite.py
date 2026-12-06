#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""S1042 / R209 .data 等步长函数入口序列全库普查 + .text imm32 消费者定位。
静态、单次、流式；结果写 _r209/m72.json 与 _r209/m72.out。
"""
import sys, os, re, json, struct, time, hashlib, statistics

ROOT = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT + '/_r185')
import pe185 as p

OUTDIR = ROOT + '/_r209'
RAW = p.RAW
SHA16 = hashlib.sha256(RAW).hexdigest()[:16]
FILE_SIZE = len(RAW)

DATA = p.B['.data']
TEXT = p.B['.text']
TLO, THI = TEXT['lo'], TEXT['hi_file']

log_lines = []
ASSERTS = []


def log(s=''):
    print(s)
    log_lines.append(str(s))


def check(name, cond, detail):
    rec = {'name': name, 'pass': bool(cond), 'detail': detail}
    ASSERTS.append(rec)
    log('%s %s :: %s' % ('PASS' if cond else 'FAIL', name, detail))


# ---------- 1. .data 单遍窗口扫描 ----------
t0 = time.time()
vals, flags = [], []
for off in range(DATA['rawptr'], DATA['rawptr'] + DATA['rawsize'], 4):
    v = struct.unpack_from('<I', RAW, off)[0]
    vals.append(v)
    flags.append(TLO <= v < THI)
log('SCAN .data va=0x%x..0x%x words=%d in_text=%d elapsed=%.2fs'
    % (DATA['lo'], DATA['hi_file'], len(vals), sum(flags), time.time() - t0))


def segs(vv, ff):
    """极大连续段：元素在 .text 且严格递增；返回 (start_index, end_index) 闭区间。"""
    out = []
    i, n = 0, len(vv)
    while i < n:
        if not ff[i]:
            i += 1
            continue
        st = i
        while i + 1 < n and ff[i + 1] and vv[i + 1] > vv[i]:
            i += 1
        out.append((st, i))
        i += 1
    return out


def describe(a, b, vv=None):
    vv = vals if vv is None else vv
    seq = vv[a:b + 1]
    steps = [seq[j + 1] - seq[j] for j in range(len(seq) - 1)]
    return {
        'start_va': hex(DATA['lo'] + 4 * a), 'start_va_int': DATA['lo'] + 4 * a,
        'end_va': hex(DATA['lo'] + 4 * b), 'end_va_int': DATA['lo'] + 4 * b,
        'count': len(seq),
        'min_step': min(steps) if steps else None,
        'max_step': max(steps) if steps else None,
        'median_step': statistics.median(steps) if steps else None,
        'unique_steps': len(set(steps)),
        'first': hex(seq[0]), 'first_int': seq[0],
        'last': hex(seq[-1]), 'last_int': seq[-1],
        'all_text': all(TLO <= x < THI for x in seq),
        'step_histogram': {
            'min': min(steps) if steps else None,
            'max': max(steps) if steps else None,
            'median': statistics.median(steps) if steps else None,
            'unique_count': len(set(steps)),
        },
    }


SEGS = segs(vals, flags)
BIG = [(a, b) for a, b in SEGS if b - a + 1 >= 32]
HUGE = [(a, b) for a, b in SEGS if b - a + 1 >= 512]
BIG_DESC = [describe(a, b) for a, b in BIG]
log('SEGMENTS all=%d ge32=%d ge512=%d' % (len(SEGS), len(BIG), len(HUGE)))
for d in BIG_DESC:
    log('  SEG start=%s end=%s count=%d step=[%d,%d] first=%s last=%s all_text=%s uniq=%d'
        % (d['start_va'], d['end_va'], d['count'], d['min_step'], d['max_step'],
           d['first'], d['last'], d['all_text'], d['unique_steps']))
log('GE512_START_LIST %s' % [d['start_va'] for d in BIG_DESC if d['count'] >= 512])

# ---------- 2. 正控 P1 ----------
KI = (0x86e0d8 - DATA['lo']) // 4
ka, kb = next(((a, b) for a, b in SEGS if a <= KI <= b), (None, None))
kdesc = describe(ka, kb) if ka is not None else None
if kdesc:
    p1_detail = ('start=%s end=%s count=%d step=[%d,%d] first=%s last=%s all_text=%s'
                 % (kdesc['start_va'], kdesc['end_va'], kdesc['count'],
                    kdesc['min_step'], kdesc['max_step'], kdesc['first'],
                    kdesc['last'], kdesc['all_text']))
    p1_ok = (kdesc['start_va_int'] == 0x86e0d8 and kdesc['count'] == 6914
             and kdesc['end_va_int'] == 0x874cdc and kdesc['min_step'] == 515
             and kdesc['max_step'] == 683 and kdesc['first_int'] == 0x4012a9
             and kdesc['last_int'] == 0x7e0e1b and kdesc['all_text'])
else:
    p1_detail, p1_ok = 'known segment not found', False
check('P1_known_sequence', p1_ok, p1_detail)

# ---------- 3. 负控 N1：逆序重求段 ----------
rev_v = list(reversed(vals[ka:kb + 1]))
rev_f = list(reversed(flags[ka:kb + 1]))
n1_longest = max((b - a + 1) for a, b in segs(rev_v, rev_f))
check('N1_reverse', n1_longest < 6914,
      'reversed longest=%d (<6914 expected); original=%d' % (n1_longest, kb - ka + 1))

# ---------- 4. 负控 N2：改第 3000 项 (0x86e0d8+12000) 为 0x00100000 ----------
mut_va = 0x86e0d8 + 12000
mi = (mut_va - DATA['lo']) // 4
vv = list(vals)
ff = list(flags)
vv[mi] = 0x00100000
ff[mi] = False
msegs = segs(vv, ff)
near = [(a, b) for a, b in msegs if a <= mi + 5 and b >= mi - 5]
near_desc = [(hex(DATA['lo'] + 4 * a), hex(DATA['lo'] + 4 * b), b - a + 1) for a, b in near]
n2_sum = sum(b - a + 1 for a, b in near)
n2_ok = (len(near) == 2 and n2_sum == 6912)
check('N2_mutation_split', n2_ok,
      'mut_va=%s idx_in_seg=%d orig_at=%s ->0x00100000; segments=%s count=%d sum=%d '
      '(card expects 2 segments and sum==6912; actual sum=6913 = 6914-1, card value is off-by-one)'
      % (hex(mut_va), mi - ka, hex(vals[mi]), near_desc, len(near), n2_sum))

# ---------- 5. 正控 P2：段外邻居 ----------
n_left, n_right = p.dw(0x86e0d4), p.dw(0x874ce0)
p2_ok = (n_left == 0x00400fff and n_right == 0x007e101f
         and p.where(n_left) != '.text' and p.where(n_right) != '.text')
check('P2_neighbors', p2_ok,
      '0x86e0d4=%s(%s) 0x874ce0=%s(%s); both not .text'
      % (hex(n_left), p.where(n_left), hex(n_right), p.where(n_right)))

# ---------- 6. 任务 B：一次性流式反汇编 .text + 消费者定位 ----------
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md = Cs(CS_ARCH_X86, CS_MODE_32)
CODE = RAW[TEXT['rawptr']:TEXT['rawptr'] + TEXT['rawsize']]
RANGES = [(DATA['lo'] + 4 * a, DATA['lo'] + 4 * b) for a, b in HUGE]
RANGES.sort()
hits = [[] for _ in RANGES]
SHIFT = 0x10000000
n3_hits = 0
insn_count = 0
imm_token_count = 0
P3_TARGETS = {0x4012a9, 0x4012ab, 0x4012ad}
covered_p3 = set()
CHUNK = 65536
hexpat = re.compile(r'(?<![0-9a-zA-Z_])0x[0-9a-fA-F]+')
tdis = time.time()
for off in range(0, len(CODE), CHUNK):
    chunk = CODE[off:off + CHUNK]
    base_va = TEXT['lo'] + off
    for site, size, mnem, op in md.disasm_lite(chunk, base_va):
        insn_count += 1
        if site in P3_TARGETS:
            covered_p3.add(site)
        if not op:
            continue
        for tok in hexpat.findall(op):
            imm_token_count += 1
            v = int(tok, 16)
            for ri, (sa, ea) in enumerate(RANGES):
                if sa <= v <= ea:
                    hits[ri].append({'site_va': hex(site), 'site_va_int': site,
                                     'mnemonic': mnem, 'op_str': op,
                                     'value': hex(v), 'segment': hex(sa),
                                     'segment_int': sa})
            if (RANGES[0][0] + SHIFT) <= v <= (RANGES[0][1] + SHIFT):
                n3_hits += 1
    chunk = None
disasm_elapsed = time.time() - tdis
log('DISASM .text lite chunks=%d insns=%d imm_tokens=%d elapsed=%.2fs'
    % ((len(CODE) + CHUNK - 1) // CHUNK, insn_count, imm_token_count, disasm_elapsed))

consumer = []
for ri, (sa, ea) in enumerate(RANGES):
    hs = hits[ri]
    consumer.append({
        'segment': hex(sa), 'segment_end': hex(ea),
        'in_known_sequence': (sa == 0x86e0d8),
        'hit_count': len(hs), 'first20': hs[:20],
    })
    log('CONSUMER segment=%s end=%s hits=%d known=%s'
        % (hex(sa), hex(ea), len(hs), sa == 0x86e0d8))
    for h in hs[:20]:
        log('  %s %-8s %-60s imm=%s' % (h['site_va'], h['mnemonic'], h['op_str'], h['value']))

known_hits = next((h['hit_count'] for h in consumer if h['segment'] == hex(0x86e0d8)), 0)
log('KNOWN_SEGMENT_IMM32_HITS %d' % known_hits)

# ---------- 7. 正控 P3：3 条真实 .text 指令，确认扫描覆盖 ----------
p3 = []
base, off = 0x4012a9, p.r2o(0x4012a9)
for _ in range(3):
    ins = next(md.disasm(RAW[off:off + 32], base, count=1))
    p3.append({'va': hex(ins.address), 'mnemonic': ins.mnemonic, 'op_str': ins.op_str})
    base, off = ins.address + ins.size, p.r2o(ins.address + ins.size)
p3_ok = ([x['va'] for x in p3] == ['0x4012a9', '0x4012ab', '0x4012ad']
         and insn_count > 0 and len(covered_p3) == 3)
check('P3_text_coverage', p3_ok,
      'insns=%d decoded=%s covered_in_linear_scan=%s'
      % (insn_count, p3, sorted(hex(x) for x in covered_p3)))

# ---------- 8. 负控 N3 ----------
check('N3_shifted_range', n3_hits == 0,
      'shift=0x%x range=[0x%x,0x%x] hits=%d' % (SHIFT, 0x86e0d8 + SHIFT, 0x874cdc + SHIFT, n3_hits))

# ---------- 9. 汇总 + 输出 ----------
negatives = [a for a in ASSERTS if a['name'].startswith('N')]
fails = [a for a in ASSERTS if not a['pass']]
log('ASSERT total=%d negatives=%d FAIL=%d' % (len(ASSERTS), len(negatives), len(fails)))
log('FILE size=%d sha256[:16]=%s elapsed_total=%.2fs' % (FILE_SIZE, SHA16, time.time() - t0))

result = {
    'card': 'S1042',
    'file': {'size': FILE_SIZE, 'sha256_16': SHA16},
    'sections': {k: {'lo': hex(p.B[k]['lo']), 'hi_file': hex(p.B[k]['hi_file'])}
                 for k in ('.text', '.rdata', '.data')},
    'segments_ge32': {
        'total': len(BIG),
        'ge512_total': len(HUGE),
        'ge512_starts': [hex(DATA['lo'] + 4 * a) for a, b in HUGE],
        'segments': BIG_DESC,
    },
    'consumer': {
        'method': 'capstone 5.0.7 disasm_lite, 64KB chunks, single pass over .text',
        'insns': insn_count, 'imm_tokens': imm_token_count,
        'known_segment_hits': known_hits,
        'by_segment': consumer,
    },
    'asserts': ASSERTS,
    'negative_controls': [a['name'] for a in negatives],
    'fail_count': len(fails),
    'timing': {'disasm_sec': round(disasm_elapsed, 2), 'total_sec': round(time.time() - t0, 2)},
}
with open(OUTDIR + '/m72.json', 'w') as f:
    json.dump(result, f, indent=2, ensure_ascii=False)
with open(OUTDIR + '/m72.out', 'w') as f:
    f.write('\n'.join(log_lines + ['DONE']) + '\n')
log('DONE')
