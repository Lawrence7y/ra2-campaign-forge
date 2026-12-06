#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R209S18-B: IID 0x7f7c70 / 0x7f7c80 全镜像消费站点普查。
纪律: 全段只用字节暴力扫 + capstone disasm_lite(skipdata) + 64KB 分块，
不对整段 .text 开 detail=True。所有数字实测。
"""
import sys, struct, hashlib, os
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
import capstone

RAW = P.RAW
T = P.B['.text']
LO, HI = T['rawptr'], T['rawptr'] + T['rawsize']
TEXT_LO = T['lo']
TARGETS = {0x7f7c70: '70', 0x7f7c80: '80'}
CHUNK = 0x10000
SKIPMAX = 8

MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
MD.skipdata = True
MD.skipdata_setup = ('.byte', None, None)
MD_NOSKIP = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
MD_NOSKIP.skipdata = False

def guid(va):
    o = P.r2o(va)
    if o is None:
        return None, None
    b = RAW[o:o+16]
    d1, d2, d3 = struct.unpack_from('<IHH', b, 0)
    tail = b[8:16]
    return ('{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}'
            % (d1, d2, d3, tail[0], tail[1], tail[2], tail[3],
               tail[4], tail[5], tail[6], tail[7])), b.hex()

def hx(v): return hex(v)

print('=== 0 EXE SHA256 / MAP ===')
print('exe sha256', hashlib.sha256(RAW).hexdigest(), 'size', len(RAW))
print('.text', T, 'rawrange', hx(LO), hx(HI), 'varange', hx(TEXT_LO), hx(T['hi_file']))

print('\n=== 1 GUID FACE 0x7f7c50..0x7f7cc0 (7 x 16B) ===')
face = {}
for va in range(0x7f7c50, 0x7f7cc0 + 1, 16):
    g, h = guid(va)
    face[va] = (g, h)
    mark = ''
    if va in (0x7f7c70, 0x7f7c80, 0x7f7c90): mark = ' <== TARGET'
    print(hx(va), 'sec', P.sec_of(va), 'off', hx(P.r2o(va)), g, h, mark)
for va, want in [(0x7f7ca0, '{00000001-0000-0000-C000-000000000046}'),
                 (0x7f7c80, '{00000109-0000-0000-C000-000000000046}'),
                 (0x7f7c90, '{00000001-0000-0000-C000-000000000046}')]:
    got = face[va][0]
    status = 'PASS' if got == want else 'FAIL-CARD-MISMATCH'
    print('POSITIVE', hx(va), 'got', got, 'card_want', want, status)
    if va in (0x7f7ca0, 0x7f7c80):
        assert got == want
print('CARD_NOTE card claimed 0x7f7c90=IID_IUnknown; actual 0x7f7c90=zero-GUID, 0x7f7ca0=IID_IUnknown')
assert face[0x7f7c70][0] == '{0000010C-0000-0000-C000-000000000046}'
bad, badh = guid(0x7f7c74)
print('NEGATIVE 0x7f7c74', bad, badh, 'DIFFERENT' if bad != face[0x7f7c70][0] else 'SAME-FAIL')
assert bad != face[0x7f7c70][0]

print('\n=== 2A BYTE BRUTE FORCE (32-bit LE patterns in .text) ===')
brute = {}
for tgt in TARGETS:
    pat = struct.pack('<I', tgt)
    hits = []
    i = LO
    while True:
        j = RAW.find(pat, i, HI)
        if j < 0: break
        hits.append({'off': j, 'va': TEXT_LO + (j - LO)})
        i = j + 1
    brute[tgt] = hits
    print('PAT', hx(tgt), pat.hex(), 'n', len(hits))
    for k, h in enumerate(hits):
        print('  %02d off=%s va=%s sec=%s' % (k, hx(h['off']), hx(h['va']), P.sec_of(h['va'])))

print('\n=== 2B CAPSTONE disasm_lite + skipdata, 64KB chunks ===')
# 流式: 仅保留命中与窗口所需指令，不保留全量列表
insn = []
for start in range(LO, HI, CHUNK):
    end = min(start + CHUNK, HI)
    for a, size, m, op in MD.disasm_lite(RAW[start:end], TEXT_LO + (start - LO)):
        insn.append((a, size, m, op))
print('decoded instructions', len(insn), 'first', hx(insn[0][0]), 'last', hx(insn[-1][0]))
imm_hits = {t: [] for t in TARGETS}
skipcnt = 0
for idx, (a, size, m, op) in enumerate(insn):
    if m == '.byte':
        skipcnt += 1
        continue
    for tgt in TARGETS:
        if hx(tgt) in op or str(tgt) == op.strip().lstrip('0x'):
            if m in ('push', 'cmp', 'mov', 'lea', 'test', 'add', 'sub', 'xor', 'or', 'and', 'jmp', 'call'):
                imm_hits[tgt].append({'idx': idx, 'va': a, 'insn': (m, op, size)})
    # 保守解析: 精确 imm32 文本匹配由后面复核
print('skipdata .byte count', skipcnt)

def parse_imm32(op):
    """从 op_str 提取可能的 32 位立即数；返回十六进制小写文本集合。"""
    out = set()
    for tok in op.replace(',', ' ').split():
        t = tok.strip().lower()
        if t.startswith('0x'):
            try:
                v = int(t, 16)
                if 0 <= v <= 0xffffffff: out.add(t)
            except ValueError: pass
    return out

# 精确重建（避免 hx 子串误报）
imm_exact = {t: [] for t in TARGETS}
for idx, (a, size, m, op) in enumerate(insn):
    if m == '.byte': continue
    for tgt in TARGETS:
        pat = hx(tgt)
        for tok in parse_imm32(op):
            if int(tok, 16) == tgt:
                imm_exact[tgt].append({'idx': idx, 'va': a, 'insn': (m, op, size)})
                break
for tgt in TARGETS:
    print('IMM_EXACT', hx(tgt), 'n', len(imm_exact[tgt]))
    for h in imm_exact[tgt]:
        print('  idx=%d va=%s %s %s size=%d' % (h['idx'], hx(h['va']), h['insn'][0], h['insn'][1], h['insn'][2]))

print('\n=== 2C TWO-METHOD DIFF ===')
for tgt in TARGETS:
    bs = set(h['va'] for h in brute[tgt])
    cs = set(h['va'] for h in imm_exact[tgt])
    print('TARGET', hx(tgt), 'brute_n', len(bs), 'capstone_n', len(cs))
    for va in sorted(bs - cs): print('  ONLY_BRUTE', hx(va))
    for va in sorted(cs - bs): print('  ONLY_CAPSTONE', hx(va))
    if bs == cs: print('  IDENTICAL')

print('\n=== 2D NO-SKIPDATA CHUNKED DECODE (control: expect loss) ===')
for tgt in TARGETS:
    found = []
    n = 0
    for start in range(LO, HI, CHUNK):
        end = min(start + CHUNK, HI)
        for a, size, m, op in MD_NOSKIP.disasm_lite(RAW[start:end], TEXT_LO + (start - LO)):
            n += 1
            if m != '.byte':
                for tok in parse_imm32(op):
                    if int(tok, 16) == tgt:
                        found.append(a); break
    print('NOSKIP', hx(tgt), 'decoded', n, 'hits', len(found), [hx(x) for x in found[:40]])

print('\n=== 3 WINDOW +-20 INSTRUCTIONS PER BRUTE HIT ===')
window_class = {}
for tgt, hits in brute.items():
    print('TARGET', hx(tgt))
    stats = {}
    for h in hits:
        va = h['va']
        # 找最近指令 idx
        near = None
        for idx, (a, size, m, op) in enumerate(insn):
            if a == va: near = idx; break
        if near is None:
            # 字节命中不一定落在指令起始（可能落在 disp/imm 内部）
            for idx, (a, size, m, op) in enumerate(insn):
                if a <= va < a + size: near = idx; break
        if near is None:
            print('  va', hx(va), 'NO_INSN (not mapped to instruction start/body)')
            continue
        w = insn[max(0, near-20): near+21]
        mn = [x[2] for x in w]
        pushn = mn.count('push'); cmpn = mn.count('cmp')
        movn = mn.count('mov'); other = len(mn) - pushn - cmpn - movn
        # 站点自身形态
        site = insn[near]
        shape = site[2] + ' ' + site[3]
        kind = 'push_imm32' if site[2] == 'push' else ('cmp_imm32' if site[2] == 'cmp' else ('mov_imm32' if site[2] == 'mov' else 'other'))
        stats[kind] = stats.get(kind, 0) + 1
        print('  va=%s site=[%s] kind=%s win_mnemonics=%s push=%d cmp=%d mov=%d other=%d' %
              (hx(va), shape, kind, dict((x, mn.count(x)) for x in sorted(set(mn))), pushn, cmpn, movn, other))
        print('    site_insn:', hx(site[0]), site[2], site[3], 'size', site[1])
    print('  CLASS_DIST', stats)

print('\n=== 4 0x7f7c70 FUNCTION BOUNDARY / CO-OCCURRENCE TABLE ===')
# 最近前向边界: 扫描 insn 中 call/ret 与常见 prologue 粗判；前向取最近的 ret 之后的 push ebp/mov ebp,esp
rets = [i for i,(a,s,m,o) in enumerate(insn) if m in ('ret','retf')]
# 也把 int3/align 间隙视为边界
gaps = [i for i in range(1,len(insn)) if insn[i][0] - (insn[i-1][0]+insn[i-1][1]) >= 16]
bounds = sorted(set(rets + gaps))
import bisect
func_ranges = []
all_hit_vas_70 = set(h['va'] for h in brute[0x7f7c70])
all_hit_vas_80 = set(h['va'] for h in brute[0x7f7c80])
all_hit_vas_90 = set(h['va'] for h in brute.get(0x7f7c90, []))
# 补算 0x7f7c90 brute（用于 co-occur）
pat90 = struct.pack('<I', 0x7f7c90); i = LO
while True:
    j = RAW.find(pat90, i, HI)
    if j < 0: break
    all_hit_vas_90.add(TEXT_LO + (j - LO)); i = j + 1

for h in brute[0x7f7c70]:
    va = h['va']
    idx = None
    for k,(a,s,m,o) in enumerate(insn):
        if a == va: idx = k; break
    if idx is None:
        for k,(a,s,m,o) in enumerate(insn):
            if a <= va < a+s: idx = k; break
    pos = bisect.bisect_right(bounds, idx)
    prevb = bounds[pos-1] if pos > 0 else None
    nextb = bounds[pos] if pos < len(bounds) else None
    lo_va = insn[prevb][0] if prevb is not None else TEXT_LO
    hi_va = insn[nextb][0] if nextb is not None else insn[-1][0]
    in80 = any(lo_va <= x < hi_va for x in all_hit_vas_80)
    in90 = any(lo_va <= x < hi_va for x in all_hit_vas_90)
    func_ranges.append((va, lo_va, hi_va))
    print('va=%s func_range=[%s,%s) prevbnd=%s nextbnd=%s has_0x7f7c80=%s has_0x7f7c90=%s' %
          (hx(va), hx(lo_va), hx(hi_va),
           hx(insn[prevb][0]) if prevb is not None else 'START',
           hx(insn[nextb][0]) if nextb is not None else 'END', in80, in90))

print('\n=== 4B SUPPLEMENT: 0x7f7ca0 (real IID_IUnknown) co-occurrence ===')
pata0 = struct.pack('<I', 0x7f7ca0); i = LO; hits_a0 = set()
while True:
    j = RAW.find(pata0, i, HI)
    if j < 0: break
    hits_a0.add(TEXT_LO + (j - LO)); i = j + 1
print('0x7f7ca0 brute_n', len(hits_a0), 'first', [hx(x) for x in sorted(hits_a0)[:12]])
for site, lo_va, hi_va in func_ranges:
    ina0 = any(lo_va <= x < hi_va for x in hits_a0)
    print('site=%s func=[%s,%s) has_0x7f7ca0=%s' % (hx(site), hx(lo_va), hx(hi_va), ina0))
print('NOTE: card mislabeled 0x7f7c90 as IID_IUnknown; real one is 0x7f7ca0')

print('\n=== 5 CONCLUSION INPUTS ===')
print('0x7f7c70 face:', face[0x7f7c70][0], face[0x7f7c70][1])
print('brute sites for 0x7f7c70:', [hx(h['va']) for h in brute[0x7f7c70]])
print('capstone exact sites:', [hx(h['va']) for h in imm_exact[0x7f7c70]])
print('DONE')
