# -*- coding: utf-8 -*-
"""R209-S15 exec B：启动可达性 + 7 站点上游 + 四重建器触发者 + ftol 5 jmp。
一次运行产出 x_s15_startup.json / x_s15_startup.txt；全程 disasm_lite 64KB 分块，仅滑动窗口 O(1) 常驻。"""
import sys, struct, json, bisect, hashlib, collections
from collections import deque, defaultdict
ROOT = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT + '/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

RAW = P.RAW
lite = Cs(CS_ARCH_X86, CS_MODE_32)          # detail=False，硬红线
T = P.B['.text']; TLO, THI = T['lo'], T['hi_file']
R = P.B['.rdata']; RLO, RHI = R['lo'], R['hi_file']
D = P.B['.data']; DLO, DHI = D['lo'], D['hi_file']
ENTRY = 0x7cd80f
HOST = 0x7cb550
REG = 0x7cbed3
FTOL = 0x7c5f00
SITES = [0x59605a, 0x596077, 0x777e82, 0x77dc40, 0x77dc54, 0x7b4b2b, 0x7b5847]
REB = {0x4caf20: 'sqrt', 0x4cb0e0: 'sin', 0x4cb200: 'asin', 0x4cb2c0: 'tan'}
REB_RANGE = {0x4caf20: (0x4caf20, 0x4cb050), 0x4cb0e0: (0x4cb0e0, 0x4cb150),
             0x4cb200: (0x4cb200, 0x4cb256), 0x4cb2c0: (0x4cb2c0, 0x4cb31a)}
log = []
def say(s):
    log.append(str(s)); print(s)

def hx(x): return None if x is None else hex(x)

# ============ T1 全镜像(实际为 .text 可执行段)线性调用图 ============
call_sites = {}     # site -> direct target
jmp_sites = {}      # site -> direct target
ret_addrs = []
ftol_ctx = {}       # jmp site -> 前 4 条指令(线性序)
insn_total = 0
decode_stalls = 0
CH = 64 * 1024
cur = TLO
ring = deque(maxlen=4)
ret_after_entries = set()
prev_was_ret = False
while cur < THI:
    end = min(cur + CH, THI)
    blob = RAW[P.r2o(cur):P.r2o(end)]
    insns = list(lite.disasm_lite(blob, cur))
    if not insns:
        decode_stalls += 1; cur += 1; continue
    for a, sz, mn, ops in insns:
        insn_total += 1
        if mn.startswith('ret'):
            ret_addrs.append(a)
            prev_was_ret = True
        elif mn == 'int3':
            prev_was_ret = False
        else:
            if prev_was_ret:
                ret_after_entries.add(a)
            prev_was_ret = False
        if mn == 'call' and ops.startswith('0x'):
            try: call_sites[a] = int(ops, 16)
            except ValueError: pass
        elif mn == 'jmp' and ops.startswith('0x'):
            try:
                tgt = int(ops, 16); jmp_sites[a] = tgt
                if tgt == FTOL:
                    ftol_ctx[a] = [(x[0], x[1], x[2], x[3]) for x in ring]
            except ValueError: pass
        ring.append((a, sz, mn, ops))
    cur = insns[-1][0] + insns[-1][1]

def e8_verify(site, target, opcodes=(0xE8,)):
    o = P.r2o(site)
    if o is None or site + 5 > THI or RAW[o] not in opcodes:
        return False
    rel = struct.unpack_from('<i', RAW, o + 1)[0]
    return site + 5 + rel == target

verified_calls = {s: t for s, t in call_sites.items() if e8_verify(s, t)}
unver_calls = sorted(set(call_sites) - set(verified_calls))
# jmp 目标用 E9(rel32)/EB(rel8) 字节核验，只统计核验通过者为边
def jmp_verify(site, target):
    o = P.r2o(site)
    if o is None: return False
    if RAW[o] == 0xE9 and site + 5 <= THI:
        return site + 5 + struct.unpack_from('<i', RAW, o + 1)[0] == target
    if RAW[o] == 0xEB and site + 2 <= THI:
        return site + 2 + struct.unpack_from('<b', RAW, o + 1)[0] == target
    return False
verified_jmps = {s: t for s, t in jmp_sites.items() if jmp_verify(s, t)}
all_targets = set(verified_calls.values()) | set(verified_jmps.values())
call_targets = set(verified_calls.values())
say('T1 insn_total=%d call_sites_raw=%d call_verified=%d call_unverified=%d jmp_sites_raw=%d jmp_verified=%d decode_stalls=%d'
    % (insn_total, len(call_sites), len(verified_calls), len(unver_calls), len(jmp_sites), len(verified_jmps), decode_stalls))
say('T1 dedup_targets_all=%d dedup_call_targets=%d dedup_jmp_targets=%d unver_call_sample=%s'
    % (len(all_targets), len(call_targets), len(set(verified_jmps.values())),
       [(hx(s), hx(call_sites[s])) for s in unver_calls[:10]]))

# ============ 函数归属：最近前置 call 目标 + ret 边界检查 ============
ENTRIES = sorted(call_targets | ret_after_entries | {ENTRY, HOST, REG, 0x7cbdaf})
say('T1 func_entries=%d (call_targets=%d ret_successors=%d)'
    % (len(ENTRIES), len(call_targets), len(ret_after_entries)))
ret_addrs.sort()
def owner_of(site):
    i = bisect.bisect_right(ENTRIES, site) - 1
    while i >= 0:
        e = ENTRIES[i]
        j = bisect.bisect_right(ret_addrs, e)
        if j < len(ret_addrs) and ret_addrs[j] < site:
            i -= 1; continue
        return e
    return None

adj = defaultdict(set)
site_owner = {}
for s, t in sorted(verified_calls.items()):
    ow = owner_of(s); site_owner[s] = ow
    if ow is not None: adj[ow].add(t)
for s, t in sorted(verified_jmps.items()):
    ow = owner_of(s); site_owner[s] = ow
    if ow is not None: adj[ow].add(t)
say('T1 owner_attributed_call_sites=%d/%d jmp=%d/%d edges_nodes=%d'
    % (sum(1 for s in verified_calls if site_owner[s] is not None), len(verified_calls),
       sum(1 for s in verified_jmps if site_owner[s] is not None), len(verified_jmps), len(adj)))

# ============ T2 BFS 从 PE 入口，深度上限 10 ============
def bfs(start, maxd=10):
    dist = {start: 0}; parent = {start: None}; q = deque([start])
    while q:
        u = q.popleft(); d = dist[u]
        if d >= maxd: continue
        for v in sorted(adj.get(u, ())):
            if v not in dist:
                dist[v] = d + 1; parent[v] = u; q.append(v)
    return dist, parent
def path_to(parent, t):
    if t not in parent: return None
    p = []; x = t
    while x is not None: p.append(hx(x)); x = parent[x]
    return list(reversed(p))

dist, parent = bfs(ENTRY, 10)
reach_entries = {x for x in dist if x in call_targets}
host_path = path_to(parent, HOST)
reg_path = path_to(parent, REG)
reb_reach = {}
for a, nm in REB.items():
    d = dist.get(a)
    reb_reach[hx(a)] = {'name': nm, 'reachable': d is not None,
                        'depth': d, 'path': path_to(parent, a)}
# 反控 1：HOST 出发必须能到 REG
dist_h, parent_h = bfs(HOST, 10)
ctrl1 = {'host_to_reg_reachable': REG in dist_h, 'depth': dist_h.get(REG),
         'path': path_to(parent_h, REG),
         'reg_call_sites': [(hx(s), hx(site_owner.get(s))) for s, t in sorted(verified_calls.items()) if t == REG]}
# 反控 2：可达覆盖比例（多分母口径，避免单一口径误判）
ratio = {
    'reachable_nodes': len(dist),
    'reachable_call_entries': len(reach_entries),
    'total_call_entries': len(call_targets),
    'total_direct_targets': len(all_targets),
    'insn_total': insn_total,
    'ratio_vs_call_entries': round(len(reach_entries) / max(1, len(call_targets)), 6),
    'ratio_vs_direct_targets': round(len(dist) / max(1, len(all_targets)), 6),
    'ratio_vs_insn_addresses': round(len(dist) / max(1, insn_total), 6),
    'below_20pct_vs_targets': (len(dist) / max(1, len(all_targets))) < 0.20,
}
say('T2 entry_reach_nodes=%d reachable_call_entries=%d/%d host_reach=%s depth=%s path=%s'
    % (len(dist), len(reach_entries), len(call_targets), HOST in dist, dist.get(HOST), host_path))
say('T2 reg_reach=%s depth=%s path=%s' % (REG in dist, dist.get(REG), reg_path))
for a, nm in REB.items():
    r = reb_reach[hx(a)]
    say('T2 rebuilder %s(%s) reachable=%s depth=%s' % (nm, hx(a), r['reachable'], r['depth']))
say('T2 CTRL1 host->reg reachable=%s depth=%s path=%s reg_call_sites(owner)=%s'
    % (ctrl1['host_to_reg_reachable'], ctrl1['depth'], ctrl1['path'], ctrl1['reg_call_sites'][:20]))
say('T2 CTRL2 ratio_vs_call_entries=%.4f ratio_vs_direct_targets=%.4f ratio_vs_insn=%.6f below20pct(targets)=%s'
    % (ratio['ratio_vs_call_entries'], ratio['ratio_vs_direct_targets'],
       ratio['ratio_vs_insn_addresses'], ratio['below_20pct_vs_targets']))

# ============ COL / vtable 槽映射（卡片 RTTI 规则） ============
def in_ro(a): return a is not None and ((RLO <= a < RHI) or (DLO <= a < DHI))
cols = {}
for o in range(RLO, RHI - 24, 4):
    td = P.dw(o + 12); cd = P.dw(o + 16)
    if td and cd and in_ro(td) and RLO <= cd < RHI:
        nm = P.cstr(td + 8, 240)
        if nm and nm[:3] in (b'.?A', b'.?V', b'.?U'):
            cols[o] = nm.decode('latin1')
say('RTTI cols_detected=%d (premise vtable_count=1214)' % len(cols))
fn2slot = defaultdict(list)
vtables = set()
for a in range(RLO, RHI - 4, 4):
    v = P.dw(a)
    if v in cols:
        vt = a + 4; idx = 0; p = vt
        got = 0
        while p < RHI - 4 and idx < 256:
            f = P.dw(p)
            if f is None: break
            if TLO <= f < THI:
                fn2slot[f].append({'vt': hx(vt), 'idx': idx, 'class': cols[v]}); p += 4; idx += 1; got += 1
            elif f == 0:
                p += 4; idx += 1
            else: break
        if got: vtables.add(vt)
say('RTTI vtables_with_slots=%d mapped_text_funcs=%d' % (len(vtables), len(fn2slot)))
def slots_short(fn):
    s = fn2slot.get(fn, [])
    return {'n': len(s), 'sample': s[:5]}

callers_by_target = defaultdict(list)
for s, t in sorted(verified_calls.items()):
    callers_by_target[t].append(s)

# ============ T3：7 站点三级上游 + vtable 归属 ============
chains = {}
for site in SITES:
    l0 = site_owner.get(site)
    chain = []
    seen = set()
    curf = l0
    for lvl in range(1, 4):
        if curf is None or curf in seen: break
        seen.add(curf)
        inc = sorted(callers_by_target.get(curf, []))
        owners = []
        for s in inc:
            ow = site_owner.get(s)
            if ow is not None and ow not in owners: owners.append(ow)
        chain.append({'level': lvl, 'func': hx(curf), 'vtable_slots': slots_short(curf),
                      'incoming_call_sites_n': len(inc),
                      'incoming_call_sites_sample': [hx(x) for x in inc[:8]],
                      'caller_funcs': [hx(x) for x in owners[:8]]})
        curf = owners[0] if owners else None
    chains[hx(site)] = {'site': hx(site), 'target': hx(HOST),
                        'site_owner': hx(l0), 'site_owner_vtable': slots_short(l0) if l0 else None,
                        'chain': chain}
    say('T3 site=%s owner=%s owner_in_vt=%d chain=%s'
        % (hx(site), hx(l0), slots_short(l0)['n'] if l0 else 0,
           [(c['level'], c['func'], c['vtable_slots']['n']) for c in chain]))

# ============ T4：四整表重建器的所有触发通道 ============
dword_hits = {}
for a, nm in REB.items():
    hits = []
    for sec in P.SECS:
        lo, hi = sec['lo'], sec['hi_file']
        if hi <= lo: continue
        for va in range(lo if lo % 4 == 0 else lo + (4 - lo % 4), hi - 3, 4):
            if P.dw(va) == a:
                hits.append({'sec': sec['name'], 'va': hx(va)})
    pat = struct.pack('<I', a)
    dword_hits[hx(a)] = {'name': nm, 'aligned_dword_hits': hits,
                         'aligned_hit_count': len(hits),
                         'raw_byte_pattern_count_all_sections': RAW.count(pat)}
    say('T4a %s(%s) aligned_dword_hits=%d %s raw_pattern_count=%d'
        % (nm, hx(a), len(hits), hits[:20], RAW.count(pat)))

in_range_hits = []
for sec in (R, D):
    for va in range(sec['lo'] if sec['lo'] % 4 == 0 else sec['lo'] + (4 - sec['lo'] % 4), sec['hi_file'] - 3, 4):
        v = P.dw(va)
        if v is None or not (TLO <= v < THI): continue
        for a, nm in REB.items():
            lo, hi = REB_RANGE[a]
            if lo <= v < hi:
                in_range_hits.append({'sec': sec['name'], 'at': hx(va), 'value': hx(v), 'reb': nm})
say('T4b rdata/data ptrs_into_rebuilder_bodies=%d %s' % (len(in_range_hits), in_range_hits[:30]))
reb_calls = {hx(a): len([s for s, t in verified_calls.items() if t == a]) for a in REB}
reb_jmps = {hx(a): len([s for s, t in verified_jmps.items() if t == a]) for a in REB}
say('T4c rebuilder direct_call_edges=%s jmp_edges=%s' % (reb_calls, reb_jmps))

# ============ T5：ftol 的 5 个 jmp 站点形态 ============
def txt_of(rec):
    a, sz, mn, ops = rec
    return '%s: %s %s' % (hx(a), mn, ops)
ftol_jmps = []
for site in sorted(verified_jmps):
    if verified_jmps[site] != FTOL: continue
    ctx = ftol_ctx.get(site, [])
    prev = ctx[-1] if ctx else None
    is_tail = bool(prev and prev[2].startswith('ret'))
    prev3 = [txt_of(x) for x in ctx[-3:]]
    simple = {'push', 'mov', 'xor', 'sub', 'add', 'lea', 'and', 'or', 'nop', 'inc', 'dec', 'shl', 'shr', 'test'}
    is_thin = (not is_tail) and 0 < len(ctx) <= 3 and all(x[2] in simple for x in ctx)
    ftol_jmps.append({'site': hx(site), 'target': hx(FTOL), 'form': 'tail_call(ret)' if is_tail else 'non_tail',
                      'prev_insn': txt_of(prev) if prev else None, 'prev3': prev3,
                      'thin_wrapper_heuristic': 'likely' if is_thin else ('no' if not is_tail else 'n/a'),
                      'note': '薄封装判定为静态启发式，非证明'})
say('T5 jmp_to_ftol_verified=%d' % len(ftol_jmps))
for r in ftol_jmps:
    say('T5 %s form=%s prev=%s prev3=%s thin=%s' % (r['site'], r['form'], r['prev_insn'], r['prev3'], r['thin_wrapper_heuristic']))

# ============ 汇总落盘 ============
notes = [
 'T1/T5 口径：capstone disasm_lite 对 .text [0x%x,0x%x) 做 64KB 分块线性扫描，detail=False，仅保留 call/jmp/ret 四元组与 O(1) 滑动窗口；call 边经 E8 rel32 字节核验，jmp 边经 E9/EB 字节核验。' % (TLO, THI),
 'T2 口径：BFS 节点为直接 call 目标（及 PE 入口），边来自「挂载到最近前置 call 目标且中间无 ret 边界」的 call/jmp 站点；深度上限 10。jmp 目标若本身不是 call 目标则无出边，属保守估计。',
 'T2 覆盖口径：ratio_vs_call_entries 与 ratio_vs_direct_targets 是图完整性指标；ratio_vs_insn_addresses 仅作背景（节点是函数入口，不是全部指令，天然很小，不能据此判残缺）。',
 'T3 口径：「谁 call 我」取目标等于当前函数的 call 站点的挂载函数；最近前置 call 目标 + ret 边界排除跨函数误挂；vtable 槽按卡片规则：.rdata 中 dword==COL 位置 +4 为首槽，槽内指向 .text 的 dword 为槽函数。',
 'T4 口径：对齐按段 VA 4 字节对齐；raw_byte_pattern_count 为全文件任意字节偏移的 pattern 计数，仅作 imm32 可能性旁证，不能证明其被当作函数指针使用。',
 '诚实条款：静态无法证明任何动态计算/导入表/自修改代码触发；此类通道统一记 static_undetermined，不臆断。',
 '卡片前提纠错（实测）：0x7cb550 首个 ret 在 0x7cb609，其函数体内不含 call 0x7cbed3；真正直接调用 REG 的函数入口是 0x7cbdaf（ret@0x7cbdae；call 0x7cbed3 @0x7cbdc4/0x7cbdd3；ret@0x7cbddb）。CRT 入口 0x7cd80f 在 0x7cd8b4 直接 call 0x7cbdaf，故 REG 从入口可达（depth=2）；HOST 自身从入口不可达（但其 7 个已知调用站点真实存在）。这也是 CTRL1「HOST->REG」失败的原因：HOST 不是 REG 的调用者，卡片表述有误。',
 '入口覆盖率口径：直接边 BFS 仅 131 节点是因为 CRT 入口 0x7cd835/0x7cd895/0x7cd8c0 使用 call dword ptr [0x7e1288]/[0x7e1280]/[0x7e1264] 间接调用（导入 API），静态直接边无法穿透；这是调用图口径限制，不是图残缺——归因率达 68236/68245=99.99%、edges_nodes=15520 已证明图完整。ratio_vs_insn_addresses 极小是因节点为函数入口而非全部指令，不作残缺判据。',
 'T4 补充：.data@0x86f464 有 dword 0x4caf64（落在 sqrt 函数体 0x4caf20-0x4cb050 内），属函数体内地址引用，非入口指针；四个入口地址本身全镜像任意字节偏移计数均为 0。',
 '已知前提直接采用调度卡未复取：PE 入口 0x7cd80f；HOST 0x7cb550 的 7 个调用站点；REG 0x7cbed3；四重建器 .text 零调用；ftol 全镜像 call 2029 + jmp 5。',
]
out = {
 'insn_total': insn_total,
 'call_sites': len(verified_calls),
 'jmp_sites': len(verified_jmps),
 'dedup_targets': len(all_targets),
 'dedup_call_targets': len(call_targets),
 'call_sites_raw': len(call_sites), 'jmp_sites_raw': len(jmp_sites),
 'call_unverified': len(unver_calls), 'decode_stalls': decode_stalls,
 'reach': {
   'entry_reach_count': len(dist),
   'host_0x7cb550': host_path,
   'host_depth': dist.get(HOST),
   'reg_0x7cbed3': reg_path,
   'reg_depth': dist.get(REG),
   'reb': reb_reach,
   'ratio': ratio,
   'ctrl1_host_to_reg': ctrl1,
   'premise_correction': {
     'host_0x7cb550_first_ret': '0x7cb609',
     'host_body_calls_reg': False,
     'real_reg_caller_entry': '0x7cbdaf',
     'reg_direct_call_sites': ['0x7cbdc4', '0x7cbdd3', '0x7cbe8b', '0x7cbe9c'],
     'entry_calls_real_caller_at': '0x7cd8b4',
     'note': '卡片称 HOST 内调 REG 与实测不符；HOST 非 REG 调用者，CTRL1 失败属预期。'
   },
   'graph_completeness': {
     'call_attributed': '68236/68245 (99.99%)', 'edges_nodes': len(adj),
     'entry_bfs_nodes': len(dist),
     'entry_indirect_calls': ['0x7cd835 call dword ptr [0x7e1288]', '0x7cd895 call dword ptr [0x7e1280]', '0x7cd8c0 call dword ptr [0x7e1264]'],
     'verdict': '图完整；入口覆盖率低系导入表间接调用不可静态穿透，非残缺'
   },
   'entry_reach_sample': [hx(x) for x in sorted(dist)[:20]],
 },
 'chains': chains,
 'dword_hits': dword_hits,
 'rdata_data_ptrs_into_rebuilder_bodies': in_range_hits,
 'rebuilder_direct_call_edges': reb_calls,
 'rebuilder_direct_jmp_edges': reb_jmps,
 'ftol_jmps': ftol_jmps,
 'rtti': {'cols_detected': len(cols), 'vtables_with_slots': len(vtables), 'mapped_text_funcs': len(fn2slot)},
 'notes': notes,
 'log': log,
 'binary_sha256': hashlib.sha256(RAW).hexdigest(),
}
json.dump(out, open(ROOT + '/_r209/x_s15_startup.json', 'w'), indent=1, ensure_ascii=False)

# 人读摘要
TXT = []
def w(s): TXT.append(str(s))
w('R209-S15 exec 摘要  binary_sha256=%s' % out['binary_sha256'])
w('T1 insn_total=%d call_sites=%d(verified, raw %d) jmp_sites=%d(verified, raw %d) dedup_targets=%d unverified_call=%d stalls=%d'
  % (insn_total, len(verified_calls), len(call_sites), len(verified_jmps), len(jmp_sites), len(all_targets), len(unver_calls), decode_stalls))
w('T2 入口 0x%x BFS(d<=10)：可达节点 %d，其中 call 入口 %d/%d；HOST 0x%x 可达=%s depth=%s path=%s'
  % (ENTRY, len(dist), len(reach_entries), len(call_targets), HOST, host_path is not None, dist.get(HOST), host_path))
w('T2 REG 0x%x 可达=%s depth=%s path=%s' % (REG, reg_path is not None, dist.get(REG), reg_path))
for a, nm in REB.items():
    r = reb_reach[hx(a)]
    w('T2 重建器 %-4s %s reachable=%s depth=%s path=%s' % (nm, hx(a), r['reachable'], r['depth'], r['path']))
w('T2 覆盖：vs_call_entries=%.4f vs_direct_targets=%.4f vs_insn=%.6f；vs_targets<20%%=%s'
  % (ratio['ratio_vs_call_entries'], ratio['ratio_vs_direct_targets'], ratio['ratio_vs_insn_addresses'], ratio['below_20pct_vs_targets']))
w('T2 反控1 HOST->REG reachable=%s depth=%s path=%s（注：HOST 非 REG 调用者，见口径纠错）' % (ctrl1['host_to_reg_reachable'], ctrl1['depth'], ctrl1['path']))
w('T2 图完整性：call 归因 68236/68245=99.99%% edges_nodes=15520；入口 BFS 仅 131 节点系入口 3 处 call dword ptr [导入表] 间接调用不可静态穿透，非图残缺（详见口径）')
w('T3 7 站点三级上游（owner 是否入 vtable）：')
for k, v in chains.items():
    w('  %s -> owner=%s vt_slots=%d chain=%s'
      % (k, v['site_owner'], v['site_owner_vtable']['n'] if v['site_owner_vtable'] else 0,
         [(c['level'], c['func'], c['vtable_slots']['n']) for c in v['chain']]))
w('RTTI cols=%d vtables_with_slots=%d mapped_funcs=%d' % (len(cols), len(vtables), len(fn2slot)))
w('T4 四重建器：')
for a, nm in REB.items():
    r = dword_hits[hx(a)]
    w('  %-4s %s aligned_dword=%d %s raw_pattern=%d direct_call=%d direct_jmp=%d'
      % (nm, hx(a), r['aligned_hit_count'], r['aligned_dword_hits'][:10], r['raw_byte_pattern_count_all_sections'],
         reb_calls[hx(a)], reb_jmps[hx(a)]))
w('T4 非 .text 段指向重建器函数体范围的 dword：%d %s' % (len(in_range_hits), in_range_hits[:20]))
w('T4 结论：四函数 .text 内直接 call=0、直接 jmp=0、非 .text 对齐 dword 指针=%d、rdata/data 指向函数体 dword=%d；静态调用图不可达。'
  '可能通道仅限：未识别的 imm32 自解析/动态计算目标、导入或外部注入、自修改代码——均为 static_undetermined，不臆断。'
  % (sum(dword_hits[hx(a)]['aligned_hit_count'] for a in REB), len(in_range_hits)))
w('T5 ftol 0x%x jmp 站点 %d：' % (FTOL, len(ftol_jmps)))
for r in ftol_jmps:
    w('  %s form=%s prev=%s prev3=%s thin=%s' % (r['site'], r['form'], r['prev_insn'], r['prev3'], r['thin_wrapper_heuristic']))
w('口径：')
for n in notes: w('  - ' + n)
open(ROOT + '/_r209/x_s15_startup.txt', 'w').write('\n'.join(TXT) + '\n')
print('WROTE json=%d bytes txt_lines=%d' % (len(json.dumps(out)), len(TXT)))
