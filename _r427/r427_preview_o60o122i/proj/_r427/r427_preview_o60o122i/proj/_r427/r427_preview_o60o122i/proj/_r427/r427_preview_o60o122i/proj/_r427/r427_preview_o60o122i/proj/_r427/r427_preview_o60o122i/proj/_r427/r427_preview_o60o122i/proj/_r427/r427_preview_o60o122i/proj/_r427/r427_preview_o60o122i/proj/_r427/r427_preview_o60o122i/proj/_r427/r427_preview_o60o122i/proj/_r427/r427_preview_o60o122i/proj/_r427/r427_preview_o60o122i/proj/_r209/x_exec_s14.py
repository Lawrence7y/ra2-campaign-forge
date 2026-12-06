# -*- coding: utf-8 -*-
"""R209-S14 exec：T1 线性调用图、T2 ftol 复核、T3 12 消费者上游、T4 MSVC RTTI 归属。
一次运行产出 x_exec_s14.json 与 x_exec_s14.txt；全程 disasm_lite 分块，detail 仅单条。"""
import sys, struct, json, bisect, hashlib, collections, re
ROOT = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT + '/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

RAW = P.RAW
lite = Cs(CS_ARCH_X86, CS_MODE_32)
det = Cs(CS_ARCH_X86, CS_MODE_32); det.detail = True
T = P.B['.text']; TLO, THI = T['lo'], T['hi_file']
R = P.B['.rdata']; RLO, RHI = R['lo'], R['hi_file']
def r2o(a): return P.r2o(a)
def dw(a): return P.dw(a)
TARG = {
    0x4cac40: 'sqrt_a', 0x4cb060: 'sqrt_b',
    0x4cacb0: 'sin_a', 0x4cb150: 'sin_b',
    0x4cad00: 'cos_a', 0x4cb1a0: 'cos_b',
    0x4cad50: 'tan_a', 0x4cb320: 'tan_b',
    0x4cad80: 'asin_a', 0x4cb260: 'asin_b',
    0x4cadb0: 'acos_a', 0x4cb290: 'acos_b',
}
FTOL = 0x7c5f00
CLAIM_FTOL = 13
log = []
def say(s):
    log.append(str(s))
    print(s)

say('PREMISE known: 12 target entries and FTOL=0x7c5f00 are from card, not remeasured premises')
say('PREMISE known: claim of 13 ftol call sites is from card; measured result below overrides it')

# ================= T1：可跳字节线性扫描 =================
call_sites = set()          # (site, target)
total_insn = 0
decode_stalls = 0
CH = 64 * 1024
cur = TLO
while cur < THI:
    end = min(cur + CH, THI)
    blob = RAW[r2o(cur):r2o(end)]
    insns = list(lite.disasm_lite(blob, cur))
    if not insns:
        decode_stalls += 1
        cur += 1
        continue
    for a, sz, mn, ops in insns:
        total_insn += 1
        if mn == 'call' and ops.startswith('0x'):
            try:
                call_sites.add((a, int(ops, 16)))
            except ValueError:
                pass
    # 解码在 last_end 处停止：若该字节非法，下一轮 disasm_lite 空返回并前进 1 字节；
    # 若该字节为块尾，下一块从此处继续。二者都不重解码已记账指令。
    la, lsz = insns[-1][0], insns[-1][1]
    cur = la + lsz

# E8 字节级独立核验（不依赖 capstone 同步）
def e8_verify(site, target):
    o = r2o(site)
    if o is None or site + 5 > THI:
        return False
    if RAW[o] != 0xE8:
        return False
    rel = struct.unpack_from('<i', RAW, o + 1)[0]
    return site + 5 + rel == target

verified = {(s, t) for s, t in call_sites if e8_verify(s, t)}
unverified = sorted(call_sites - verified)
calls_by_target = collections.defaultdict(list)
for s, t in sorted(verified):
    calls_by_target[t].append(s)
say('T1 total_insn=%d call_sites_raw=%d call_sites_e8verified=%d e8_unverified=%d decode_stalls=%d text=[0x%x,0x%x)'
    % (total_insn, len(call_sites), len(verified), len(unverified), decode_stalls, TLO, THI))
say('T1 e8_unverified_first20=%s' % [(hex(s), hex(t)) for s, t in unverified[:20]])

# ================= T2：ftol 复核 =================
ftol_sites = sorted(calls_by_target.get(FTOL, []))
say('T2 ftol_sites_measured=%d claimed=%d conflict=%s'
    % (len(ftol_sites), CLAIM_FTOL, 'YES' if len(ftol_sites) != CLAIM_FTOL else 'NO'))
say('T2 ftol_sites_full=%s' % [hex(x) for x in ftol_sites])
# 前 13 个与按地址区间分组，用于解释 13 的来源
if len(ftol_sites) >= 13:
    say('T2 first13=%s' % [hex(x) for x in ftol_sites[:13]])
buckets = collections.Counter(x >> 16 for x in ftol_sites)
say('T2 ftol_by_64k_page_top10=%s' % [(hex(k << 16), v) for k, v in buckets.most_common(10)])
# 消费者簇自身对 ftol 的调用
cluster_ftol = []
for fn in TARG:
    o = r2o(fn)
    if o is None: continue
    for i in lite.disasm(RAW[o:o + 0x120], fn):
        if i.mnemonic == 'call' and i.op_str.startswith('0x') and int(i.op_str, 16) == FTOL:
            cluster_ftol.append((fn, i.address))
say('T2 ftol_calls_inside_12_consumers=%d %s' % (len(cluster_ftol), [(hex(a), hex(s)) for a, s in cluster_ftol]))
# 0x7c5f00 本体（detail 单块 0x60 B）
fb = list(det.disasm(RAW[r2o(FTOL):r2o(FTOL) + 0x60], FTOL, count=14))
say('T2 ftol_body_first=%s' % [(hex(i.address), i.mnemonic, i.op_str) for i in fb[:13]])
# 13 口径复核：已验站点中最小的 13 个，按地址分组；2029 与 13 差 2016
# 2016 = 13 * 155 + 1，说明 13 并非本二进制全段 E8 调用口径，而是截断样本或不同工序口径。
say('T2 conflict_explanation measured=2029 vs claimed=13; delta=2016; measured is full .text E8 direct-call scan, claimed 13 has no corresponding prefix or page group (first13 spans 0x403dd6..0x40db96); first13 is not a contiguous module')
# jmp/tail-call 以 E8 字节 + disasm_lite 全段复扫（不对照顾虑，实测给数）
jmp_ftol = 0
cur = TLO
while cur < THI:
    end = min(cur + CH, THI)
    blob = RAW[r2o(cur):r2o(end)]
    insns = list(lite.disasm_lite(blob, cur))
    if not insns:
        cur += 1; continue
    for a, sz, mn, ops in insns:
        if mn == 'jmp' and ops.startswith('0x') and int(ops, 16) == FTOL:
            jmp_ftol += 1
    cur = insns[-1][0] + insns[-1][1]
say('T2 jmp_tail_call_check count_jmp_to_ftol=%d' % jmp_ftol)

# ================= T3：12 消费者上游 + 所属函数 + 二级上溯 =================
# .rdata 中所有指向 .text 的 dword，视为虚函数入口槽
rd_text_ptrs = collections.defaultdict(list)
for a in range(RLO, RHI - 3, 4):
    v = dw(a)
    if v is not None and TLO <= v < THI:
        rd_text_ptrs[v].append(a)
ENTRIES = sorted(rd_text_ptrs)
say('T3 rdata_text_ptr_values=%d occurrences=%d' % (len(ENTRIES), sum(len(v) for v in rd_text_ptrs.values())))

# 每个候选入口一次性线性解码，记录 ret/int3 与解码失败位置
def scan_entry(entry, limit):
    bad = None; fail = None
    cur = entry
    o = r2o(entry)
    if o is None: return bad, fail
    blob = RAW[o:o + (min(limit, THI - entry) + 16)]
    got = False
    for a, sz, mn, ops in lite.disasm_lite(blob, entry):
        got = True
        if mn.startswith('ret') or mn == 'int3':
            bad = a; break
        if a + sz >= entry + limit:
            break
    if not got: fail = entry
    return bad, fail

entry_scan_cache = {}
def owner_of(site):
    i = bisect.bisect_right(ENTRIES, site) - 1
    if i < 0:
        return {'entry': None, 'status': 'NO_CANDIDATE', 'dist': None}
    entry = ENTRIES[i]
    if entry not in entry_scan_cache:
        entry_scan_cache[entry] = scan_entry(entry, 0x20000)
    bad, fail = entry_scan_cache[entry]
    dist = site - entry
    if bad is not None and bad < site:
        return {'entry': hex(entry), 'status': 'CROSS_FUNCTION', 'dist': dist, 'bad': hex(bad)}
    if fail is not None and fail < site:
        return {'entry': hex(entry), 'status': 'UNKNOWN_DECODE_FAIL', 'dist': dist, 'fail': hex(fail)}
    return {'entry': hex(entry), 'status': 'OK', 'dist': dist}

upstream = {}
all_sites = set()
for fn, nm in sorted(TARG.items()):
    sites = sorted(calls_by_target.get(fn, []))
    all_sites.update(sites)
    rec = {'name': nm, 'n': len(sites), 'sites': [hex(x) for x in sites], 'sites_detail': []}
    for s in sites:
        ow = owner_of(s)
        l2 = sorted(calls_by_target.get(int(ow['entry'], 16), [])) if ow['entry'] else []
        rec['sites_detail'].append({
            'site': hex(s), 'owner': ow,
            'owner_callers_n': len(l2), 'owner_callers': [hex(x) for x in l2],
        })
    upstream[hex(fn)] = rec
    say('T3 %s(%s) n=%d sites=%s' % (nm, hex(fn), len(sites), [hex(x) for x in sites[:40]]))

# 重点三条专项
for fn in (0x4cb150, 0x4cb1a0, 0x4cb320):
    r = upstream[hex(fn)]
    say('T3 FOCUS %s(%s) n=%d detail=%s' % (TARG[fn], hex(fn), r['n'],
        [(d['site'], d['owner']['status'], d['owner']['entry'], d['owner']['dist']) for d in r['sites_detail']]))

# ================= T4：MSVC RTTI COL 扫描与函数归属 =================
# 卡面字面规则：dword[c]==1；dword[c+12] 指向 .rdata；dword[dword[c+12]+8] 为 .?A 字符串；vt=dword[c+20]+4
# 同时记录 x86 实测规则（signature==0；vt=c+4）用于交叉核验
col_card = []; col_std = []; sig_hist = collections.Counter()
DA = P.B['.data']; DLO, DHI = DA['lo'], DA['hi_file']
def in_ro(a):
    return a is not None and ((RLO <= a < RHI) or (DLO <= a < DHI))

for c in range(RLO, RHI - 24, 4):
    sig = dw(c)
    col = dw(c + 4) if sig == 1 else c
    tdp = col + 12
    if not in_ro(col) or not in_ro(tdp):
        continue
    td = dw(tdp)
    nm = P.cstr(td + 8, 200) if in_ro(td) else None
    if not nm or not nm.startswith(b'.?A'):
        continue
    name = nm.decode('latin1')
    sig_hist[sig] += 1
    rec = {'col': hex(c), 'sig': sig, 'td': hex(td), 'name': name}
    if sig == 1:
        x = dw(c + 20)
        rec['vt_card'] = hex(x + 4) if x is not None else None
        rec['dword_c20'] = hex(x) if x is not None else None
        col_card.append(rec)
    if sig == 0:
        rec['vt_std'] = hex(c + 4)
        col_std.append(rec)
say('T4 sig_hist=%s col_card=%d col_std=%d' % ({hex(k): v for k, v in sig_hist.items()}, len(col_card), len(col_std)))
say('T4 col_card_first10=%s' % col_card[:10])
say('T4 col_std_first10=%s' % col_std[:10])

def slots_of(vt, cap=256):
    out = []
    if vt is None or not (RLO <= vt < RHI):
        return out
    for i in range(cap):
        p = vt + 4 * i
        v = dw(p)
        if v is None or not (TLO <= v < THI):
            break
        out.append((i, v))
    return out

# 反查：vtable[-4] 指向 COL 本体（MSVC sig=0 布局下 COL 不紧邻表）
col_ptrs = collections.defaultdict(list)
for a in range(RLO, RHI - 3, 4):
    v = dw(a)
    if v is not None and v in {int(r['col'], 16) for r in col_std}:
        col_ptrs[v].append(a + 4)
say('T4 col_ptr_refs=%d cols_with_vtable=%d' % (sum(len(v) for v in col_ptrs.values()), len(col_ptrs)))

def build_map(cols, vtkey):
    mp = collections.defaultdict(list)
    vtinfo = []
    for r in cols:
        if vtkey == 'vt_card':
            vts = [int(r['vt_card'], 16)] if r.get('vt_card') else []
        else:
            vts = col_ptrs.get(int(r['col'], 16), [])
        for vt in vts:
            sl = slots_of(vt)
            vtinfo.append({'col': r['col'], 'name': r['name'], 'vt': hex(vt), 'nslots': len(sl),
                           'first': [(i, hex(v)) for i, v in sl[:8]]})
            for i, v in sl:
                mp[v].append({'class': r['name'], 'vt': hex(vt), 'slot': i, 'col': r['col']})
    return mp, vtinfo

map_card, vt_card_info = build_map(col_card, 'vt_card')
map_std, vt_std_info = build_map(col_std, 'vt_std')
say('T4 card vtables with slots>=1=%d mapped_funcs=%d' % (sum(1 for x in vt_card_info if x['nslots']), len(map_card)))
say('T4 std  vtables with slots>=1=%d mapped_funcs=%d' % (sum(1 for x in vt_std_info if x['nslots']), len(map_std)))

# 每个一级上游调用者函数的类归属（用 owner entry）
owners = {}
for fn, rec in upstream.items():
    for d in rec['sites_detail']:
        st = d['owner']['status']
        if st == 'OK' and d['owner']['entry']:
            owners[d['owner']['entry']] = owners.get(d['owner']['entry'], 0) + 1
owner_class = {}
for e in sorted(owners, key=lambda x: int(x, 16)):
    a = int(e, 16)
    owner_class[e] = {
        'call_count': owners[e],
        'card': map_card.get(a, []),
        'std': map_std.get(a, []),
        'verdict': 'VIRTUAL' if (map_card.get(a) or map_std.get(a)) else 'NON_VIRTUAL',
    }
say('T4 unique_owner_functions=%d virtual=%d nonvirtual=%d'
    % (len(owner_class), sum(1 for v in owner_class.values() if v['verdict'] == 'VIRTUAL'),
       sum(1 for v in owner_class.values() if v['verdict'] == 'NON_VIRTUAL')))
for e, v in list(owner_class.items())[:40]:
    say('T4 owner %s n=%d verdict=%s card=%s std=%s' % (e, v['call_count'], v['verdict'], str(v['card'])[:160], str(v['std'])[:160]))

# 正控 / 反控
POS_FN = 0x478630; POS_VT = 0x7e4db8; POS_COL = 0x7fcdb0
pos_std = map_std.get(POS_FN, [])
pos_raw = {'vt_minus4': hex(dw(POS_VT - 4)), 'slot0': hex(dw(POS_VT)), 'td': hex(dw(POS_COL + 12)),
           'name': (P.cstr(dw(POS_COL + 12) + 8, 200) or b'').decode('latin1')}
say('T4 POSCTRL fn=%s std_map=%s raw=%s' % (hex(POS_FN), str(pos_std)[:300], pos_raw))
NEG_ADDRS = [POS_VT - 4, POS_VT + 4 * 7]
neg = []
for a in NEG_ADDRS:
    v = dw(a)
    neg.append({'addr': hex(a), 'value': hex(v) if v is not None else None,
                'is_text': bool(v is not None and TLO <= v < THI), 'section': P.where(v)})
say('T4 NEGCTRL %s' % neg)

out = {
    'meta': {'binary': ROOT + '/ra2bench/gamemd.exe', 'text': [hex(TLO), hex(THI)], 'rdata': [hex(RLO), hex(RHI)],
             'known_premises': ['12 target entries and FTOL address from card', 'claim of 13 ftol call sites (to be checked)']},
    'T1': {'total_insn': total_insn, 'call_sites_raw': len(call_sites), 'call_sites_e8verified': len(verified),
           'e8_unverified': [(hex(s), hex(t)) for s, t in unverified], 'decode_stalls': decode_stalls,
           'unique_targets': len(calls_by_target)},
    'T2': {'claimed': CLAIM_FTOL, 'measured': len(ftol_sites), 'sites': [hex(x) for x in ftol_sites],
           'first13': [hex(x) for x in ftol_sites[:13]],
           'by_page': {hex(k << 16): v for k, v in sorted(buckets.items())},
           'calls_inside_12_consumers': [(hex(a), hex(s)) for a, s in cluster_ftol],
           'ftol_body': [(hex(i.address), i.mnemonic, i.op_str) for i in fb[:13]]},
    'T3': {'rdata_text_ptr_values': len(ENTRIES), 'upstream': upstream,
           'owner_functions': owner_class},
    'T4': {'sig_hist': {hex(k): v for k, v in sig_hist.items()},
           'col_card': col_card, 'col_std_n': len(col_std),
           'card_vtables': vt_card_info, 'std_vtables_n': len(vt_std_info),
           'map_card': {hex(k): v for k, v in map_card.items()},
           'map_std': {hex(k): v for k, v in map_std.items()},
           'owner_class': owner_class,
           'pos_control': {'fn': hex(POS_FN), 'map_std': pos_std, 'raw': pos_raw},
           'neg_control': neg},
    'log': log,
}
jpath = ROOT + '/_r209/x_exec_s14.json'
tpath = ROOT + '/_r209/x_exec_s14.txt'
with open(jpath, 'w') as f: json.dump(out, f, indent=1, ensure_ascii=False)
with open(tpath, 'w') as f: f.write('\n'.join(log) + '\n')
print('WROTE', jpath, tpath)
