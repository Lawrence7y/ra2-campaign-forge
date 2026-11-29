#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R217 card B exec: LC_TIME 0x87c1e0 字段全图 + 0x7c8e17 上游 + 三 helper 身份。
只读 ra2bench/gamemd.exe；.text 用 disasm_lite 分块线性扫描，detail 仅开命中点/小窗口。
本脚本一次运行完成全部取证，stdout 与 report.txt 内容一致。
"""
import sys, os, re, json, struct, bisect, hashlib, collections

ROOT = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT + '/_r185')
import pe185 as P
import capstone
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

X86_OP_MEM = capstone.x86.X86_OP_MEM
X86_OP_REG = capstone.x86.X86_OP_REG
X86_OP_IMM = capstone.x86.X86_OP_IMM

EXE = ROOT + '/ra2bench/gamemd.exe'
SYMPATH = ROOT + '/out/reverse/symbols.json'
LC = 0x87C1E0
KNOWN_BASE = 0x87C1E8
WRAP = 0x7C8E17
T = P.B['.text']
TLO = T['lo']
TVSIZE = T['vsize']
THI = TLO + TVSIZE
RAW = P.RAW

MD_L = Cs(CS_ARCH_X86, CS_MODE_32)
MD_L.detail = False
MD_D = Cs(CS_ARCH_X86, CS_MODE_32)
MD_D.detail = True

LINES = []
def emit(s=''):
    LINES.append(str(s))

def sha_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

def hx(v):
    return '0x%08X' % (v & 0xFFFFFFFF)

def parse_imm(op):
    m = re.fullmatch(r'0x([0-9a-fA-F]+)', (op or '').strip())
    return int(m.group(1), 16) if m else None

def string_at(va, maxlen=512):
    if va is None or P.sec_of(va) not in ('.rdata', '.data'):
        return None
    b = P.cstr(va, maxlen)
    if not b:
        return None
    printable = sum(1 for x in b if 32 <= x < 127 or x in (9, 10, 13))
    if printable / len(b) < 0.90:
        return None
    try:
        text = b.decode('utf-8')
    except UnicodeDecodeError:
        text = b.decode('latin1')
    return text, len(b)

def find_all(start, end, pat):
    o = P.r2o(start)
    if o is None:
        return []
    buf = RAW[o:o + max(0, end - start)]
    out = []
    i = buf.find(pat)
    while i >= 0:
        out.append(start + i)
        i = buf.find(pat, i + 1)
    return out

# ---------------------------------------------------------------- identity
exe_sha = sha_file(EXE)
text_sha = hashlib.sha256(RAW[T['rawptr']:T['rawptr'] + T['rawsize']]).hexdigest()
emit('=' * 100)
emit('R217-B exec  exe=%s  sha256=%s  size=%d' % (EXE, exe_sha, os.path.getsize(EXE)))
emit('sections %s' % ' '.join('%s:%08X-%08X' % (s['name'], s['lo'], s['hi_file']) for s in P.SECS))
emit('.text VA=%s..%s vsize=0x%X rawsize=0x%X text_raw_sha256=%s' %
     (hx(TLO), hx(THI), TVSIZE, T['rawsize'], text_sha))
emit('symbols sha256=%s' % sha_file(SYMPATH))
emit('=' * 100)

checks = []
def check(name, ok, detail=''):
    checks.append((name, bool(ok), detail))
    emit('  [%s] %s%s' % ('PASS' if ok else 'FAIL', name, ('  :: ' + detail) if detail else ''))

# ---------------------------------------------------------------- A1 field map
emit('')
emit('=== A1  0x87C1E0 LC_TIME 结构字段全图 ===')
init = P.dw(LC)
base = init if init in (KNOWN_BASE,) else KNOWN_BASE
emit('dw[0x87C1E0] = %s (期望 %s) ; base used = %s ; 原始 16B = %s' %
     (hx(init) if init is not None else 'None', hx(KNOWN_BASE), hx(base),
      RAW[P.r2o(LC):P.r2o(LC) + 16].hex()))
check('LC 初值指针 == 0x87C1E8', init == KNOWN_BASE, '实测 %s' % (hx(init) if init is not None else 'None'))

required = set(range(0x00, 0x38, 4)) | set(range(0x38, 0x98, 4)) | set(range(0x98, 0xB0, 4))
field = {}
emit('%-6s %-10s %-10s %-9s %s' % ('off', 'ptr', 'raw_dword', 'section', 'content'))
for off in range(0x00, 0xB4, 4):
    va = base + off
    val = P.dw(va)
    if val is None:
        emit('%-6s %-10s %-10s %-9s %s' % ('+%03X' % off, hx(va), 'NOREAD', P.where(va), ''))
        field[off] = dict(ptr=va, val=None, kind='noread')
        continue
    s = string_at(val)
    if s:
        text, n = s
        content = 'STR len=%d repr=%s' % (n, repr(text))
        kind = 'str'
    else:
        sec = P.sec_of(val)
        if sec in ('.rdata', '.data'):
            o = P.r2o(val)
            content = 'DATA first16=%s' % RAW[o:o + 16].hex()
            kind = 'data'
        else:
            content = 'RAW non-string (%s)' % P.where(val)
            kind = 'raw'
    mark = '*' if off in required else ' '
    emit('%s%-5s %-10s %-10s %-9s %s' % (mark, '+%03X' % off, hx(val), hx(val), P.where(val), content))
    field[off] = dict(ptr=va, val=val, kind=kind, content=content)
check('字段表覆盖全部 %d 个必查偏移' % len(required), required.issubset(field), '实 dump %d 项(含 0xB0 附加)' % len(field))

wk = ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat']
n1 = []
for off in range(0x00, 0x1C, 4):
    txt = field[off].get('content', '')
    m = re.search(r"repr=(['\"])(.*?)\1", txt)
    n1.append(m.group(2) if m else txt)
n1_ok = all(any(x.lower().startswith(w) for w in wk) for x in n1)
emit('N1 0x00..0x18 七天字符串: %s' % ' | '.join('+%02X:%r' % (0x00 + 4 * i, x) for i, x in enumerate(n1)))
check('N1 七天 == Sun/Mon/Tue/Wed/Thu/Fri/Sat(含缩写)', n1_ok,
      '实测 %s' % [x for x in n1] if not n1_ok else '7/7 命中')

n2 = []
for off in range(0x1C, 0x38, 4):
    d = field[off]
    n2.append((off, d.get('val'), d.get('content', '')))
emit('N2 0x1C..0x34 另一组七个 dword:')
for off, val, content in n2:
    emit('   +%03X %s -> %s' % (off, hx(val) if val is not None else 'NOREAD', content))
n2_ok = all(x[2].startswith('STR ') for x in n2)
check('N2 第二组 7 个 dword 均为可读字符串', n2_ok, '实测字符串数 %d/7' % sum(1 for x in n2 if x[2].startswith('STR ')))

# ---------------------------------------------------------------- A2 lite scan
emit('')
emit('=== A2  0x87C1E0 全 .text 读者/写者普查 ===')
code = RAW[T['rawptr']:T['rawptr'] + TVSIZE]
mem_sites = []
call_targets = set()
jmp_targets = set()
call_sites = collections.defaultdict(list)   # target -> [(site, kind)]
rel_sites = collections.defaultdict(list)    # byte-level E8/E9 target -> [(site, kind)]
CHUNK = 0x10000
pos = 0
pat_lc = re.compile(r'\[0x0*87c1e0\]', re.I)
while pos < len(code):
    nominal_end = min(pos + CHUNK, len(code))
    stream = code[pos:min(nominal_end + 16, len(code))]
    last_end = pos
    for a, sz, mn, op in MD_L.disasm_lite(stream, TLO + pos):
        if a >= TLO + nominal_end:
            break
        if mn == 'call':
            t = parse_imm(op)
            if t is not None:
                call_targets.add(t)
                call_sites[t].append((a, 'E8'))
        elif mn == 'jmp':
            t = parse_imm(op)
            if t is not None:
                jmp_targets.add(t)
                call_sites[t].append((a, 'E9'))
        if '[' in op and pat_lc.search(op):
            mem_sites.append((a, mn, op))
        last_end = (a - TLO) + sz
    pos = last_end if last_end > pos else pos + 1

for i in range(len(code) - 5):
    if code[i] in (0xE8, 0xE9):
        rel = struct.unpack_from('<i', code, i + 1)[0]
        tgt = TLO + i + 5 + rel
        rel_sites[tgt].append((TLO + i, 'E8' if code[i] == 0xE8 else 'E9'))

emit('lite 扫描结束: %d 字节, call 目标 %d, jmp 目标 %d, [0x87C1E0] 命中 %d, 字节级 E8/E9 记录 %d 组' %
     (len(code), len(call_targets), len(jmp_targets), len(mem_sites), len(rel_sites)))
check('A2 线性扫描命中 [0x87C1E0] 站点 > 0', len(mem_sites) > 0, '实测 %d' % len(mem_sites))

sym = json.load(open(SYMPATH, encoding='utf-8', errors='replace'))
vfuncs = set()
for c in sym.get('classes', {}).values():
    for f in c.get('vfuncs', []) or []:
        try:
            va = int(f, 16) if isinstance(f, str) else int(f)
        except Exception:
            continue
        if TLO <= va < THI:
            vfuncs.add(va)
KNOWN = {WRAP, 0x7D15A0, 0x7D0A20, 0x7D4BF0, 0x7CC682, 0x7D5F31, 0x7CCA34,
         0x7CC6C3, 0x7CCA34}
F = sorted(call_targets | vfuncs | KNOWN)
CFG_CACHE = {}
CFG_GUARD = 0x200000

def cfg(entry, max_bytes=0x2000, max_ins=8192):
    key = (entry, max_bytes, max_ins)
    if key in CFG_CACHE:
        return CFG_CACHE[key]
    i = bisect.bisect_right(F, entry)
    nxt = F[i] if i < len(F) else THI
    bound = min(nxt, entry + CFG_GUARD, THI)
    o = P.r2o(entry)
    ins = {}
    if o is not None and entry < bound:
        for a, sz, mn, op in MD_L.disasm_lite(RAW[o:o + (bound - entry)], entry):
            ins[a] = (sz, mn, op)
    seen = set()
    queue = [entry]
    while queue and len(seen) < max_ins:
        a = queue.pop(0)
        if a in seen or a not in ins:
            continue
        seen.add(a)
        sz, mn, op = ins[a]
        nxt_a = a + sz
        if mn in ('ret', 'retf', 'iret', 'ud2', 'hlt'):
            continue
        if mn == 'jmp':
            t = parse_imm(op)
            if t is not None and entry <= t < bound:
                queue.append(t)
            continue
        if mn.startswith('j') or mn.startswith('loop'):
            t = parse_imm(op)
            if t is not None and entry <= t < bound:
                queue.append(t)
            queue.append(nxt_a)
            continue
        queue.append(nxt_a)
    span = (max(a + ins[a][0] for a in seen) - min(seen)) if seen else 0
    CFG_CACHE[key] = (seen, ins, span, bound)
    return CFG_CACHE[key]

ATTR_CACHE = {}
def attr(va):
    if va in ATTR_CACHE:
        return ATTR_CACHE[va]
    i = bisect.bisect_right(F, va) - 1
    cand = F[i] if i >= 0 else None
    # 只在 CFG 归属失败时做小窗口指令边界回溯，避免对全部调用者造成 O(n^2)。
    if cand is not None:
        seen, _, _, _ = cfg(cand)
        if va in seen:
            ATTR_CACHE[va] = (cand, True)
            return cand, True
        lo = max(cand + 1, va - 0x100)
        o = P.r2o(lo)
        if o is not None:
            for a, sz, mn, op in MD_L.disasm_lite(RAW[o:o + (va - lo + 16)], lo):
                if lo < a <= va and (a & 0xF) == 0:
                    seen, _, _, _ = cfg(a)
                    if va in seen:
                        ATTR_CACHE[va] = (a, True)
                        return a, True
    ATTR_CACHE[va] = (cand, False)
    return cand, False

def detail_at(va, count):
    o = P.r2o(va)
    if o is None:
        return []
    return list(MD_D.disasm(RAW[o:o + 32 * count + 32], va))[:count]

def field_pattern(insn):
    if not insn.operands or len(insn.operands) < 2:
        return None
    d, s = insn.operands[0], insn.operands[1]
    if d.type != X86_OP_REG or s.type != X86_OP_MEM:
        return None
    if s.mem.base == 0 or s.mem.index != 0 or s.mem.disp == 0:
        return None
    if s.mem.base != d.reg:
        return None
    if insn.mnemonic not in ('lea', 'mov'):
        return None
    return (insn.mnemonic, hx(s.mem.disp), insn.op_str)

def is_write(insn):
    if not insn.operands:
        return False
    op = insn.operands[0]
    if op.type != X86_OP_MEM or op.mem.base or op.mem.index:
        return False
    if (op.mem.disp & 0xFFFFFFFF) != LC:
        return False
    return insn.mnemonic not in ('cmp', 'test', 'lea', 'push', 'nop')

records = []
for a, mn, op in mem_sites:
    det = detail_at(a, 6)
    if not det:
        continue
    site_ins = det[0]
    follow = []
    for x in det[1:5]:
        p = field_pattern(x)
        if p:
            follow.append(p)
    fn, ok = attr(a)
    records.append(dict(site=a, mn=mn, op=op, kind='W' if is_write(site_ins) else 'R',
                        fn=fn, val=ok, follow=follow,
                        bytes=site_ins.bytes.hex(), decoded=site_ins.mnemonic + ' ' + site_ins.op_str))

records.sort(key=lambda r: r['site'])
writes = [hx(r['site']) for r in records if r['kind'] == 'W']
readers = sorted(set(r['fn'] for r in records if r['kind'] == 'R'), key=lambda x: x or 0)
groups = collections.defaultdict(list)
for r in records:
    groups[r['fn']].append(r)
emit('总站点 %d ; 写站点 %d ; 读站点 %d ; 读者函数入口 %d ; CFG 归属验证成功 %d/%d' %
     (len(records), len(writes), len(records) - len(writes), len(readers),
      sum(1 for r in records if r['val']), len(records)))
emit('写站点地址全集: %s' % (', '.join(writes) if writes else '空集'))
emit('读者所在函数入口全集: %s' % (', '.join(hx(x) for x in readers if x) if readers else '空集'))
check('A2 全部站点完成读/写分类', len(records) == len(mem_sites), '记录 %d / 命中 %d' % (len(records), len(mem_sites)))
check('A2 全部站点 CFG 归属验证成功', all(r['val'] for r in records),
      '失败 %s' % [hx(r['site']) for r in records if not r['val']] if records else '')
for fn in sorted(groups, key=lambda x: x or 0):
    rs = groups[fn]
    emit('  函数 %s %s : %d 站' % (hx(fn) if fn else 'None',
         '' if fn not in sym.get('classes', {}) else '', len(rs)))
    for r in rs:
        emit('    %s %-4s %-34s bytes=%s  fn_ok=%s  follow4=%s' %
             (hx(r['site']), r['kind'], r['decoded'][:34], r['bytes'], r['val'],
              '; '.join('%s %s [%s]' % f for f in r['follow']) if r['follow'] else 'none'))

# ---------------------------------------------------------------- A3 upstream
emit('')
emit('=== A3  0x7C8E17 上游 ===')
o = P.r2o(WRAP)
seq = list(MD_D.disasm(RAW[o:o + 96], WRAP))[:8]
for i, ins in enumerate(seq):
    emit('  %s %s %-8s %s%s' % (hx(ins.address), ins.bytes.hex(), ins.mnemonic, ins.op_str,
                                '   <-- 第6条' if i == 5 else ''))
emit('指令数(取前6) = %d ; 函数序列到 ret = %s' %
     (min(6, len(seq)), hx(next((x.address for x in seq if x.mnemonic == 'ret'), 0)) if any(x.mnemonic == 'ret' for x in seq) else '未在前8条见 ret'))
check('0x7C8E17 可反汇编出完整 6 条指令', len(seq) >= 6, '实测 %d 条' % len(seq))

direct_lite = sorted(call_sites.get(WRAP, []))
direct_byte = sorted(rel_sites.get(WRAP, []))
emit('E8/E9 调用者(lite): %s' % (', '.join('%s/%s' % (hx(s), k) for s, k in direct_lite) if direct_lite else '空集'))
emit('E8/E9 调用者(byte-level 交叉校验): %s' % (', '.join('%s/%s' % (hx(s), k) for s, k in direct_byte) if direct_byte else '空集'))
emit('仅 byte-level 命中(需复核): %s' %
     (', '.join(hx(s) for s, k in direct_byte if (s, k) not in direct_lite) if any((s, k) not in direct_lite for s, k in direct_byte) else '空集'))
check('N3 0x7C8E17 调用者数 == 0', len(direct_lite) == 0 and len(direct_byte) == 0,
      'lite=%d byte=%d' % (len(direct_lite), len(direct_byte)))
if direct_lite:
    emit('前提推翻: N3 不成立，以下列出全部调用者及最多 3 层调用链摘要。')
    CHAIN_SITE_CAP = 20
    chain_fns = set()
    chain_edges = []
    trunc_note = []
    for site, kind in direct_lite:
        f1, ok1 = attr(site)
        chain_fns.add(f1)
        lvl2 = sorted(call_sites.get(f1, [])) if f1 else []
        if len(lvl2) > CHAIN_SITE_CAP:
            trunc_note.append((f1, len(lvl2)))
        for s2, k2 in lvl2[:CHAIN_SITE_CAP]:
            f2, ok2 = attr(s2)
            chain_fns.add(f2)
            chain_edges.append((f1, f2))
            lvl3 = sorted(call_sites.get(f2, [])) if f2 else []
            if len(lvl3) > CHAIN_SITE_CAP:
                trunc_note.append((f2, len(lvl3)))
            for s3, k3 in lvl3[:CHAIN_SITE_CAP]:
                f3, ok3 = attr(s3)
                chain_fns.add(f3)
                chain_edges.append((f2, f3))
    emit('L1 调用者站点全集: %s' % ', '.join(hx(s) for s, k in direct_lite))
    emit('L1..L3 涉及函数入口数 = %d ; 完整列表: %s' %
         (len(chain_fns), ', '.join(hx(x) for x in sorted(chain_fns, key=lambda z: z or 0))))
    emit('L1->L2->L3 调用函数边数 = %d ; 边(每层最多 %d 站)列表: %s' %
         (len(chain_edges), CHAIN_SITE_CAP,
          ', '.join('%s->%s' % (hx(a), hx(b)) for a, b in sorted(set(chain_edges), key=lambda p: (p[0], p[1])))))
    emit('被站点上限截断的父函数: %s' %
         (', '.join('%s:%d站' % (hx(f), n) for f, n in trunc_note) if trunc_note else '无'))
else:
    emit('最外层调用链: 空（0 层入口，无上游）')

# ---------------------------------------------------------------- A4 helpers
emit('')
emit('=== A4  三 helper 字节级身份核验 ===')
MAG1 = struct.pack('<I', 0x7EFEFEFF)
MAG2 = struct.pack('<I', 0x81010100)

def helper(name, va, want_dispatch=False):
    seen, ins, span, bound = cfg(va, 0x4000, 20000)
    rets = sorted(a for a in seen if ins[a][1] in ('ret', 'retf'))
    lo = min(seen) if seen else va
    hi = max(a + ins[a][0] for a in seen) if seen else va + 1
    emit('')
    emit('%s @ %s : function bound=%s, CFG insns=%d, span=%s..%s (0x%X B), ret=%s' %
         (name, hx(va), hx(bound), len(seen), hx(lo), hx(hi), hi - lo,
          ', '.join(hx(x) for x in rets) if rets else '空集'))
    p1 = find_all(lo, hi, MAG1)
    p2 = find_all(lo, hi, MAG2)
    emit('  魔数 0x7EFEFEFF: %s ; 魔数 0x81010100: %s' %
         (', '.join(hx(x) for x in p1) if p1 else '无', ', '.join(hx(x) for x in p2) if p2 else '无'))
    rep = find_all(lo, hi, b'\xf3\xa5')
    emit('  rep movsd (F3 A5) 位置: %s' % (', '.join(hx(x) for x in rep) if rep else '无'))
    o = P.r2o(lo)
    det = list(MD_D.disasm(RAW[o:o + (hi - lo)], lo)) if o is not None else []
    tables = set()
    dispatch = []
    for d in det:
        if d.mnemonic == 'jmp' and d.operands:
            op = d.operands[0]
            if op.type == X86_OP_MEM and op.size == 4:
                db = op.mem.disp & 0xFFFFFFFF
                tables.add(db)
                if db == 0x7D0B68 and op.mem.scale == 4 and op.mem.index != 0:
                    dispatch.append((d.address, d.op_str))
    emit('  jmp dword ptr 表基址集合: %s (个数 %d)' %
         (', '.join(hx(x) for x in sorted(tables)) if tables else '空集', len(tables)))
    if want_dispatch:
        emit('  指向 0x7D0B68 的 scale=4 分派表项: %s' %
             (', '.join('%s: %s' % (hx(a), s) for a, s in dispatch) if dispatch else '无'))
    return dict(seen=seen, span=span, rets=rets, p1=p1, p2=p2, rep=rep, tables=tables, dispatch=dispatch, bound=bound)

h1 = helper('helper_0x7D15A0', 0x7D15A0)
check('0x7D15A0 含魔数 0x7EFEFEFF 与 0x81010100', bool(h1['p1'] and h1['p2']),
      'p1=%s p2=%s' % ([hx(x) for x in h1['p1']], [hx(x) for x in h1['p2']]))
h2 = helper('helper_0x7D0A20', 0x7D0A20, want_dispatch=True)
check('0x7D0A20 含 rep movsd', bool(h2['rep']), '位置 %s' % [hx(x) for x in h2['rep']])
check('0x7D0A20 含 jmp dword ptr [reg*4 + 0x7D0B68] 分派', bool(h2['dispatch']),
      '%s' % [hx(a) for a, s in h2['dispatch']])
check('N5 0x7D0A20 内 jmp dword ptr 表基址个数 >= 3', len(h2['tables']) >= 3,
      '实测 %d : %s' % (len(h2['tables']), [hx(x) for x in sorted(h2['tables'])]))
h3 = helper('helper_0x7D4BF0', 0x7D4BF0)
check('N4 0x7D4BF0 ret 数 == 4', len(h3['rets']) == 4, '实测 %d : %s' % (len(h3['rets']), [hx(x) for x in h3['rets']]))
check('三 helper CFG 指令数均 > 0', all(len(h['seen']) > 0 for h in (h1, h2, h3)),
      '%d/%d/%d' % (len(h1['seen']), len(h2['seen']), len(h3['seen'])))

emit('')
emit('反控小结:')
emit('  N1 七天字符串: %s' % ('成立' if n1_ok else '推翻，实测见上'))
emit('  N2 第二组字符串: %s' % ('成立' if n2_ok else '推翻，实测见上'))
emit('  N3 调用者为 0: %s' % ('成立' if not direct_lite and not direct_byte else '推翻，实测见上'))
emit('  N4 ret 数 == 4: %s' % ('成立' if len(h3['rets']) == 4 else '推翻，实测见上'))
emit('  N5 表基址 >= 3: %s' % ('成立' if len(h2['tables']) >= 3 else '推翻，实测见上'))

p = sum(1 for _, ok, _ in checks if ok)
f = sum(1 for _, ok, _ in checks if not ok)
emit('')
emit('=' * 100)
emit('PASS=%d FAIL=%d TOTAL=%d' % (p, f, len(checks)))
emit('=' * 100)

out = '\n'.join(LINES) + '\n'
sys.stdout.write(out)
dirname = os.path.dirname(os.path.abspath(__file__))
with open(dirname + '/report.txt', 'w', encoding='utf-8') as fp:
    fp.write(out)
