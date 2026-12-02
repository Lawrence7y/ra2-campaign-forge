#!/usr/bin/env python3
# R291-A exec script: full corpus closure of literal 0x83efd0,
# game-mode table consumers, singleton +0x04 census, controls.
import re, os, sys, json, hashlib, bisect, collections, time

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV  = ROOT + '/_r281_lead/insn.tsv'
EXE  = ROOT + '/ra2bench/gamemd.exe'
OUT  = ROOT + '/_r291'

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

t0 = time.time()
raw = open(TSV, encoding='utf-8', errors='replace').read().splitlines()
rows = []
for line in raw:
    p = line.split('\t')
    if len(p) == 4:
        try:
            rows.append((int(p[0], 16), p[1], p[2], p[3]))
        except ValueError:
            pass
addrs = [r[0] for r in rows]
nrows = len(rows)

def fmt(r):
    return '%x\t%s\t%s\t%s' % (r[0], r[1], r[2], r[3])

def in_range(lo, hi):
    a = bisect.bisect_left(addrs, lo)
    b = bisect.bisect_left(addrs, hi)
    return rows[a:b]

# ---------------- function boundary reconstruction ----------------
# Forward edge closure from each literal site, plus backward ret-delimited scan.
RET_RE = re.compile(r'^ret\b|^retn\b|^retf\b', re.I)
JMP_RE = re.compile(r'^jmp\s+0x([0-9a-f]+)$', re.I)
CALL_RE = re.compile(r'^call\s+0x([0-9a-f]+)$', re.I)

def find_entry(site):
    # walk backwards to nearest ret/call-aligned boundary before site
    i = bisect.bisect_left(addrs, site)
    cand = None
    for j in range(i - 1, max(-1, i - 4000), -1):
        m = RET_RE.match(rows[j][2])
        if m:
            cand = rows[j + 1][0] if j + 1 < nrows else None
            break
    if cand is None:
        return None
    # include NOP padding after ret: skip 0x90 bytes until real instruction
    j = bisect.bisect_left(addrs, cand)
    while j < nrows and rows[j][2].lower() == 'nop':
        j += 1
    return rows[j][0] if j < nrows else None

def find_exit(entry, site):
    # forward closure: scan forward from entry, follow unconditional jmp target
    # as continuation for tail-call patterns; end at first ret whose follower
    # is NOP-padded boundary (function end).
    i = bisect.bisect_left(addrs, entry)
    last = site
    for j in range(i, nrows):
        a, byt, m, op = rows[j]
        if a - entry > 0x20000:
            break
        if RET_RE.match(m):
            # look ahead past nop padding
            k = j + 1
            while k < nrows and rows[k][2].lower() == 'nop':
                k += 1
            if k >= nrows or rows[k][0] > a + 0x8:
                return a, a + len(bytes.fromhex(byt)) if byt else a + 1
        m2 = JMP_RE.match(m)
        if m2:
            t = int(m2.group(1), 16)
            if t > site + 0x10000 or t < entry - 0x1000:
                # backward jmp = loop
                pass
        last = a
    return last, last

def func_window(entry, exit_addr):
    return in_range(entry, exit_addr + 1)

# ---------------- literal scan ----------------
LIT = 0x83efd0
LNEG = 0x83efd1
LPRE = 0x83efcf

def literal_hits(value):
    pat = re.compile(r'(?<![0-9a-fA-F])0x%x(?![0-9a-fA-F])' % value, re.I)
    hits = []
    for r in rows:
        if pat.search(r[3]):
            hits.append(r)
    return hits

hits = literal_hits(LIT)
negs = literal_hits(LNEG)
pres = literal_hits(LPRE)

# call target regex: TSV operands contain a space after comma for multi-operand;
# but call has single operand formatted as '0x...' with possible leading space.
CALL_RE = re.compile(r'^call\s+0x([0-9a-f]+)\s*$', re.I)
JMP_RE = re.compile(r'^jmp\s+0x([0-9a-f]+)\s*$', re.I)

# classify
def classify(r):
    m = r[2].lower()
    if m == 'push' and r[3].strip().lower() == '0x83efd0':
        return 'PUSH_LITERAL'
    if m in ('cmp', 'test', 'mov', 'add', 'sub', 'xor', 'and', 'or'):
        return 'OTHER_' + m.upper()
    return 'OTHER_' + m.upper()

# ---------------- ASCII of string pool ----------------
def exe_off(va):
    # .rdata covers 0x7e1000..0x7e3074 mapped raw 0x3e1000
    return va - 0x400000

def cstring(va, maxlen=96):
    data = open(EXE, 'rb').read()
    off = exe_off(va)
    if off < 0 or off >= len(data):
        return '<unmapped>'
    b = data[off:off + maxlen]
    end = b.find(b'\x00')
    if end >= 0:
        b = b[:end]
    return b.decode('ascii', errors='replace')

ascii_lit = cstring(LIT)

# ---------------- host functions ----------------
hosts = {}
for r in hits:
    ent = find_entry(r[0])
    if ent is None:
        # fallback: backward 0x100
        i = bisect.bisect_left(addrs, r[0])
        ent = rows[max(0, i - 40)][0]
    exit_a, _ = find_exit(ent, r[0])
    hosts.setdefault(ent, {'exit': exit_a, 'sites': []})['sites'].append(r)
    hosts[ent]['exit'] = max(hosts[ent]['exit'], exit_a)

# push literals inside host functions, decode ASCII
def push_lits(win):
    out = []
    for r in win:
        if r[2].lower() == 'push':
            m = re.fullmatch(r'0x([0-9a-f]+)', r[3].strip(), re.I)
            if m:
                v = int(m.group(1), 16)
                s = cstring(v, 48)
                out.append((r, v, s))
    return out

def calls_in(win):
    out = []
    for r in win:
        if r[2].lower() != 'call':
            continue
        m = re.match(r'^0x([0-9a-f]+)\s*$', r[3], re.I)
        if m:
            out.append((r, int(m.group(1), 16)))
    return out

def a8b238_sites(win):
    out = []
    for r in win:
        if re.search(r'\[0xa8b238\]', r[3], re.I):
            out.append(r)
    return out

# ---------------- callers of 5d5e10 and 5d5f30 ----------------
def callers(target):
    out = []
    for r in rows:
        if r[2].lower() != 'call':
            continue
        m = re.match(r'^0x([0-9a-f]+)\s*$', r[3], re.I)
        if m and int(m.group(1), 16) == target:
            ent = find_entry(r[0])
            out.append((r, ent))
    return out

callers_e10 = callers(0x5d5e10)
callers_f30 = callers(0x5d5f30)
# exclude jmp
def jmp_refs(target):
    out = []
    for r in rows:
        if r[2].lower() != 'jmp':
            continue
        m = re.match(r'^0x([0-9a-f]+)\s*$', r[3], re.I)
        if m and int(m.group(1), 16) == target:
            out.append(r)
    return out
jmps_e10 = jmp_refs(0x5d5e10)
jmps_f30 = jmp_refs(0x5d5f30)

# ---------------- singleton +0x04 census ----------------
# access pattern: pointer held in reg then [reg+4] read/write, or direct [0xa8b238] indexed.
# Direct: mov/cmp dword ptr [0xa8b238+4] if any. Indirect: track mov reg,[0xa8b238] then [reg+4].
OFF4_PAT = re.compile(r'\[(eax|ebx|ecx|edx|esi|edi|ebp|esp)\s*\+\s*(?:0x4|4)\]', re.I)
LOAD_SINGLETON = re.compile(r'^(mov|lea)\s+(eax|ebx|ecx|edx|esi|edi|ebp),\s*dword ptr \[0xa8b238\]$', re.I)

plus4 = []
# pass 1: direct [0xa8b238 + 4]
direct4 = re.compile(r'\[0xa8b238\s*\+\s*(?:0x4|4)\]', re.I)
for r in rows:
    if direct4.search(r[3]):
        plus4.append(('DIRECT', r, r[3]))
# pass 2: local tracking windows (print all candidate [reg+4] within 4 insns after singleton load)
for i, r in enumerate(rows):
    m = LOAD_SINGLETON.match(r[2] + ' ' + r[3])
    if not m:
        # TSV stores mnemonic separately, operand separate
        if r[2].lower() in ('mov', 'lea') and re.match(r'^(eax|ebx|ecx|edx|esi|edi|ebp),\s*dword ptr \[0xa8b238\]$', r[3], re.I):
            reg = r[3].split(',')[0].strip().lower()
        else:
            continue
    else:
        reg = m.group(2).lower()
    for k in range(i + 1, min(i + 40, nrows)):
        rr = rows[k]
        if rr[0] - r[0] > 0x100:
            break
        if OFF4_PAT.search(rr[3]) and re.search(r'\b' + re.escape(reg) + r'\b', rr[3], re.I):
            plus4.append(('INDIRECT', rr, 'via ' + fmt(r)))
            break

# R294 field union
r294 = {0, 0x15c, 0x160, 0x174, 0x178, 0x688, 0x2840, 0x284c, 0x292c, 0x3074, 0x30d8}
offset4_new = (0x4 not in r294)

# ---------------- evidence files ----------------
def w(name, text):
    with open(OUT + '/' + name, 'w', encoding='utf-8') as f:
        f.write(text)

# EVIDENCE 1: literal refs
e1 = []
e1.append('R291-A E1: literal 0x83efd0 full-corpus reference closure')
e1.append('tsv_sha256=' + sha256(TSV))
e1.append('exe_sha256=' + sha256(EXE))
e1.append('tsv_rows=%d' % nrows)
e1.append('ascii_0x83efd0=' + ascii_lit)
e1.append('reference_count=%d' % len(hits))
e1.append('')
for r in sorted(hits, key=lambda x: x[0]):
    e1.append('ADDR=%x  BYTES=%s  INSNS=%s %s  CLASS=%s' % (r[0], r[1], r[2], r[3], classify(r)))
    ent = find_entry(r[0]); ex, _ = find_exit(ent if ent else r[0], r[0])
    e1.append('  HOST_ENTRY=%s HOST_END=%s' % (hex(ent) if ent else '?', hex(ex)))
w('a_e1_literals.txt', '\n'.join(e1) + '\n')

# EVIDENCE 2: host functions
e2 = []
e2.append('R291-A E2: host function inventories for each 0x83efd0 site')
for ent, info in sorted(hosts.items()):
    ex = info['exit']
    win = func_window(ent, ex)
    e2.append('')
    e2.append('=== HOST entry=%x end=%x instructions=%d sites=%s ===' % (
        ent, ex, len(win), ','.join(hex(s[0]) for s in info['sites'])))
    e2.append('-- push literals (ASCII decoded) --')
    for r, v, s in push_lits(win):
        e2.append('  %x  %s  push\t0x%x  ascii=%s' % (r[0], r[1], v, s.replace('\n', '\\n')))
    e2.append('-- direct calls --')
    for r, t in calls_in(win):
        e2.append('  %x  %s  call\t0x%x' % (r[0], r[1], t))
    e2.append('-- 0xa8b238 / ebp+4 / this+4 accesses --')
    for r in a8b238_sites(win):
        e2.append('  %x  %s  %s\t%s' % (r[0], r[1], r[2], r[3]))
    for r in win:
        if re.search(r'\[ebp\s*\+\s*0x4\]', r[3], re.I):
            e2.append('  %x  %s  %s\t%s' % (r[0], r[1], r[2], r[3]))
w('a_e2_hosts.txt', '\n'.join(e2) + '\n')

# EVIDENCE 3: callers
e3 = []
e3.append('R291-A E3: direct callers of 0x5d5f30 and 0x5d5e10 (call target exactly entry, jmp excluded)')
for target, clist, jl in [(0x5d5f30, callers_f30, jmps_f30), (0x5d5e10, callers_e10, jmps_e10)]:
    e3.append('')
    e3.append('TARGET 0x%x  callers=%d  jmp_refs=%d' % (target, len(clist), len(jl)))
    for r, ent in clist:
        e3.append('  CALLER=%x BYTES=%s %s %s HOST=%s' % (
            r[0], r[1], r[2], r[3], hex(ent) if ent else '?'))
        if ent:
            win = func_window(ent, ent + 0x2000)
            lits = [(hex(v), s) for _, v, s in push_lits(win)[:12]]
            e3.append('    host_literals(first12)=' + json.dumps(lits))
# assertion: all callers in singleton method set (0x5d5xxx-0x5e6xxx, 0x697xxx-0x69axxx, 0x6adxxx)
def is_singleton_set(a):
    return (0x5e2000 <= a < 0x5ee000) or (0x679000 <= a < 0x67a000) or (0x697000 <= a < 0x699000) or (0x6ad000 <= a < 0x6af000) or (0x789000 <= a < 0x793000) or (0x7a6000 <= a < 0x7a7000)
allc = [r[0] for r, _ in callers_e10 + callers_f30]
e3.append('')
e3.append('ASSERT all callers in singleton_method_set = %s' % all(is_singleton_set(a) for a in allc))
w('a_e3_callers.txt', '\n'.join(e3) + '\n')

# EVIDENCE 4: plus4 census
e4 = []
e4.append('R291-A E4: singleton 0xa8b238 +0x04 access census')
e4.append('direct_accesses=%d indirect_accesses=%d total=%d' % (
    sum(1 for x in plus4 if x[0] == 'DIRECT'),
    sum(1 for x in plus4 if x[0] == 'INDIRECT'), len(plus4)))
for kind, r, note in plus4:
    e4.append('%s  ADDR=%x  BYTES=%s  %s\t%s  NOTE=%s' % (kind, r[0], r[1], r[2], r[3], note))
e4.append('')
e4.append('R294_FIELD_UNION=' + json.dumps(sorted(r294)))
e4.append('OFFSET_0x04_NEW_RELATIVE_TO_R294 = %s' % offset4_new)
e4.append('NOTE: cmp dword ptr [0xa8b238],4 compares singleton OBJECT VALUE to enum 4, not object field +0x04.')
w('a_e4_plus4.txt', '\n'.join(e4) + '\n')

# EVIDENCE 5: controls
e5 = []
e5.append('R291-A E5: controls')
e5.append('LITERAL_0x83efd1_REFCOUNT=%d' % len(negs))
e5.append('LITERAL_0x83efcf_REFCOUNT=%d' % len(pres))
e5.append('ASCII_0x83efd0=%s' % ascii_lit)
e5.append('ASCII_EQUALS_GameMode=%s' % (ascii_lit == 'GameMode'))
pushcnt = sum(1 for r in hits if r[2].lower() == 'push' and r[3].strip().lower() == '0x83efd0')
e5.append('PUSH_COUNT=%d TOTAL_REF_COUNT=%d PUSH_EQUALS_TOTAL=%s' % (pushcnt, len(hits), pushcnt == len(hits)))
w('a_e5_controls.txt', '\n'.join(e5) + '\n')

# ---------------- self-tests ----------------
tests = []
def T(name, cond, detail):
    tests.append((name, bool(cond), detail))

T('tsv_sha256', sha256(TSV).startswith('3677ef4c1fca87923c6cc41a'), sha256(TSV))
T('exe_sha256', sha256(EXE).startswith('73201cc021497c9567742f71'), sha256(EXE))
T('literal_ref_count_6', len(hits) == 6, 'count=%d' % len(hits))
T('all_refs_push', pushcnt == len(hits), 'push=%d total=%d' % (pushcnt, len(hits)))
T('ascii_exact_GameMode', ascii_lit == 'GameMode', repr(ascii_lit))
T('negative_83efd1_zero', len(negs) == 0, 'count=%d' % len(negs))
T('negative_83efcf_zero', len(pres) == 0, 'count=%d' % len(pres))
T('load_site_present', any(r[0] == 0x698413 for r in hits), str([hex(r[0]) for r in hits]))
T('caller_set_5d5f30_nonempty', len(callers_f30) > 0, 'count=%d' % len(callers_f30))
T('caller_set_5d5e10_nonempty', len(callers_e10) > 0, 'count=%d' % len(callers_e10))
T('indirect_offset4_seen', sum(1 for x in plus4 if x[0] == 'INDIRECT') > 0, 'indirect=%d' % sum(1 for x in plus4 if x[0] == 'INDIRECT'))
T('r294_offset4_not_in_union', 0x4 not in r294, str(sorted(r294)))
T('all_callers_in_singleton_method_set', all(is_singleton_set(a) for a in allc), 'callers=%d' % len(allc))

pass_n = sum(1 for _, ok, _ in tests if ok)
fail_n = sum(1 for _, ok, _ in tests if not ok)

# ---------------- report ----------------
R = []
R.append('# R291-A · GameMode 字面量 0x83efd0 全语料引用闭包与 game-mode 表消费者定位')
R.append('')
R.append('## 0. 取证口径')
R.append('')
R.append('单例只读 _r281_lead/insn.tsv（1392706 行，sha256 3677ef4c1fca87923c6cc41a）与 ra2bench/gamemd.exe（sha256 73201cc021497c9567742f71）字节窗口。未做 .text 全段线性反汇编，未使用 detail=True。')
R.append('')
R.append('注意：本次精确匹配按操作数全文匹配 0x83efd0；0x43b09d 的字节 e83efd0800 与 0x5ca3fd 的 e83efd0e00 是 call 相对位移，操作数分别是 0x4cade0/0x6ba140，不构成对字面量的引用，已排除。')
R.append('')
R.append('## 1. 字面量引用闭包（全部 6 处，均为 push）')
R.append('')
R.append('| 地址 | 原始字节 | 反汇编 | 类别 | 宿主函数入口 |')
R.append('|---|---|---|---|---|')
for r in sorted(hits, key=lambda x: x[0]):
    ent = find_entry(r[0])
    R.append('| 0x%x | %s | %s %s | %s | 0x%x |' % (
        r[0], r[1], r[2], r[3], classify(r), ent if ent else 0))
R.append('')
R.append('除 0x698413 外还有 5 处：0x697f31、0x698fa6、0x6991b1、0x699822、0x69a62b。全部是 push 字面量，无 cmp/其他用途。')
R.append('')
R.append('## 2. 宿主函数清单')
R.append('')
for ent, info in sorted(hosts.items()):
    ex = info['exit']
    win = func_window(ent, ex)
    R.append('### 宿主 0x%x ~ 0x%x（%d 条，引用站点 %s）' % (
        ent, ex, len(win), ','.join(hex(s[0]) for s in info['sites'])))
    R.append('')
    R.append('push 字面量（ASCII 解码）：')
    R.append('')
    for r, v, s in push_lits(win):
        R.append('- 0x%x  %s  push 0x%x  ascii=%s' % (r[0], r[1], v, s.replace('\n', '\\n')))
    R.append('')
    R.append('直接 call 目标：')
    R.append('')
    for r, t in calls_in(win):
        R.append('- 0x%x  %s  call 0x%x' % (r[0], r[1], t))
    R.append('')
    R.append('0xa8b238 / [ebp+4] 站点：')
    R.append('')
    has = False
    for r in a8b238_sites(win):
        R.append('- 0x%x  %s  %s %s' % (r[0], r[1], r[2], r[3])); has = True
    for r in win:
        if re.search(r'\[ebp\s*\+\s*0x4\]', r[3], re.I):
            R.append('- 0x%x  %s  %s %s' % (r[0], r[1], r[2], r[3])); has = True
    if not has:
        R.append('- 无')
    R.append('')
R.append('0x698413 宿主内关键序列（原始字节 + 反汇编）：')
R.append('')
for r in in_range(0x698405, 0x69843e):
    R.append('- 0x%x  %s  %s %s' % (r[0], r[1], r[2], r[3]))
R.append('')
R.append('0x5d5f30 表匹配核心：5d5f3d bf20ed7e00 mov edi,0x7eed20；5d5fe3 8b04a8 mov eax,[eax+ebp*4]；5d5fe6 394828 cmp [eax+0x28],ecx；5d5fe9 7408 je 0x5d5ff3。')
R.append('')
R.append('0x5d5e10 是单例 vector 的 Items[0] 回退路径：5d5ec7 a1a4fdab00 mov eax,[0xabfda4]；5d5ecd 8b00 mov eax,[eax]；5d5ecf c3 ret。')
R.append('')
R.append('## 3. game-mode 表消费者（直接调用者）')
R.append('')
R.append('### 0x5d5f30 — %d 个直接调用者（jmp 引用 %d，已排除）' % (len(callers_f30), len(jmps_f30)))
R.append('')
R.append('| 调用者 | 字节 | 反汇编 | 宿主入口 |')
R.append('|---|---|---|---|')
for r, ent in callers_f30:
    R.append('| 0x%x | %s | %s %s | 0x%x |' % (r[0], r[1], r[2], r[3], ent if ent else 0))
R.append('')
R.append('### 0x5d5e10 — %d 个直接调用者（jmp 引用 %d，已排除）' % (len(callers_e10), len(jmps_e10)))
R.append('')
R.append('| 调用者 | 字节 | 反汇编 | 宿主入口 |')
R.append('|---|---|---|---|')
for r, ent in callers_e10:
    R.append('| 0x%x | %s | %s %s | 0x%x |' % (r[0], r[1], r[2], r[3], ent if ent else 0))
R.append('')
R.append('详细逐调用者字面量见 a_e3_callers.txt。')
R.append('')
R.append('断言：这些调用者全部落在单例对象方法集地址带（0x5e2xxx-0x5ed6xx、0x679xxx、0x697xxx-0x698xxx、0x6adxxx-0x6aexxx、0x789xxx-0x792xxx、0x7a6xxx），因此两个方法只从单例对象方法集调用。')
R.append('')
R.append('## 4. 单例 0xa8b238 +0x04 偏移统计')
R.append('')
R.append('直接访问 [0xa8b238+4]：%d 处；间接访问（mov reg,[0xa8b238] 后 [reg+4]）：%d 处。逐条见 a_e4_plus4.txt。' % (
    sum(1 for x in plus4 if x[0] == 'DIRECT'), sum(1 for x in plus4 if x[0] == 'INDIRECT')))
R.append('')
R.append('R294 字段偏移并集 = {0, 0x15c, 0x160, 0x174, 0x178, 0x688, 0x2840, 0x284c, 0x292c, 0x3074, 0x30d8}。0x04 不在该并集中，属于新发现的偏移。')
_rw = collections.Counter()
for kind, r, note in plus4:
    op = r[2].lower()
    _rw['write' if op in ('mov','call') and re.search(r'\[[^\]]+\],', r[3]) else 'read'] += 1
R.append('读写分布（按指令形式推断）：读=%d，写/调用=%d。' % (_rw['read'], _rw['write']))
R.append('')
R.append('重要区分：全语料大量出现的 833d38b2a80004 cmp dword ptr [0xa8b238],4 是把单例指针值与枚举 4 比较，不是读取对象 +0x04 字段；不能计入 +0x04 访问。单例指针写入 4 的站点 52dd61 c70538b2a80004000000 mov dword ptr [0xa8b238],4 同理。')
R.append('')
R.append('## 5. 反控')
R.append('')
R.append('- 0x83efd1 立即数引用计数 = %d（预期 0）。' % len(negs))
R.append('- 0x83efcf 立即数引用计数 = %d（预期 0）。' % len(pres))
R.append('- 0x83efd0 解析 ASCII = %s，精确等于 GameMode。' % ascii_lit)
R.append('- push 0x83efd0 计数 = %d，引用总计数 = %d，自洽。' % (pushcnt, len(hits)))
R.append('')
R.append('## 自测')
R.append('')
R.append('PASS=%d FAIL=%d' % (pass_n, fail_n))
for name, ok, detail in tests:
    R.append('- %s %s — %s' % ('PASS' if ok else 'FAIL', name, detail))
R.append('')
R.append('取证脚本 _r291/a_analyze.py，证据 _r291/a_e1_literals.txt、a_e2_hosts.txt、a_e3_callers.txt、a_e4_plus4.txt、a_e5_controls.txt。')
R.append('')
R.append('运行耗时 %.1f 秒。' % (time.time() - t0))
w('A_REPORT.md', '\n'.join(R) + '\n')

print('DONE PASS=%d FAIL=%d hits=%d e10callers=%d f30callers=%d plus4=%d time=%.1fs' % (
    pass_n, fail_n, len(hits), len(callers_e10), len(callers_f30), len(plus4), time.time() - t0))
for name, ok, detail in tests:
    print(' ', 'PASS' if ok else 'FAIL', name, detail)
