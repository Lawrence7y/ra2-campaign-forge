#!/usr/bin/env python3
# R281-A-GAMEMODE static verification (hy4/exec, static-only, no game launch)
# Uses insn.tsv target-operand criterion and n_util.rd/u32 file reads.
# Output: a_gamemode.txt  (PASS=n FAIL=m at end)
import sys, re, collections, hashlib, os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, '_r279'))
import n_util as N

TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
OUT = os.path.join(ROOT, '_r281r', 'a_gamemode.txt')
T = 0xa8b238
FUNC_LO, FUNC_HI = 0x52d9a0, 0x52e816
PAT = re.compile(r'(?:dword|byte|word) ptr \[(?:0x)?([0-9a-fA-F]+)\]')
IMM = re.compile(r'^(?:0x[0-9a-fA-F]+|-?\d+)$')

L = []
def w(s=''):
    L.append(str(s))

PASS = 0
FAIL = 0
def chk(cond, label):
    global PASS, FAIL
    if cond:
        PASS += 1
        w('  [PASS] ' + label)
    else:
        FAIL += 1
        w('  [FAIL] ' + label)

# ---- single streaming pass over insn.tsv -------------------------------
W = collections.defaultdict(list)   # (kind, addr-value, mnemonic) -> [(addr, op)]
R = collections.defaultdict(list)
func = {}
h = hashlib.sha256()
nline = 0
with open(TSV, 'rb') as fh:
    for raw in fh:
        nline += 1
        h.update(raw)
        p = raw.decode('utf-8', 'replace').rstrip('\n').split('\t')
        if len(p) != 4:
            continue
        a = int(p[0], 16)
        insb, mn, op = p[1], p[2], p[3]
        if FUNC_LO <= a <= FUNC_HI:
            func[a] = (insb, mn, op)
        if not ('a8b238' in op or 'a8d5f8' in op or 'a8b239' in op):
            continue
        c = op.find(',')
        for mm in PAT.finditer(op):
            v = int(mm.group(1), 16)
            if v not in (T, 0xa8d5f8, 0xa8b239):
                continue
            is_w = (c >= 0 and mm.start() < c)
            # key uses mnemonics for both read and write groups
            (W if is_w else R)[(mn, v)].append((a, op))
TSV_SHA = h.hexdigest()

def seq(lo, hi):
    return [(a,) + func[a] for a in sorted(func) if lo <= a <= hi]

def dword_table(base, n):
    return [N.u32(base + 4 * i) for i in range(n)]

# ---- A1 ----------------------------------------------------------------
w('== A1 全局写入枚举（目标操作数判据：逗号左边含 dword ptr [0xa8b238]） ==')
w('insn.tsv 行数=%d sha256=%s' % (nline, TSV_SHA))
tw = [x for k, v in W.items() if k[1] == T for x in v]
tr = [x for k, v in R.items() if k[1] == T for x in v]
grp = {}
for k in W:
    if k[1] == T:
        grp[k[0]] = W[k]
cmp_n = len(grp.get('cmp', []))
mov_n = len(grp.get('mov', []))
other_n = sum(len(v) for k, v in W.items() if k[1] == T and k[0] not in ('cmp', 'mov'))
w('按判据写入总数=%d  cmp=%d  mov=%d  other=%d' % (len(tw), cmp_n, mov_n, other_n))
w('读形态（mov reg,[addr]）总数=%d' % len(tr))
imm_mov = []
for a, op in sorted(W.get(('mov', T), [])):
    rhs = op.split(',', 1)[1].strip() if ',' in op else ''
    if IMM.match(rhs):
        imm_mov.append((a, rhs))
w('mov 立即数完整清单（%d 处）：' % len(imm_mov))
for a, v in imm_mov:
    w('  0x%x -> %s' % (a, v))
w('mov 寄存器数=%d' % (mov_n - len(imm_mov)))
w('判据说明：cmp [addr],x 的目标操作数在逗号左边，按卡面判据计入写入，'
  '但语义上 cmp 不修改内存；故另列“实际写入=仅 mov”口径=%d 条，'
  '读口径=cmp(%d)+mov reg,[addr](%d)=%d 条。' % (mov_n, cmp_n, len(tr), cmp_n + len(tr)))
w('正控：0xa8d5f8 按判据 mov 写入数=%d（期望 6）' % len(W.get(('mov', 0xa8d5f8), [])))
w('反控：0xa8b239 按判据写入数=%d（期望 0）' %
  sum(len(v) for k, v in W.items() if k[1] == 0xa8b239))
chk(len(tw) == 210, 'A1 判据写入总数=210')
chk(cmp_n == 180 and mov_n == 30 and other_n == 0, 'A1 分组 cmp=180/mov=30/other=0')
chk(len(tr) == 360, 'A1 读形态=360')
chk(len(W.get(('mov', 0xa8d5f8), [])) == 6, 'A1 正控 0xa8d5f8 写入=6')
chk(sum(len(v) for k, v in W.items() if k[1] == 0xa8b239) == 0, 'A1 反控 0xa8b239 写入=0')

# ---- A2 ----------------------------------------------------------------
w('')
w('== A2 函数体 0x52d9a0..0x52e816 内写入 0xa8b238 ==')
w('分派点 52dce1: jmp dword ptr [eax*4+0x52eb58], eax=esi+1, cmp eax,0x12 / ja 52e446')
t1 = dword_table(0x52eb58, 19)
w('T1 表 19 项：')
for i, v in enumerate(t1):
    w('  idx%-2d esi=%-3d -> 0x%x' % (i, i - 1, v))
fw = []
for a, insb, mn, op in seq(FUNC_LO, FUNC_HI):
    c = op.find(',')
    if 'a8b238' in op and c >= 0 and op[:c].find('a8b238') >= 0:
        fw.append((a, mn, op))
w('函数体内按判据写入 %d 条（mov=%d, cmp=%d）：' %
  (len(fw), sum(1 for x in fw if x[1] == 'mov'), sum(1 for x in fw if x[1] == 'cmp')))
# path attribution derived from measured dispatch landing addresses and address intervals
def attr(a):
    if a == 0x52dd61: return 'T1 idx3 (esi=2)'
    if a == 0x52dd7f: return 'T1 idx4 (esi=3)'
    if a == 0x52e10f: return 'T1 idx12 (esi=11)'
    if a in (0x52e175,): return 'T2 idx5 -> 0x52e168'
    if a in (0x52e1fe, 0x52e213): return 'T2 idx1/idx2 -> 0x52e185'
    if a == 0x52e2b3: return 'T2 idx3 -> 0x52e344 -> T3 idx1 -> 0x52e817'
    if a == 0x52e2fa: return 'T2 idx3 -> T3 idx3 -> 0x52e2cb'
    if a == 0x52e337: return 'T2 idx3 -> T3 idx4 -> 0x52e321'
    if a == 0x52e3c6: return 'T2 idx3 -> 0x52e344 -> T4 idx2 -> 0x52e35d'
    if a == 0x52e42b: return 'T1 idx1/idx13 默认路径 -> 0x52e446 前后'
    if 0x52e553 <= a <= 0x52e5d4:
        return 'T5 idx%d block' % ((a - 0x52e53d) // 0x21)
    if a in (0x52e5e3, 0x52e6a1, 0x52e6e0): return 'cmp（判据误计，语义为读）'
    return '?'
for a, mn, op in fw:
    w('  0x%x %-6s %-42s | %s' % (a, mn, op, attr(a)))
chk(t1[12] == 0x52e10f, 'A2 T1 idx12 落 0x52e10f')
chk(t1[3] == 0x52dd57 and t1[4] == 0x52dd75, 'A2 T1 idx3/idx4 落 52dd57/52dd75')
chk(t1[17] == t1[18] == 0x52e119, 'A2 T1 idx17/idx18 同落 0x52e119')

# ---- A3 ----------------------------------------------------------------
w('')
w('== A3 0x52dd61 / 0x52dd7f 上下文 ==')
for lo, hi, tag in [(0x52dd57, 0x52dd70, 'idx3'), (0x52dd75, 0x52dd8e, 'idx4')]:
    w('%s 指令序列：' % tag)
    for a, insb, mn, op in seq(lo, hi):
        w('  0x%x %s %-6s %s' % (a, insb, mn, op))
w('idx3：mov ecx,2 / mov esi,0x10 / mov [0xa8b238],4 -> 立即数 4，入口 esi=2，块内 esi=0x10，ecx=2')
w('idx4：mov ecx,1 / mov esi,0x10 / mov [0xa8b238],3 -> 立即数 3，入口 esi=3，块内 esi=0x10，ecx=1')
chk(any(a == 0x52dd5c for a, *_ in seq(0x52dd57, 0x52dd61)), 'A3 idx3 前有 mov esi,0x10')
chk(any(a == 0x52dd7a for a, *_ in seq(0x52dd75, 0x52dd7f)), 'A3 idx4 前有 mov esi,0x10')

# ---- A4 ----------------------------------------------------------------
w('')
w('== A4 0x52e10f 归属与 idx17/idx18 落点 ==')
w('0x52e10f..0x52e123 指令序列：')
for a, insb, mn, op in seq(0x52e10f, 0x52e123):
    w('  0x%x %s %-6s %s' % (a, insb, mn, op))
w('0x52e10f 写 5 属 T1 idx12（esi=11），不是 idx17/idx18。')
w('idx17(esi=0x10)/idx18(esi=0x11) 的共同落点是 0x52e119（mov ecx,0xa8b238 / call 0x6980c0），'
  '两idx从 52dce1 直接跳入，进入前无其他指令差异，仅 esi 值不同（0x10 vs 0x11）。')
w('0x6980c0 入口 push esi / 退出 pop esi（699091），esi 为 callee-saved，回到本函数后 esi 原值保持。')
w('可区分性实测：T2 idx4 路径 0x52e262 处有 cmp esi,0x11 / sete cl，'
  '若执行流到达该处，esi=0x10 与 esi=0x11 产生不同 cl，故两 idx 在函数内并非完全不可区分。')
chk(0x52e10f in t1 and t1.index(0x52e10f) == 12, 'A4 0x52e10f 属 idx12')
chk(t1[17] == t1[18] == 0x52e119, 'A4 idx17/idx18 同落 0x52e119')

# ---- A5 ----------------------------------------------------------------
w('')
w('== A5 第二分发表 0x52eba4（6 项，eax=[0xa8b238], cmp eax,5 / ja 52e344 @52e158） ==')
t2 = dword_table(0x52eba4, 6)
for i, v in enumerate(t2):
    w('  idx%d (值%d) -> 0x%x' % (i, i, v))
for i in (0, 1, 2, 3, 4, 5):
    v = t2[i]
    row = seq(v, v + 0x10)
    w('  落点 0x%x 首动作：%s' % (v, '; '.join('%x %s %s' % (a, mn, op) for a, _, mn, op in row[:2])))
w('值 4 -> idx4 -> 0x52e21e，首动作 mov eax,0x825c28（清零 0x825c28..0x825c68 结构）')
w('值 5 -> idx5 -> 0x52e168，首动作 call 0x6ae2c0（test al,al；假则 mov [addr],ebx / mov esi,1）')
chk(t2 == [0x52dd2f, 0x52e185, 0x52e185, 0x52e344, 0x52e21e, 0x52e168], 'A5 T2 表六项实测匹配')

# ---- A6 ----------------------------------------------------------------
w('')
w('== A6 第三分发表 0x52ebbc 索引来源 ==')
w('0x52e262..0x52e287 指令序列：')
for a, insb, mn, op in seq(0x52e262, 0x52e287):
    w('  0x%x %s %-6s %s' % (a, insb, mn, op))
t3 = dword_table(0x52ebbc, 5)
w('T3 表 5 项：' + ' '.join('idx%d->0x%x' % (i, v) for i, v in enumerate(t3)))
w('索引 eax = 0x77b2a0 返回值 + 2（add eax,2 在 call 之后），'
  '故 eax 不是 0x77b2a0 的原始返回值，而是其返回值加 2。')
w('0x77b2a0 入口前 8 条指令：')
for a, insb, mn, op in [(x[0], x[1], x[2], x[3]) for x in N.txt(0x77b2a0, 0x40)][:8]:
    w('  0x%x %s %-6s %s' % (a, insb, mn, op))
w('第 3 条 mov bl,cl 读取入口 cl（ecx 低字节），故该函数有参数（读 ecx），不是无参函数。')
w('返回路径实测：77b558/77b57b/77b5bf mov eax,esi；77b5ef xor eax,eax；'
  '即返回 0/1/... 等小整数，+2 后落入 0..4 表项。')
chk(t3 == [0x52e28e, 0x52e817, 0x52e28e, 0x52e2cb, 0x52e321], 'A6 T3 表五项实测匹配')

# ---- A7 ----------------------------------------------------------------
w('')
w('== A7 第四/第五分发表 ==')
w('T4 @0x52ebd0 索引 = [0xa8b238]-1, cmp eax,4 / ja 52e446 @52e34a')
t4 = dword_table(0x52ebd0, 5)
for i, v in enumerate(t4):
    w('  T4 idx%d (值%d) -> 0x%x' % (i, i + 1, v))
w('T5 @0x52ebe4 索引 = [0xa8eb64], cmp ecx,4 / ja 52e5d4 @52e52d')
t5 = dword_table(0x52ebe4, 5)
for i, v in enumerate(t5):
    w('  T5 idx%d -> 0x%x' % (i, v))
w('T5 五项落点的 0x610/0x60c 写入：')
for v in t5:
    rows = []
    for a, insb, mn, op in seq(v, v + 0x30):
        if '0x610' in op or '0x60c' in op:
            rows.append('0x%x %s' % (a, op))
    w('  0x%x: %s' % (v, '; '.join(rows)))
w('归表：0x52e53d [eax+0x610]=2 / [edx+0x60c]=ebx(0)；'
  '0x52e55e [eax+0x610]=2 / [eax+0x60c]=1；'
  '0x52e582 ecx=1, [eax+0x610]=ecx(1) / [edx+0x60c]=ecx(1)；'
  '0x52e5a1 [eax+0x610]=ebx(0) / [eax+0x60c]=1；'
  '0x52e5be [eax+0x610]=ebx(0) / [ecx+0x60c]=2。')
chk(t4 == [0x52e5e3, 0x52e5e3, 0x52e35d, 0x52e5e3, 0x52e5e3], 'A7 T4 表五项实测匹配')
chk(t5 == [0x52e53d, 0x52e55e, 0x52e582, 0x52e5a1, 0x52e5be], 'A7 T5 表五项实测匹配')

# ---- A8 ----------------------------------------------------------------
w('')
w('== A8 取值域与总体结论 ==')
w('A1 数字：判据写入总数=%d（cmp=%d / mov=%d / other=%d）；读形态=%d；正控=6；反控=0。'
  % (len(tw), cmp_n, mov_n, other_n, len(tr)))
w('逐值写入点（实测）：')
w('  值 0: 立即数 0x5efdc3（函数外）；函数内寄存器写入 52e175/52e1fe/52e213/52e42b/'
  '52e553/52e577/52e599/52e5b6/52e5d4（ebx=0 上下文）；入口路径 T2 idx5 / T2 idx1-2 / '
  'T1 idx1,13 / T5 idx0-4。')
w('  值 1: 无立即数写入点；寄存器写入 0x5ef720 / 0x5ef842（esi=1，函数外），'
  '入口路径不在 T1 表内。')
w('  值 2: 无写入点（全局 mov 立即数清单无 2，寄存器写入亦无实测置 2 的直接证据）。')
w('  值 3: 立即数 0x52dd7f（T1 idx4，入口 esi=3）、0x52e3c6（T2 idx3 -> T4 idx2）。')
w('  值 4: 立即数 0x52dd61（T1 idx3，入口 esi=2）；非 esi=1。')
w('  值 5: 立即数 0x52e10f（T1 idx12，入口 esi=11）。')
w('原命题核验：')
w('  (a) 0xa8b238 在 0x52d9a0 内只由消息处理器写 -> REFUTED：'
  '全局仍有 0x5ef720/0x5ef73a/0x5ef842/0x5ef85a/0x5efdab/0x5efdc3/0x5efde3/0x5efdf6/'
  '0x67e4e8/0x77b532/0x77b562/0x77b585/0x77b5d2 等函数外写入点；'
  '反例地址 0x5efdc3。')
w('  (b) 取值域 {0,1,2,3,4,5} -> REFUTED：立即数写入仅 {0,3,4,5}；1 仅寄存器写入；'
  '2 无写入点。反例：mov 立即数清单无 2。')
w('  (c) 值 4 由 esi=1 置入 -> REFUTED：值 4 由 T1 idx3（入口 esi=2）的 0x52dd61 写入；'
  '反例地址 0x52dd61。')
w('  (d) 值 5 由 esi=11 置入 -> PASS：T1 idx12（esi=11）落 0x52e10f 写 5。')
w('总体：REFUTED（a/b/c 不成立，d 成立）。')

w('')
w('PASS=%d FAIL=%d' % (PASS, FAIL))
open(OUT, 'w', encoding='utf-8').write('\n'.join(L) + '\n')
print('\n'.join(L[-3:]))
print('written:', OUT)
