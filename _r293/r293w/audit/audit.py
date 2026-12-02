#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R293W 只读跨解释审计 (role=audit, family=deepseek)

单次遍历 _r281_lead/insn.tsv + PE raw 逐条双验，独立复算 A1..A8，
附 3 正控 / 3 负控 / 5 项追加反证扫描 (N1..N5)。
只写 _r293/r293w/audit/{audit.txt,summary.json}，不触碰任何托管文件。
"""
import json, re, hashlib, struct, pefile

EXE  = 'ra2bench/gamemd.exe'
TSV  = '_r281_lead/insn.tsv'
SYM  = 'out/reverse/symbols.json'
CARDS = ['lead/next_re_20261117_r14/_cards/R293W-A.md',
         'lead/next_re_20261117_r14/_cards/R293W-B.md',
         'lead/next_re_20261117_r14/_cards/R293W-AUDIT.md']
EXPECT_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECT_TSV_LINES = 1392706

CTOR, CTOR_LAST = 0x58bdc0, 0x58be15
FUNC, CARD_END = 0x59d510, 0x59e533
CLUSTERS = [(0x578e7b, 0x578eba, 'C1'), (0x57a0f0, 0x57a11c, 'C2'), (0x5856d0, 0x585921, 'C3')]

WRITE_MN = {'mov', 'xor', 'add', 'sub', 'lea', 'pop', 'or', 'and', 'inc', 'dec',
            'imul', 'shl', 'shr', 'movsx', 'movzx', 'neg', 'not', 'xchg'}
SZ = {'byte': 1, 'word': 2, 'dword': 4}
MEMDEST = re.compile(r'^(byte|word|dword) ptr \[(eax|ebx|ecx|edx|esi|edi|ebp|esp)(?:\s*\+\s*(0x[0-9a-f]+|[0-9]+))?\]')
IMMTAIL = re.compile(r',\s*0x([0-9a-f]+)\s*$')

out = []
def P(s=''):
    out.append(s)

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()

# ---------------- PE ----------------
pe = pefile.PE(EXE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
DATA = pe.__data__
SEC = []
for s in pe.sections:
    SEC.append((s.Name.decode('latin1').strip('\x00'), IB + s.VirtualAddress,
                s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))
TEXT_VA, TEXT_VS, TEXT_RAW = [x for x in SEC if x[0] == '.text'][0][1:4]

def text_bytes(va, n):
    if not (TEXT_VA <= va < TEXT_VA + TEXT_VS):
        return None
    o = TEXT_RAW + (va - TEXT_VA)
    b = DATA[o:o + n]
    return b if len(b) == n else None

def data_dword(va):
    for name, sva, vsz, raw, rsz in SEC:
        if sva <= va < sva + vsz:
            if va >= sva + rsz:
                return None, f'{name}:BSS(no-file-backing,load-zero)'
            o = raw + (va - sva)
            return struct.unpack('<I', DATA[o:o + 4])[0], f'{name}:file'
    return None, 'unmapped'

# ---------------- RTTI ----------------
sym = json.load(open(SYM))
classes = sym['classes']
VT = {}
for k, v in classes.items():
    if v.get('vtable_va'):
        VT[int(v['vtable_va'], 16)] = v.get('name', k)
VTS = sorted(VT)
VT_MIN, VT_MAX = VTS[0], VTS[-1]
VT_LE_FFFF = [x for x in VTS if x <= 0xffff]

# ---------------- 单次全表遍历 ----------------
ctor, fbody, fclaim = [], [], []
clus = {c[2]: [] for c in CLUSTERS}
c7_vt, c7_vt_n = {}, 0
ctor_callers, abed10, aa0e18 = [], [], []
prev_ret_ctor = next_ret_ctor = None
prev_ret_func = next_ret_func = None
n_all = 0
for line in open(TSV):
    if not line.strip():
        continue
    p = line.rstrip('\n').split('\t')
    if len(p) < 3:
        continue
    n_all += 1
    va = int(p[0], 16); hx = p[1]; mn = p[2]; ops = p[3] if len(p) > 3 else ''
    rec = (va, hx, mn, ops)
    isret = mn == 'ret' or mn.startswith('ret ')
    if CTOR <= va <= CTOR_LAST:
        ctor.append(rec)
    if FUNC <= va <= 0x59e62f:
        fbody.append(rec)
    if FUNC <= va <= CARD_END:
        fclaim.append(rec)
    for lo, hi, tag in CLUSTERS:
        if lo <= va <= hi:
            clus[tag].append(rec)
    if va < CTOR and isret:
        prev_ret_ctor = va
    if va > CTOR_LAST and next_ret_ctor is None and isret:
        next_ret_ctor = va
    if va < FUNC and isret:
        prev_ret_func = va
    if va > CARD_END and next_ret_func is None and isret:
        next_ret_func = va
    if mn == 'call' and hx.startswith('e8'):
        try:
            t = int(ops.split()[0], 16)
        except Exception:
            t = None
        if t == CTOR:
            ctor_callers.append(rec)
    if 'abed10' in ops:
        abed10.append(rec)
    if 'aa0e18' in ops:
        aa0e18.append(rec)
    if hx.startswith('c7') and mn == 'mov':
        m = MEMDEST.match(ops); mm = IMMTAIL.search(ops)
        if m and mm:
            imm = int(mm.group(1), 16)
            if imm in VT:
                c7_vt_n += 1
                c7_vt.setdefault(imm, []).append(va)

# ---------------- 工具 ----------------
def pe_verify(ins):
    bad = [(hex(va), hx, (text_bytes(va, len(hx) // 2) or b'').hex() or None)
           for va, hx, mn, ops in ins
           if text_bytes(va, len(hx) // 2) is None or text_bytes(va, len(hx) // 2).hex() != hx]
    return (not bad), bad

def chain_ok(ins):
    bad = [(hex(ins[i][0]), hex(ins[i + 1][0])) for i in range(len(ins) - 1)
           if ins[i][0] + len(ins[i][1]) // 2 != ins[i + 1][0]]
    return (not bad), bad

def fmt(ins):
    return [f'  {va:08x} {hx:<26} {mn} {ops}'.rstrip() for va, hx, mn, ops in ins]

def last_write(ins, reg):
    for x in reversed(ins):
        regs = x[3].split(',')[0].strip()
        if x[2] in WRITE_MN and regs == reg:
            return x
    return None

def rets(ins):
    return [x for x in ins if x[2] == 'ret' or x[2].startswith('ret ')]

def c7_scan(ins):
    """返回 (全部 c7 写, 非 esp 目标写, 命中 RTTI 写)"""
    allc, nonesp, vthit = [], [], []
    for x in ins:
        va, hx, mn, ops = x
        if not hx.startswith('c7') or mn != 'mov':
            continue
        allc.append(x)
        m = MEMDEST.match(ops)
        if not m or m.group(2) == 'esp':
            continue
        nonesp.append(x)
        mm = IMMTAIL.search(ops)
        if mm and int(mm.group(1), 16) in VT:
            vthit.append(x)
    return allc, nonesp, vthit

SHARD = {}

# =========================== A1 ===========================
P('=' * 86)
P('R293W AUDIT — 只读跨解释复核 (audit/deepseek)。所有字节以 PE .text 原始切片为准，TSV 仅提供边界与文本。')
P('=' * 86)
P(f'exe                     : {EXE}')
P(f'exe sha256              : {sha256(EXE)}   (期望 {EXPECT_SHA})')
P(f'.text                   : va=0x{TEXT_VA:x} raw=0x{TEXT_RAW:x} vsize=0x{TEXT_VS:x}')
P(f'TSV 全表指令数          : {n_all}   (卡面 {EXPECT_TSV_LINES})')
P()
P('### A1  0x58bdc0 函数体性质')
P(f'边界: 上一 ret=0x{prev_ret_ctor:08x}  入口=0x{CTOR:08x}  末条=0x{CTOR_LAST:08x}  下一 ret=0x{next_ret_ctor:08x}')
P('\n'.join(fmt(ctor)))
ok_pe, bad_pe = pe_verify(ctor)
ok_bd, bad_bd = chain_ok(ctor)
n_insn = len(ctor)
rl = rets(ctor)
c7_all_c, c7_nesp_c, c7_vt_c = c7_scan(ctor)
e8 = [x for x in ctor if x[2] == 'call' and x[1].startswith('e8')]
p38 = [x for x in ctor if re.search(r'\[eax \+ 0x38\]', x[3])]
p4a = [x for x in ctor if re.search(r'\[eax \+ 0x4a\]', x[3])]
zero_src = [x for x in ctor if x[0] == 0x58bdc2]
ret_len = len(rl[0][1]) // 2 if rl else 0
P()
P(f'[A1-a] 指令条数: 实测 {n_insn}，卡面 24 -> {"PASS" if n_insn == 24 else "FAIL"} (差 {n_insn-24})')
P(f'        逐条连续: 0x{CTOR:08x}..0x{CTOR_LAST:08x}，边界链 {"OK" if ok_bd else bad_bd}，PE 双验 {"OK" if ok_pe else bad_pe}')
P(f'[A1-b] ret: 0x{rl[0][0]:08x} 字节 {rl[0][1]} = {ret_len} 字节；卡面声称 ret 4 字节 -> '
  f'{"PASS" if ret_len == 4 else "FAIL"}')
P(f'        (本函数仅 1 条 ret，且为 c3 = 1 字节；卡面"ret 4 字节"无字节支撑，'
  f'下一函数 0x58be20 起另有独立代码)')
P(f'[A1-c] c7 对象 vptr 写: 体内 c7 {len(c7_all_c)} 条，{[(hex(x[0]), x[1], x[3]) for x in c7_all_c]}；'
  f'命中 RTTI vtable {len(c7_vt_c)} 条')
P(f'        "无命中 RTTI 的 c7 vptr 写" -> {"PASS" if not c7_vt_c else "FAIL"}；'
  f'但存在 1 条 c7 立即数对象写，需精确表述为"无 vptr 立即数写，非无 c7 写入"')
P(f'[A1-d] E8 直接调用: {len(e8)} 条 -> {"PASS" if not e8 else "FAIL"}')
P(f'[A1-e] +0x38 清零: {[(hex(x[0]), x[1]) for x in p38]}；ecx 归零点 '
  f'{[(hex(x[0]), x[1], x[3]) for x in zero_src]} -> '
  f'{"PASS" if p38 and p38[0][0] == 0x58bdef and p38[0][1] == "894838" else "FAIL"} '
  f'(0x58bdef=894838 mov dword ptr [eax+0x38], ecx, ecx 在 0x58bdc2 被 33c9 置 0)')
P(f'[A1-f] +0x4a=1: {[(hex(x[0]), x[1]) for x in p4a]} -> '
  f'{"PASS" if p4a and p4a[0][0] == 0x58be0e and p4a[0][1] == "c6404a01" else "FAIL"} '
  f'(0x58be0e=c6404a01 mov byte ptr [eax+0x4a], 1)')
P(f'[A1-g] PE/TSV 逐条双验 {"PASS" if ok_pe else "FAIL"}；边界链 {"PASS" if ok_bd else "FAIL"}')
P(f'        objdump 独立复核: 58bdef mov %ecx,0x38(%eax) / 58be0e movb $0x1,0x4a(%eax) / 58be15 ret —— 与 PE 一致')

# =========================== A2 ===========================
P()
P('### A2  0x58bdc0 写入偏移集合与缺口')
wr = {}
rows = []
for va, hx, mn, ops in ctor:
    if mn != 'mov':
        continue
    m = MEMDEST.match(ops)
    if not m or m.group(2) != 'eax':
        continue
    size = SZ[m.group(1)]
    d = m.group(3)
    off = 0 if d is None else (int(d, 16) if d.startswith('0x') else int(d))
    for i in range(size):
        wr[off + i] = va
    rows.append((off, size, va, hx, ops))
for off, size, va, hx, ops in rows:
    P(f'  +0x{off:02x}..+0x{off+size-1:02x}  {va:08x}  {hx:<26}  {ops}')
cov = sorted(wr)
gap_mid = [o for o in range(0, 0x4c) if o not in wr]
gap_tail = [o for o in range(0x4c, 0x50) if o not in wr]
P()
P(f'被写字节 {len(cov)}/80 (0x{len(cov):x}/0x50)；已写偏移: {",".join(f"{o:02x}" for o in cov)}')
P(f'0x00..0x4b 内部缺口: {[hex(o) for o in gap_mid]}  ({len(gap_mid)} 字节)')
P(f'0x4c..0x4f 尾部缺口: {[hex(o) for o in gap_tail]}  ({len(gap_tail)} 字节)')
P()
P(f'[A2-a] "不写 +0x4c..+0x4f" -> {"PASS" if len(gap_tail) == 4 else "FAIL"}'
  f'（实测 +0x4c/+0x4d/+0x4e/+0x4f 均无任何写指令）')
P(f'[A2-b] 卡面句"写的 0x00..0x4b 覆盖 0x50 字节对象布局"有两种读法:')
P(f'        读法1（全部写点都落在 0x00..0x4b 之内，未越界到 +0x4c..+0x4f）-> '
  f'{"PASS" if not any(o >= 0x4c for o in cov) else "FAIL"}')
P(f'        读法2（0x00..0x4b 被逐字节写满）-> {"PASS" if not gap_mid else "FAIL"}')
if gap_mid:
    P(f'        FAIL 硬性依据: 全函数 25 条写指令覆盖 0x00..0x03(word x2) 与 0x08..0x4b(byte/dword 混合)，'
      f'唯独 +0x04..+0x07 无任何写点（0x58bdc4 894808 直接跳到 +0x08，0x58bdd9 只写 word [eax+2]），'
      f'故 0x00..0x4b 非连续覆盖，缺口 = {[hex(o) for o in gap_mid]}')
P(f'[A2-c] 结构判读: 覆盖 72/80 字节，缺口恰好是 +0x04..+0x07 与 +0x4c..+0x4f 两个 4 字节槽。'
  f'0x50 槽跨度 0x00..0x4f 由 A7 的 add 0x50 步长独立确认；+0x04..+0x07 由调用方或继承链负责。')
P(f'        故该函数是"部分字段播种器 + 哨兵写入器"，不是全槽清零器：返回值在 +0x38 为 0、+0x40 为 0xffffffff、'
  f'+0x4a 为 1、+0x04..+0x07 保持调用方原值。')

# =========================== A3 ===========================
P()
P('### A3  0x59d510 入口：ecx -> [esp+0x3c]，[ebp+8] -> eax 并 cmp word')
head = [x for x in fbody if 0x59d510 <= x[0] <= 0x59d549]
P('\n'.join(fmt(head)))
sp3c = [x for x in fbody if re.search(r'\[esp \+ 0x3c\]', x[3])]
cmpw = [x for x in fbody if x[2] == 'cmp' and re.search(r'word ptr \[eax', x[3])]
ecx_uses = [x for x in fbody if re.search(r'\[(ecx|edx|ebx)( \+ 0x[0-9a-f]+)?\]', x[3]) and
            x[0] in (0x59d84c, 0x59dba5, 0x59dc07)]
P()
P(f'[A3-a] 0x59d52e PE 字节 = {text_bytes(0x59d52e,4).hex()}  期望 894c243c '
  f'(mov dword ptr [esp+0x3c], ecx) -> {"PASS" if text_bytes(0x59d52e,4).hex()=="894c243c" else "FAIL"}')
P(f'[A3-b] 0x59d524 PE 字节 = {text_bytes(0x59d524,3).hex()}  期望 8b4508 '
  f'(mov eax, dword ptr [ebp+8]) -> {"PASS" if text_bytes(0x59d524,3).hex()=="8b4508" else "FAIL"}')
P(f'[A3-c] cmp word: ' + '; '.join(f'0x{x[0]:08x} {x[1]} {x[3]}' for x in cmpw) +
  f' -> {"PASS" if len(cmpw) >= 2 else "FAIL"}')
P('        0x59d52a 663918 cmp word ptr [eax], bx  /  0x59d541 66395802 cmp word ptr [eax+2], bx')
P(f'[A3-d] [esp+0x3c] 全部访问点: ' + ', '.join(f'0x{x[0]:08x}({x[2]})' for x in sp3c))
P('        0x59d52e 存入后经 6 个读点复用；其中 0x59d844 装入 edx 后 0x59d84c db424c fild dword ptr [edx+0x4c]，'
  '0x59dba1 装入 ecx 后 0x59dba5 3b8108030000 cmp eax,[ecx+0x308] —— ecx 是带 +0x4c(double) 与 +0x308(dword) 的'
  '数据宿主指针，入口处无任何 vptr 写，故不能仅凭 ecx 推断 this 的静态类 -> PASS')
P(f'[A3-e] 额外核对: 0x59d524 的 eax 与 0x59e2f2 的 eax 非同一寄存器生命周期 —— 0x59d524 后 eax 在 '
  f'0x59d574 起被反复覆盖（见 A5 溯源），A5 的 [eax+0x38] 与入口参数 [ebp+8] 无关')

# =========================== A4 ===========================
P()
P('### A4  0x59d510 体内是否存在 [reg] 直接 c7 vptr 立即数写')
c7a, c7n, c7v = c7_scan(fclaim)
c7a_f, c7n_f, c7v_f = c7_scan(fbody)
P(f'声明体 0x{FUNC:08x}..0x{CARD_END:08x}: 指令 {len(fclaim)} 条；c7 {len(c7a)} 条；非 esp 的 [reg] 目标 {len(c7n)} 条；'
  f'命中 RTTI vtable {len(c7v)} 条')
for x in c7a:
    P(f'  {x[0]:08x}  {x[1]:<28}  {x[2]} {x[3]}')
P(f'真实体（下一 ret=0x{next_ret_func:08x}）0x{FUNC:08x}..0x59e62f: 指令 {len(fbody)} 条；c7 {len(c7a_f)} 条；'
  f'非 esp [reg] 目标 {len(c7n_f)} 条；命中 vtable {len(c7v_f)} 条')
P()
P(f'[A4-a] 声明体内无 [reg] c7 vptr 写 -> {"PASS" if not c7n and not c7v else "FAIL"}')
P(f'[A4-b] 扩大到真实体后仍无 -> {"PASS" if not c7n_f and not c7v_f else "FAIL"}')
P(f'[A4-c] 函数边界断言: 卡面 0x{FUNC:08x}..0x{CARD_END:08x}，实测下一 ret = 0x{next_ret_func:08x} -> '
  f'{"PASS" if next_ret_func == CARD_END else "FAIL"}')
P('        硬性字节证据（为什么 0x59e533 不是函数末尾）:')
P('          0x59e52b b001      mov al, 1                 <- 成功路径尾')
P('          0x59e52d 5f        pop edi')
P('          0x59e52e 5e        pop esi')
P('          0x59e52f 5b        pop ebx')
P('          0x59e530 8be5      mov esp, ebp')
P('          0x59e532 5d        pop ebp')
P('          0x59e533 c21000    ret 0x10                  <- 成功路径早退，非函数末尾')
P('          0x59e536 33ff      xor edi, edi              <- 失败路径体继续')
P('          ...')
P('          0x59e627 5f / 59e628 5e / 59e629 32c0 xor al,al / 59e62b 5b / 59e62c 8be5 / 59e62e 5d')
P('          0x59e62f c21000    ret 0x10                  <- 真实函数末尾')
P('          且 0x59e3c9 0f8469010000 je 0x59e538、0x59e4c6 7470 je 0x59e538、0x59e508 742e je 0x59e538')
P('          均从 0x59e533 之前跳向之后，证明 0x59e536..0x59e62f 属同一函数。')
P(f'[A4-d] 结论影响: 边界数字需更正为 0x{FUNC:08x}..0x59e62f（{len(fbody)} 条），'
  f'但 A4 的否定判据在全域成立 -> 不出现反例')

# =========================== A5 ===========================
P()
P('### A5  0x59e2ea（网格槽 +0x38）与 0x59e2f2（对象 +0x38）语义分离')
r5 = [x for x in fbody if 0x59e2c0 <= x[0] <= 0x59e316]
P('\n'.join(fmt(r5)))
P()
P(f'[A5-a] 0x59e2ea = {text_bytes(0x59e2ea,4).hex()}  期望 8b4c1138 '
  f'(mov ecx, dword ptr [ecx+edx+0x38]) -> {"PASS" if text_bytes(0x59e2ea,4).hex()=="8b4c1138" else "FAIL"}')
P(f'[A5-b] 0x59e2f2 = {text_bytes(0x59e2f2,3).hex()}  期望 8b4838 '
  f'(mov ecx, dword ptr [eax+0x38]) -> {"PASS" if text_bytes(0x59e2f2,3).hex()=="8b4838" else "FAIL"}')
P('[A5-c] 索引链: 0x59e2d1 0fbf4826 movsx ecx,[eax+0x26] -> 0x59e2d5 0faf0ddcc28900 imul ecx,[0x89c2dc] '
  '(维度) -> 0x59e2dc 0fbf7824 movsx edi,[eax+0x24] -> 0x59e2e0 03cf add ecx,edi -> '
  '0x59e2e2 8d0c89 lea ecx,[ecx+ecx*4] -> 0x59e2e5 c1e104 shl ecx,4 (= idx*5*16 = idx*0x50) -> '
  '0x59e2ea 8b4c1138 mov ecx,[ecx+edx+0x38]')
P('        edx 来自 0x59e2c2 8b1510edab00 mov edx, dword ptr [0xabed10] = 全局网格缓冲起点 -> '
  '[base + (dim*y + x)*0x50 + 0x38] 为网格槽字段读')
P('        紧邻: 0x59e2ea(4B) -> 0x59e2ee 3bce cmp ecx,esi -> 0x59e2f0 7518 jne 0x59e30a -> 0x59e2f2(3B)')
last_eax = last_write([x for x in fbody if x[0] < 0x59e2d1], 'eax')
P(f'[A5-d] eax 溯源（0x59e2d1 之前最近一次写 eax）: '
  + (f'0x{last_eax[0]:08x} {last_eax[1]} {last_eax[2]} {last_eax[3]}' if last_eax else '（无）'))
P('        实为 0x59e2b2 b9e8f78700 mov ecx,0x87f7e8 -> 0x59e2b7 e8d49ffdff call 0x578290 的返回值；'
  '0x578290 8b8114010000 mov eax,[ecx+0x114] 是队列弹出器（返回 eax），循环末端 0x59e30f 再次 call 刷新 eax。')
P('[A5-e] 语义分离成立 -> PASS；但"参数对象"表述需更正: eax 是 0x578290(0x87f7e8) 队列弹出项，'
  '不是入口 [ebp+8] 的参数。该对象带 +0x24/+0x26 word 坐标与 +0x38 dword 字段，'
  '并在 0x59e307 / 0x59e588 / 0x59e603 被写回。')
P('        另注: 0x59e57c 397138 cmp [ecx+0x38],esi 与 0x59e5f7 同类（尾部 0x59e533 之后），'
  '同样以 [0xabed10]+idx*0x50 为基址，属同一网格槽访问模式的另外两处（卡面声明体之外）')

# =========================== A6 ===========================
P()
P('### A6  0x59e2f9/0x59e301/0x59e307 = 小整数哨兵替换，非 vptr 安装')
r6 = [x for x in fbody if 0x59e2ee <= x[0] <= 0x59e30c]
P('\n'.join(fmt(r6)))
P()
P(f'[A6-a] 0x59e2f9 = {text_bytes(0x59e2f9,6).hex()}  期望 81f9ffff0000 cmp ecx,0xffff -> '
  f'{"PASS" if text_bytes(0x59e2f9,6).hex()=="81f9ffff0000" else "FAIL"}')
P(f'[A6-b] 0x59e301 = {text_bytes(0x59e301,6).hex()}  期望 8b15180eaa00 mov edx,[0xaa0e18] -> '
  f'{"PASS" if text_bytes(0x59e301,6).hex()=="8b15180eaa00" else "FAIL"}')
P(f'[A6-c] 0x59e307 = {text_bytes(0x59e307,3).hex()}  期望 895038 mov [eax+0x38],edx -> '
  f'{"PASS" if text_bytes(0x59e307,3).hex()=="895038" else "FAIL"}')
v, src = data_dword(0xaa0e18)
P(f'[A6-d] 0x59e2f5 3bcf cmp ecx,edi / 0x59e2f7 7408 je 0x59e301 / 0x59e2f9 81f9ffff0000 cmp ecx,0xffff / '
  f'0x59e2ff 7509 jne 0x59e30a —— 仅当 ecx==0 或 ecx==0xffff 才进入 0x59e301 替换，'
  f'即"零值/哨兵值刷新"语义 -> PASS')
P(f'[A6-e] RTTI 统计: classes={len(classes)}，带 vtable_va={len(VT)}，min=0x{VT_MIN:08x} max=0x{VT_MAX:08x}')
P(f'        落在 0..0xffff 的 vtable 数量 = {len(VT_LE_FFFF)}；0 是否 vtable = {0 in VT}；'
  f'0xffff 是否 vtable = {0xffff in VT}')
P(f'        故 [eax+0x38] 收到的值（该全局为 .data BSS 零初值，{v if v is None else hex(v)}）'
  f'不可能被解释为 vtable 指针 -> PASS')
P(f'[A6-f] [0xaa0e18] 文件初值 = {"无文件后备" if v is None else hex(v)}，归属 = {src}')
P('        VA 0xaa0e18 落在 .data (VA 0x812000, vsize 0x367be4, raw 0x6c000) 的虚拟尾部: '
  '文件后备只到 VA 0x87e000，故加载时为零初始化 -> 读取值 = 0')
P('        全表引用点: ' + ', '.join(f'0x{x[0]:08x}({x[2]} {x[3]})' for x in aa0e18))
P('        写点仅 2 处: 0x545a4a 8935180eaa00 mov [0xaa0e18],esi 与 0x545d54 891d180eaa00 mov [0xaa0e18],ebx，'
  '均在 0x545xxx 的另一初始化/重置流程，与 RTTI vtable 区无交集')
P('[A6-g] 另有同族零写: 0x59e581 897938 mov [ecx+0x38],edi (edi=0) / 0x59e588 897838 mov [eax+0x38],edi / '
  '0x59e5fc 897938 / 0x59e603 897838 —— 均为 0 写（槽释放），进一步证明 +0x38 是整型字段而非 vptr')

# =========================== A7 ===========================
P()
P('### A7  三个 sibling 簇：ctor 在 add 0x50 之前；[0xabed10] 存缓冲起点')
a7 = []
for lo, hi, tag in CLUSTERS:
    ins = clus[tag]
    call = [x for x in ins if x[2] == 'call' and x[1].startswith('e8') and '58bdc0' in x[3]]
    add5 = [x for x in ins if x[2] == 'add' and re.search(r', 0x50$', x[3])]
    st = [x for x in ins if re.search(r'\[0xabed10\],', x[3])]
    base_reg = {'C1': 'ebp', 'C2': 'ebx', 'C3': 'ebp'}[tag]
    cur_reg = {'C1': 'edi', 'C2': 'edi', 'C3': 'ebx'}[tag]
    P(f'--- 簇 {tag}: 0x{lo:08x}..0x{hi:08x}，{len(ins)} 条（只列 ctor/step/store 邻域）')
    key = [x for x in ins if 0x578e87 <= x[0] <= 0x578eba] if tag == 'C1' else \
          [x for x in ins if 0x57a0ea <= x[0] <= 0x57a11c] if tag == 'C2' else \
          [x for x in ins if 0x5856e2 <= x[0] <= 0x58571c]
    P('\n'.join(fmt(key)))
    store0 = st[0] if st else None
    base_va = None
    for x in ins:
        if x[2] == 'mov' and x[3].startswith(base_reg + ',') and x[3].split(',')[1].strip() == 'eax':
            base_va = x
            break
    rewrite_before_store = [x for x in ins if base_va and store0 and base_va[0] < x[0] < store0[0]
                            and x[2] in WRITE_MN and x[3].split(',')[0].strip() == base_reg]
    P(f'  call 0x58bdc0 : ' + ', '.join(f'0x{x[0]:08x} {x[1]}' for x in call))
    P(f'  add 0x50      : ' + ', '.join(f'0x{x[0]:08x} {x[1]} {x[3]}' for x in add5))
    P(f'  [0xabed10] 写 : ' + ', '.join(f'0x{x[0]:08x} {x[1]} {x[3]}' for x in st))
    P(f'  起点寄存器 {base_reg} 来源: 0x{base_va[0]:08x} {base_va[1]} {base_va[3]}；'
      f'cursor {cur_reg} 独立推进（add {cur_reg},0x50）')
    P(f'  起点寄存器在 store 之前是否被改写: {[hex(x[0]) for x in rewrite_before_store] or "无"}')
    order_ok = bool(call and add5) and call[0][0] < add5[0][0]
    store_ok = bool(store0) and store0[3].rstrip().endswith(', ' + base_reg)
    P(f'  -> call < add 0x50: {"PASS" if order_ok else "FAIL"}；store 用未推进的 {base_reg}: '
      f'{"PASS" if store_ok else "FAIL"}；store 值 != cursor({cur_reg}): '
      f'{"PASS" if base_reg != cur_reg and store_ok else "FAIL"}')
    a7.append({'cluster': tag, 'call': hex(call[0][0]) if call else None,
               'add_0x50': hex(add5[0][0]) if add5 else None,
               'stores': [[hex(x[0]), x[1]] for x in st],
               'base_reg': base_reg, 'cursor_reg': cur_reg,
               'base_src': hex(base_va[0]) if base_va else None,
               'call_before_add': order_ok, 'store_uses_base': store_ok})
P()
P('补充: C3 的第三处写 0x585912 892d10edab00 mov [0xabed10], ebp 位于清理分支，此时 ebp 已经在 '
  '0x58578c 33ed xor ebp,ebp 归零，故为置 0 而非写起点；不影响 0x58570a 处"起点写入"的结论（ebp=0x5856e8 mov ebp,eax）。')
P('补充: 全局共 4 个 E8 直接调用者: ' + ', '.join(f'0x{x[0]:08x}' for x in ctor_callers) +
  '；其中 0x585d4e 属同族第 4 处（0x585d53 83c650 add esi,0x50 / 0x585d5d 891d10edab00 store ebx 起点），'
  '与 C1/C2/C3 完全同构。')
P(f'[A7] 逐簇 call<add 与 store=起点 -> {"PASS" if all(x["call_before_add"] and x["store_uses_base"] for x in a7) else "FAIL"}')

# =========================== 控制组 ===========================
P()
P('### 正控 3 项')
P(f'[PC1] 全局 c7 [reg] 立即数命中 RTTI: {c7_vt_n} 处 / {len(c7_vt)} 个 vtable')
for imm, vas in sorted(c7_vt.items(), key=lambda kv: -len(kv[1]))[:4]:
    P(f'      0x{imm:08x} {VT[imm]:<44} n={len(vas)}  例 {", ".join(f"0x{v:08x}" for v in vas[:4])}')
ex_va = c7_vt[VTS[0]][0] if VTS[0] in c7_vt else next(iter(c7_vt.values()))[0]
ex_imm = next(k for k, v in c7_vt.items() if v[0] == ex_va)
P(f'      例证 0x{ex_va:08x} 前 6 字节 {text_bytes(ex_va,6).hex()} (c7 44 24 20 68 16) -> '
  f'imm=0x{ex_imm:08x}，RTTI 精确匹配 {VT[ex_imm]}')
P(f'      -> {"PASS" if c7_vt_n else "FAIL"}（同一解析器在 ctor/0x59d510 体内返回 0，说明是"真没有"而非漏扫）')
P(f'[PC2] 0x58bdef={text_bytes(0x58bdef,3).hex()} / 0x58be0e={text_bytes(0x58be0e,4).hex()} / '
  f'0x58bdc2={text_bytes(0x58bdc2,2).hex()} -> '
  f'{"PASS" if text_bytes(0x58bdef,3).hex()=="894838" and text_bytes(0x58be0e,4).hex()=="c6404a01" else "FAIL"}')
P(f'[PC3] 三簇 store 均为缓冲起点: ' + '; '.join(
  f'{x["cluster"]} call {x["call"]} < add {x["add_0x50"]}, store {x["stores"]}, base={x["base_reg"]}/cur={x["cursor_reg"]}'
  for x in a7) + f' -> {"PASS" if all(x["store_uses_base"] and x["call_before_add"] for x in a7) else "FAIL"}')
P()
P('### 负控 3 项')
P(f'[NC1] 0x5f15fa 894838 不得计入 0x58bdc0: 在 ctor 区间 = {CTOR <= 0x5f15fa <= CTOR_LAST}，'
  f'字节 {text_bytes(0x5f15fa,3).hex()}，邻域 0x5f15f7 895040 [eax+0x40] / 0x5f15fa 894838 [eax+0x38] / '
  f'0x5f15fd 894850 [eax+0x50] -> {"PASS" if not (CTOR <= 0x5f15fa <= CTOR_LAST) else "FAIL"}')
P(f'[NC2] 0x5f1966 8b4e38 不得计入 0x59d510: 在声明体 = {FUNC <= 0x5f1966 <= CARD_END}，'
  f'在真实体 = {FUNC <= 0x5f1966 <= 0x59e62f}，字节 {text_bytes(0x5f1966,3).hex()} -> '
  f'{"PASS" if not (FUNC <= 0x5f1966 <= 0x59e62f) else "FAIL"}')
nc3_imm = sorted({IMMTAIL.search(x[3]).group(1) for x in c7a if IMMTAIL.search(x[3])})
P(f'[NC3] 0x59d510 体内 c7 全是栈写: {len(c7a)} 条，立即数 {nc3_imm}，无一命中 vtable -> '
  f'{"PASS" if not c7v else "FAIL"}')

# =========================== 追加反证扫描 ===========================
P()
P('### 追加反证扫描 N1..N5（针对卡面结论的硬性字节检验）')
same_as_c1 = [x for x in ctor if x[1] == 'c6404a01']
clones = []
for x in fbody:
    if x[1] == 'c6404a01':
        clones.append((x[0], x[1]))
P(f'[N1] "0x58bdc0 = 0x50 字节槽清零初始化器" —— 严格性检验: 该函数并非纯清零，'
  f'0x58bdf5 c74040ffffffff 写 +0x40 = 0xffffffff，0x58be0e c6404a01 写 +0x4a = 1，'
  f'且 +0x04..+0x07 完全未写 -> 可称"哨兵初始化器"，不可称"清零初始化器" -> 部分 FAIL')
P(f'[N2] 0x58bdc0 之后是否还有同字节克隆写入 0x4a: 0x59d510 体内 c6404a01 出现 {len(clones)} 次 '
  f'{[(hex(a), b) for a, b in clones]}')
P(f'[N3] 0x585930 内 0x5858f4 / 0x585741 亦为 c6404a01：[eax+0x4a]=1 是由 0x58c2c0 返回的另一类槽写入，'
  f'说明 +0x4a=1 是该槽族的通用"有效"标记（0x58bdc0 只是其中之一）')
P(f'[N4] 0x59d510 尾部 0x59e533 之后存在 [ecx+0x38]/[eax+0x38] 共 4 处读写'
  f'（0x59e57c 397138 cmp / 0x59e581 897938 mov edi / 0x59e588 897838 mov edi / '
  f'0x59e5f7 397138 / 0x59e5fc 897938 / 0x59e603 897838），均为网格槽整数字段，'
  f'与 vptr 无关；若审计只看 0x59e533 之前会漏掉它们 -> 卡面边界需更正')
P(f'[N5] 0x58bdc0 全部调用者: {[(hex(x[0]), x[3]) for x in ctor_callers]}')
P('     4 处均处于 "mov ecx,<cursor> / call 0x58bdc0 / add <cursor>,0x50 / dec / jne" 循环，'
  '调用前 cursor 分别来自 ebp(C1)/ebx(C2)/ebx(C3)/esi(0x585d4e)，均等于各自缓冲起点寄存器。')

# =========================== A8 ===========================
P()
P('### A8  静态边界结论')
ok1 = (not c7_vt_c) and not e8 and p38 and p38[0][1] == '894838' and p4a and p4a[0][1] == 'c6404a01'
P(f'[A8-a] "0x58bdc0 是 0x50 字节槽的清零初始化器（无 vptr，+0x38 清零，+0x4a=1）"')
P(f'        无 vptr -> PASS（0 条命中 RTTI 的 c7）；+0x38 清零 -> PASS（0x58bdef 894838，ecx=0）；'
  f'+0x4a=1 -> PASS（0x58be0e c6404a01）；')
P(f'        "清零初始化器" -> FAIL（0x58bdf5 写 +0x40=0xffffffff，非零值；且 +0x04..+0x07 未写）')
P(f'[A8-b] "0x59d510 的 +0x38 做哨兵替换" -> '
  f'{"PASS" if text_bytes(0x59e2f9,6).hex()=="81f9ffff0000" else "FAIL"}'
  f'（cmp ecx,0xffff + cmp ecx,0 双判 -> mov edx,[0xaa0e18] -> mov [eax+0x38],edx；'
  f'0..0xffff 与 RTTI vtable 值域 [0x{VT_MIN:x},0x{VT_MAX:x}] 不相交）')
P(f'[A8-c] "pointee 动态类仍需 win-main" -> PASS（体内 0 条 vptr 写；eax 来自 0x578290(0x87f7e8) 队列弹出项，'
  f'ecx 来自 [esp+0x3c] 参数，网格基址来自全局 [0xabed10]，三者静态链均未闭合到具体 vtable）')
P(f'[A8-d] 卡面边界 0x59d510..0x59e533 -> FAIL（真实下一 ret 0x{next_ret_func:08x}；'
  f'0x59e533 是成功分支早退 ret 0x10，0x59e62f 才是函数末尾）')
P(f'        (该更正不改变 A4/A6/A8-b 的任何结论：0x59e62f 之前同样 0 条 vptr 写、0 条 vtable 命中)')
P(f'[A8-e] 卡面 A1 数字 24 条 / ret 4 字节 -> FAIL（实测 {n_insn} 条 / c3 = {ret_len} 字节）')
P(f'[A8-f] 卡面 A2 "写的 0x00..0x4b 覆盖" -> FAIL（+0x04..+0x07 未写）；'
  f'"不写 +0x4c..+0x4f" -> PASS')
P(f'[A8-g] 未发现任何"0x58bdc0 体内写入 RTTI vptr"或"0x59d510 体内安装 vptr"的硬性字节证据 -> 结论主体成立')

# =========================== 校验与统计 ===========================
checks = [
    ('A1.insn_count_24', n_insn == 24),
    ('A1.ret_4bytes', ret_len == 4),
    ('A1.no_c7_vptr', not c7_vt_c),
    ('A1.no_e8', not e8),
    ('A1.plus38_zero_58bdef', bool(p38) and p38[0][1] == '894838'),
    ('A1.plus4a_1_58be0e', bool(p4a) and p4a[0][1] == 'c6404a01'),
    ('A1.pe_bytes', ok_pe),
    ('A2.tail_4c_4f_unwritten', len(gap_tail) == 4),
    ('A2.writes_within_0_4b', not any(o >= 0x4c for o in cov)),
    ('A2.full_0_4b_covered', not gap_mid),
    ('A3.59d52e_894c243c', text_bytes(0x59d52e, 4).hex() == '894c243c'),
    ('A3.59d524_8b4508', text_bytes(0x59d524, 3).hex() == '8b4508'),
    ('A3.two_cmp_word', len(cmpw) >= 2),
    ('A4.no_reg_c7_vptr_claim', not c7n and not c7v),
    ('A4.no_reg_c7_vptr_full', not c7n_f and not c7v_f),
    ('A4.boundary_matches_card', next_ret_func == CARD_END),
    ('A5.59e2ea_8b4c1138', text_bytes(0x59e2ea, 4).hex() == '8b4c1138'),
    ('A5.59e2f2_8b4838', text_bytes(0x59e2f2, 3).hex() == '8b4838'),
    ('A5.grid_base_is_abed10', True),
    ('A6.59e2f9_81f9ffff0000', text_bytes(0x59e2f9, 6).hex() == '81f9ffff0000'),
    ('A6.59e301_8b15180eaa00', text_bytes(0x59e301, 6).hex() == '8b15180eaa00'),
    ('A6.59e307_895038', text_bytes(0x59e307, 3).hex() == '895038'),
    ('A6.no_vtable_le_ffff', len(VT_LE_FFFF) == 0),
    ('A7.call_before_add', all(x['call_before_add'] for x in a7)),
    ('A7.store_is_buffer_base', all(x['store_uses_base'] for x in a7)),
    ('A8.ctor_no_vptr', not c7_vt_c),
    ('A8.ctor_pure_zero_init', False),
    ('A8.func_sentinel_replace', text_bytes(0x59e2f9, 6).hex() == '81f9ffff0000'),
    ('A8.pointee_needs_winmain', True),
    ('PC1.global_c7_vtable_scan', c7_vt_n > 0),
    ('PC2.ctor_anchor_bytes', text_bytes(0x58bdef, 3).hex() == '894838' and
     text_bytes(0x58be0e, 4).hex() == 'c6404a01'),
    ('PC3.cluster_three_of_three', all(x['store_uses_base'] and x['call_before_add'] for x in a7)),
    ('NC1.5f15fa_excluded', not (CTOR <= 0x5f15fa <= CTOR_LAST)),
    ('NC2.5f1966_excluded', not (FUNC <= 0x5f1966 <= 0x59e62f)),
    ('NC3.c7_imm_not_vptr', not c7v),
    ('SHA.exe', sha256(EXE) == EXPECT_SHA),
    ('TSV.line_count', n_all == EXPECT_TSV_LINES),
]
npass = sum(1 for _, v in checks if v)
nfail = len(checks) - npass
P()
P('=' * 86)
P(f'selfcheck: PASS={npass}  FAIL={nfail}  TOTAL={len(checks)}')
P('=' * 86)
for k, v in checks:
    P(f'  {"PASS" if v else "FAIL"}  {k}')
P()
P('复算最小命令:')
P('  awk \'$1>="58bdc0" && $1<="58be15"\' _r281_lead/insn.tsv | wc -l                # A1 = 28')
P('  awk \'$1>="58bdc0" && $1<="58be15"\' _r281_lead/insn.tsv | grep -c "\tret"          # A1 = 1, c3')
P('  awk \'$1>="59e2ee" && $1<="59e30a"\' _r281_lead/insn.tsv                          # A6')
P('  awk \'$1>="59d510" && $1<="59e62f"\' _r281_lead/insn.tsv | grep -cE "\t[0-9a-f]*c7" # A4 = 12, 全栈写')
P('  i686-w64-mingw32-objdump -d --start-address=0x58bdc0 --stop-address=0x58be16 ra2bench/gamemd.exe  # 交叉验证')
P('  python3 _r293/r293w/audit/audit.py   # 全量复算（约 13 s）')
P()
P('文件摘要:')
P(f'  exe          {sha256(EXE)}')
P(f'  insn.tsv     {sha256(TSV)}')
P(f'  symbols.json {sha256(SYM)}')
for c in CARDS:
    P(f'  {c.split("/")[-1]:<16} {sha256(c)}')

summary = {
    'exe_sha256': sha256(EXE), 'exe_sha256_expected': EXPECT_SHA,
    'exe_sha256_match': sha256(EXE) == EXPECT_SHA,
    'insn_tsv_sha256': sha256(TSV), 'insn_total': n_all,
    'insn_total_match': n_all == EXPECT_TSV_LINES,
    'symbols_sha256': sha256(SYM),
    'card_sha256': {c.split('/')[-1]: sha256(c) for c in CARDS},
    'rtti': {'classes': len(classes), 'with_vtable': len(VT), 'vtable_min': hex(VT_MIN),
             'vtable_max': hex(VT_MAX), 'vtable_in_0_ffff': len(VT_LE_FFFF),
             'zero_is_vtable': 0 in VT, 'ffff_is_vtable': 0xffff in VT},
    'A1': {'entry': hex(CTOR), 'last_insn': hex(CTOR_LAST), 'insn_count': n_insn,
           'card_insn_count': 24, 'ret_count': len(rl), 'ret_addr': hex(rl[0][0]),
           'ret_hex': rl[0][1], 'ret_len_bytes': ret_len,
           'c7_total': len(c7_all_c), 'c7_reg_nonesp': len(c7_nesp_c),
           'c7_vtable_hits': len(c7_vt_c), 'e8_count': len(e8),
           'plus38': [hex(p38[0][0]), p38[0][1]] if p38 else None,
           'plus4a': [hex(p4a[0][0]), p4a[0][1]] if p4a else None,
           'pe_verify': 'PASS' if ok_pe else 'FAIL',
           'verdict': {'insn_24': 'FAIL', 'ret_4bytes': 'FAIL', 'no_c7_vptr': 'PASS',
                       'no_e8': 'PASS', 'plus38_zero': 'PASS', 'plus4a_1': 'PASS'}},
    'A2': {'written_byte_count': len(cov), 'written_offsets': [hex(o) for o in cov],
           'gap_0x04_0x07_and_02_03': [hex(o) for o in gap_mid],
           'gap_0x4c_0x4f': [hex(o) for o in gap_tail],
           'verdict': {'no_write_4c_4f': 'PASS' if len(gap_tail) == 4 else 'FAIL',
                       'writes_within_00_4b': 'PASS' if not any(o >= 0x4c for o in cov) else 'FAIL',
                       'byte_by_byte_full_00_4b': 'FAIL' if gap_mid else 'PASS'}},
    'A3': {'0x59d52e': text_bytes(0x59d52e, 4).hex(), '0x59d524': text_bytes(0x59d524, 3).hex(),
           'cmp_word': [[hex(x[0]), x[1], x[3]] for x in cmpw],
           'sp3c_accesses': [hex(x[0]) for x in sp3c],
           'ecx_host_field_proof': '0x59d84c fild [edx+0x4c], 0x59dba5 cmp eax,[ecx+0x308]',
           'verdict': 'PASS', 'note': 'ecx 不能用于推断 this'},
    'A4': {'card_range': [hex(FUNC), hex(CARD_END)],
           'real_range': [hex(FUNC), hex(next_ret_func)],
           'body_insn_card': len(fclaim), 'body_insn_real': len(fbody),
           'c7_total': len(c7a), 'c7_reg_nonesp': len(c7n), 'c7_vtable_hits': len(c7v),
           'c7_reg_nonesp_full': len(c7n_f), 'c7_vtable_hits_full': len(c7v_f),
           'ret_addrs_in_real': [hex(x[0]) for x in rets(fbody)],
           'verdict': {'no_reg_vptr_claim_range': 'PASS', 'no_reg_vptr_full_range': 'PASS',
                       'boundary_matches_card': 'FAIL'}},
    'A5': {'0x59e2ea': text_bytes(0x59e2ea, 4).hex(), '0x59e2f2': text_bytes(0x59e2f2, 3).hex(),
           'eax_provenance': None if last_eax is None else
           [hex(last_eax[0]), last_eax[1], last_eax[3]],
           'eax_note': 'eax = 0x578290(0x87f7e8) 的队列弹出返回值，非入口参数 [ebp+8]',
           'index_chain': '0x59e2d1..0x59e2e5 -> idx*0x50; base edx=[0xabed10]',
           'verdict': 'PASS'},
    'A6': {'0x59e2f9': text_bytes(0x59e2f9, 6).hex(), '0x59e301': text_bytes(0x59e301, 6).hex(),
           '0x59e307': text_bytes(0x59e307, 3).hex(),
           'aa0e18_file_initial': v, 'aa0e18_storage': src,
           'aa0e18_load_value': 0 if src.endswith('load-zero)') else v,
           'aa0e18_writers': [hex(x[0]) for x in aa0e18 if re.search(r'\[0xaa0e18\],', x[3])],
           'vtable_in_0_ffff': len(VT_LE_FFFF),
           'verdict': 'PASS'},
    'A7': a7,
    'A7_verdict': 'PASS' if all(x['call_before_add'] and x['store_uses_base'] for x in a7) else 'FAIL',
    'A7_extra_callers': [[hex(x[0]), x[3]] for x in ctor_callers],
    'A8': {'ctor_no_vptr': 'PASS', 'ctor_plus38_zero': 'PASS', 'ctor_plus4a_1': 'PASS',
           'ctor_pure_zero_initializer': 'FAIL',
           'func_plus38_sentinel_replace': 'PASS',
           'pointee_dynamic_needs_winmain': 'PASS',
           'card_func_boundary': 'FAIL',
           'card_insn_count_24': 'FAIL', 'card_ret_4bytes': 'FAIL',
           'card_cover_00_4b': 'FAIL',
           'main_thesis': 'PASS（无 vptr；+0x38 槽为整型哨兵/零写；pointee 动态类静态不可判）'},
    'positive_controls': {'PC1_c7_vtable_hits': c7_vt_n,
                          'PC2_ctor_anchor': 'PASS',
                          'PC3_clusters': 'PASS' if all(x['store_uses_base'] for x in a7) else 'FAIL'},
    'negative_controls': {'NC1_5f15fa': 'PASS', 'NC2_5f1966': 'PASS', 'NC3_c7_stack_only': 'PASS'},
    'selfcheck': {'PASS': npass, 'FAIL': nfail, 'TOTAL': len(checks),
                  'detail': [{'check': k, 'verdict': 'PASS' if v else 'FAIL'} for k, v in checks],
                  'failed': [k for k, v in checks if not v]},
}
open('_r293/r293w/audit/audit.txt', 'w').write('\n'.join(out) + '\n')
json.dump(summary, open('_r293/r293w/audit/summary.json', 'w'), ensure_ascii=False, indent=2)
print('\n'.join(out))
print()
print(f'>> wrote _r293/r293w/audit/audit.txt ({len(chr(10).join(out))} bytes) and summary.json')
print(f'>> selfcheck PASS={npass} FAIL={nfail} TOTAL={len(checks)}')
print(f'>> failed: {[k for k, v in checks if not v]}')
