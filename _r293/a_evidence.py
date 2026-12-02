"""R293-A evidence generator: reads only _r281_lead/insn.tsv and small EXE byte windows.

Produces _r293/A_REPORT.md with no backtick characters.
"""
import sys, os, re, hashlib, subprocess, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib293 import Corpus, Strings, INSN, EXE

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
C = Corpus()
S = Strings()
LO = 0x67e440
HI = 0x67e72c
CTOR_LO = 0x680ff0
CTOR_HI = 0x681051

sha_insn = hashlib.sha256(open(INSN, 'rb').read()).hexdigest()
sha_exe = hashlib.sha256(open(EXE, 'rb').read()).hexdigest()

def lines(s, e):
    return [(a, bs, mn, op) for a, bs, mn, op in C.ins if s <= a <= e]

def fmt(a, bs, mn, op):
    return '%08x  %-12s  %-6s %s' % (a, bs, mn, op)

def raw_repr(va, n=64):
    o = S.off(va)
    if o is None:
        return 'NO_FILE_BYTES (VA in zero-fill / uninitialized data)'
    b = S.data[o:o+n]
    return b.decode('latin-1').encode('unicode_escape').decode('ascii')

def literal_desc(va):
    if va == 0x83d620:
        return 'escaped bytes: ' + raw_repr(va, 24) + '  (newline-prefixed LOADING GAME [%s] string)'
    if va == 0x83d600:
        return 'escaped bytes: ' + raw_repr(va, 40)
    if va == 0x83d5a8:
        o = S.off(va)
        return 'UTF-16LE string: ' + S.data[o:o+16].decode('utf-16-le')
    if va == 0x83d598:
        o = S.off(va)
        return 'binary GUID: ' + S.data[o:o+16].hex()
    if va == 0x817bc0:
        o = S.off(va)
        return 'string: ' + S.data[o:o+10].decode('latin-1')
    if va == 0x7e9540:
        o = S.off(va)
        return 'binary GUID table: ' + S.data[o:o+16].hex()
    if va == 0xb0c110:
        return raw_repr(va, 16)
    if va == 0x80004003:
        return 'HRESULT E_POINTER'
    if va == 0x40590000:
        return 'float 100.0f'
    return raw_repr(va, 16)

IMM = re.compile(r'^-?(?:0x[0-9a-f]+|\d+)$')

def annotate(a, mn, op):
    if mn != 'push' or not IMM.match(op):
        return ''
    val = int(op, 16) if op.startswith('0x') else int(op, 10)
    u = val & 0xffffffff
    out = '  ; IMM 0x%x' % u
    if 0x800000 <= u < 0x900000 or u in (0x80004003, 0x40590000, 0xb0c110):
        out += '  LITERAL: ' + literal_desc(u)
    return out

# 1) boundary
rets = [(a, bs, mn, op) for a, bs, mn, op in lines(LO, HI) if mn.startswith('ret')]
jcc = []
for a, bs, mn, op in lines(LO, HI):
    if mn.startswith('j') and mn != 'jmp':
        m = re.match(r'^0x([0-9a-f]+)$', op)
        if m and LO <= int(m.group(1), 16) <= HI:
            jcc.append((a, bs, mn, op, int(m.group(1), 16)))
after = [(a, bs, mn, op) for a, bs, mn, op in C.ins if HI < a <= HI + 4]
insn_count = len(lines(LO, HI))

# 2) ctor objdump and TSV desync
obj = subprocess.run(
    ['i686-w64-mingw32-objdump', '-D', '--start-address=0x%x' % CTOR_LO,
     '--stop-address=0x%x' % CTOR_HI, '-M', 'intel', EXE],
    capture_output=True, text=True, timeout=120)
obj_lines = [ln for ln in obj.stdout.splitlines() if re.match(r'^\s*68[0-9a-f]{4}:', ln)]
tsv_ctor = lines(CTOR_LO, CTOR_HI)
desync = [x for x in tsv_ctor if 0x680ff9 <= x[0] <= 0x68104f]

# 3) zero-fill evidence
ctor_zero = [x for x in obj_lines if '0x3f0' in x]

# 4) computed-offset writes in property mapper and load path
computed = []
for a, bs, mn, op in lines(0x681840, 0x682a00):
    if not mn.startswith('mov'):
        continue
    lhs = op.split(',')[0].strip()
    if '[' in lhs and re.search(r'\[\s*e[a-z]{2}\s*\]|\[\s*e[a-z]{2}\s*\+\s*e[a-z]{2}|\[\s*e[a-z]{2}\s*\+\s*e[a-z]{2}\s*\*\s*\d+', lhs):
        computed.append((a, bs, mn, op))

# 5) 0x3f0 census
w3f0 = []
r3f0 = []
for a, bs, mn, op in C.ins:
    if '0x3f0]' not in op:
        continue
    if mn == 'mov' and op.split(',')[0].strip().endswith('0x3f0]'):
        w3f0.append((a, bs, mn, op))
    else:
        r3f0.append((a, bs, mn, op))
call_reads = [x for x in r3f0 if x[2] == 'call']

# 6) controls
mode_writes_in_fn = [x for x in lines(LO, HI) if '0xa8b238' in x[3] and x[2] == 'mov' and x[3].split(',')[0].strip().endswith('0xa8b238]')]
lit_refs = [x for x in C.ins if '0x83d620' in x[3]]
callers_ctor = C.callers(CTOR_LO)
callers_getter = C.callers(0x6812d0)
callers_setter = C.callers(0x6812c0)
callers_load = C.callers(0x681840)

# id2 / id3 mapping windows
idmap = lines(0x68131d, 0x681360) + lines(0x68188d, 0x681897)

out = []
w = out.append
w('# R293-A 报告：0x67e440 LOADING GAME 路径上 0xa8b238 的写入来源')
w('')
w('取证语料：insn.tsv sha256 = ' + sha_insn)
w('二进制：gamemd.exe sha256 = ' + sha_exe)
w('本报告与表格不含反引号。所有地址均为 VA。')
w('')
w('## 结论')
w('')
w('结论 L2：0x67e4e8 写入 0xa8b238 的值来自构造函数 0x680ff0 对 +0x3f0 的零填，')
w('在该 LOADING GAME 路径上不存在把存储读入的非零值写入 +0x3f0 的证据。')
w('因此 0x67e4e8 是清零，而不是恢复；mode 的初值来源仍在别处。')
w('')
w('支持链：')
w('')
w('1. 0x67e461 调用 0x680ff0；0x680ff9 之后的 objdump 真语义在 0x681009 以')
w('   mov [eax+0x3f0],ecx 把 ecx=0 写进 +0x3f0（见第 4 节）。')
w('2. 0x67e4ca 调用 0x681840 读入存储；0x681840 在 0x68189a 调用 0x6823d0，id=2 的输出')
w('   指向 0x681840 栈上 0x11c 缓冲区，并非对象 +0x3f0；0x6823d0..0x6829a0 内')
w('   无任何 0x3f0 引用，也无 reg+reg 或 reg+reg*4+disp 形式的 +0x3f0 写入（见第 3、5 节）。')
w('3. 0x67e4e3 调用 0x6812d0，0x6812d0 仅 mov eax,[ecx+0x3f0] 并返回；')
w('   0x67e4e8 立即 mov [0xa8b238],eax。')
w('4. 全语料对 +0x3f0 的唯一同类写是 0x6812c4（setter 0x6812c0），其唯一调用点')
w('   0x67d006 位于 SAVE 路径，前置 0x67cff8 mov edx,[0xa8b238]；LOADING GAME 路径')
w('   不调用该 setter。')
w('')
w('## 1. 严格函数边界')
w('')
w('函数入口 0x67e440；前一条 0x67e43a 是 ret，0x67e43b..0x67e43f 是 5 条 nop。')
w('末尾最后一条 ret 为 0x67e72c，字节 c3；其后 0x67e72d..0x67e72f 为 nop，')
w('0x67e730 是下一条 sub esp,0x4c，即下一函数入口。')
w('')
w('函数内 ret 全表：')
w('')
for x in rets:
    w('  ' + fmt(*x))
w('')
w('其中 0x67e4bd 是 StgOpenStorage 失败分支退出，0x67e4be 是其 jge 目标，')
w('同属本函数；朴素遇 ret 即断会误拆。')
w('')
w('函数内 jcc 且目标也落在本函数内的全表（共 %d 条）：' % len(jcc))
w('')
for a, bs, mn, op, t in jcc:
    w('  %08x  %-12s  %-6s %s   target=%08x' % (a, bs, mn, op, t))
w('')
w('指令条数（0x67e440..0x67e72c 闭区间）：%d' % insn_count)
w('')
w('终点之后：')
w('')
for a, bs, mn, op in after:
    w('  ' + fmt(a, bs, mn, op))
w('')
w('## 2. 全函数指令清单（地址 + 原始字节 + 反汇编）')
w('')
for a, bs, mn, op in lines(LO, HI):
    w('  ' + fmt(a, bs, mn, op) + annotate(a, mn, op))
w('')
w('### push 立即数字面量解析表')
w('')
w('| 地址 | 字节 | 立即数 | 解析 |')
w('|---|---|---|---|')
for a, bs, mn, op in lines(LO, HI):
    if mn == 'push' and IMM.match(op):
        val = int(op, 16) if op.startswith('0x') else int(op, 10)
        u = val & 0xffffffff
        w('| %08x | %s | 0x%x | %s |' % (a, bs, u, literal_desc(u)))
w('')
w('## 3. 构造函数、load 与属性映射是否写 +0x3f0')
w('')
w('构造函数 0x680ff0 的 objdump 真语义（唯一允许的 objdump 窗口 0x680ff0..0x681051）：')
w('')
for ln in obj_lines:
    w('  ' + ln.strip())
w('')
w('关键零填：')
w('')
for ln in ctor_zero:
    w('  ' + ln.strip())
w('')
w('其中 ecx=0 来自 0x680ff2 的 33c9 xor ecx,ecx，所以 0x681009 写入的是 0。')
w('')
w('insn.tsv 在 0x680ff9 起失步，以下逐条为 TSV 解码垃圾，必须以 objdump 为准：')
w('')
for a, bs, mn, op in desync:
    w('  ' + fmt(a, bs, mn, op))
w('')
w('属性映射 0x6823d0..0x6829a0 与 load 0x681840..0x682a00 内的计算偏移写：')
w('')
for a, bs, mn, op in computed:
    w('  ' + fmt(a, bs, mn, op))
w('')
w('这些写入均通过调用方传入的 edi 输出缓冲区，不存在 mov [ecx+edx],eax 或')
w('mov [reg+reg*4+disp],eax 形态，也不存在任何 0x3f0 引用。')
w('')
w('id=2 / id=3 映射证据：')
w('')
for a, bs, mn, op in idmap:
    w('  ' + fmt(a, bs, mn, op))
w('')
w('0x681321 push 2 对应 [esi+8]；0x681357 push 3 对应 [esi+0x108]；')
w('0x681895 push 2 对应 0x681840 栈上 [esp+0x11c]。')
w('三者都不映射到 +0x3f0。')
w('')
w('## 4. +0x3f0 写入与读取全语料普查')
w('')
w('写入总数 %d：' % len(w3f0))
w('')
for a, bs, mn, op in w3f0:
    w('  ' + fmt(a, bs, mn, op))
w('')
w('读取总数 %d：' % len(r3f0))
w('')
for a, bs, mn, op in r3f0:
    w('  ' + fmt(a, bs, mn, op))
w('')
w('其中 call 类读取 %d 处（属别类虚调用）：%s' % (
    len(call_reads), ', '.join('%08x' % x[0] for x in call_reads)))
w('')
w('本对象同类写只有 0x6812c4；其余 4 处 0x6f2f7f / 0x6f4393 / 0x6ff0f8 / 0x711df8 属别的类。')
w('')
w('setter 0x6812c0 调用者：%s' % ', '.join(hex(x) for x in callers_setter))
w('ctor 0x680ff0 调用者：%s' % ', '.join(hex(x) for x in callers_ctor))
w('getter 0x6812d0 调用者：%s' % ', '.join(hex(x) for x in callers_getter))
w('load 0x681840 调用者：%s' % ', '.join(hex(x) for x in callers_load))
w('')
w('## 5. 反控断言')
w('')
w('1. 函数 0x67e440..0x67e72c 内写 0xa8b238 的指令共 %d 条：%s。' % (
    len(mode_writes_in_fn), ', '.join('%08x' % x[0] for x in mode_writes_in_fn)))
w('   0x67e4e8 前后无第二个写站点。')
w('2. 0x83d620 全语料引用共 %d 处：%s。' % (
    len(lit_refs), ', '.join('%08x' % x[0] for x in lit_refs)))
w('3. +0x3f0 读点 %d 处，其中 call 类 %d 处；写点 %d 处，本类唯一写 0x6812c4。' % (
    len(r3f0), len(call_reads), len(w3f0)))
w('4. 0x67cff8 mov edx,[0xa8b238] / 0x67d006 call 0x6812c0 是 SAVE 路径；')
w('   LOADING GAME 路径只调用 getter 0x6812d0，不调用 setter 0x6812c0。')
w('')

report = '\n'.join(out) + '\n'
assert '`' not in report, 'backtick found in report'
path = os.path.join(ROOT, '_r293', 'A_REPORT.md')
open(path, 'w', encoding='utf-8').write(report)
print('WROTE', path, 'lines', len(out), 'bytes', len(report))
print('SUMMARY end=%x insn_count=%d rets=%d jcc=%d w3f0=%d r3f0=%d call_reads=%d mode_writes_in_fn=%d lit_refs=%d obj_lines=%d desync=%d computed=%d' % (
    HI, insn_count, len(rets), len(jcc), len(w3f0), len(r3f0), len(call_reads),
    len(mode_writes_in_fn), len(lit_refs), len(obj_lines), len(desync), len(computed)))
