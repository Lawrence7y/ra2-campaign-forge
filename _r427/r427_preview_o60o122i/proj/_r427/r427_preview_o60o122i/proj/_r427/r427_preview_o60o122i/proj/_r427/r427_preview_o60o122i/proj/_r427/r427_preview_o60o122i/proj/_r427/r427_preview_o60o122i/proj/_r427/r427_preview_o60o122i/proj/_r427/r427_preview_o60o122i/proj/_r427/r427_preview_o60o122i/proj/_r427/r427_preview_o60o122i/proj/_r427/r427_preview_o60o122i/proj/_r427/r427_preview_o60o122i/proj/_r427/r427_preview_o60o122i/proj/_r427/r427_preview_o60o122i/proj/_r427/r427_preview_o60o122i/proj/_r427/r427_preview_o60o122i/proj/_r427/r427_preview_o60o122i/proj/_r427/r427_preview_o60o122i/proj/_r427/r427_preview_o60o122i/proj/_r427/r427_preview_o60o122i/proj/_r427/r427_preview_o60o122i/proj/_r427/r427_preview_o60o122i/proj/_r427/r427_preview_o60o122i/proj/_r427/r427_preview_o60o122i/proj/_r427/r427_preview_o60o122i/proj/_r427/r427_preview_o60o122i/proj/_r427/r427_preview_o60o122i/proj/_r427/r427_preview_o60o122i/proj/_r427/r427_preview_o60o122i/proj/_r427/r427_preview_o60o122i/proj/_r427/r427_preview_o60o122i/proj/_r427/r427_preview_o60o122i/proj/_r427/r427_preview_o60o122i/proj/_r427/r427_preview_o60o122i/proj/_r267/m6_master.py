#!/usr/bin/env python3
# R267 m6: 主会话独立复算 —— 0x87e720..0x87e764 七槽定性的全部数字 + 正反控
# 与前序 m1 口径完全相同（同一 INST 正则、同一入口规则），另加：objdump 直读正控 / +0x1000 负控 / 启动表指针归属
import re, array, bisect, struct, subprocess, sys

ROOT = '/home/t628/projects/ra2-campaign-forge/'
ASM = ROOT + '_r265/work_A/full_text.asm'
EXE = ROOT + 'ra2bench/gamemd.exe'
INST = re.compile(r'^\s*([0-9a-f]{6}):\t([0-9a-f ]+?)\s{2,}(\S.*?)\s*$')
HP = re.compile(r'0x([0-9a-f]{4,8})')

SLOTS = [0x87e720, 0x87e724, 0x87e728, 0x87e72c, 0x87e730, 0x87e734, 0x87e738,
         0x87e73c, 0x87e75c, 0x87e760, 0x87e764]
SHIFT = [s + 0x1000 for s in SLOTS]
ALL = SLOTS + SHIFT
WATCH = SLOTS + SHIFT + [0x87e8a0, 0x87e8b0]
WSET = set(WATCH)

entries = array.array('I')
refs = {}
ninsn = 0
open_entry = True

with open(ASM, errors='replace') as fh:
    for line in fh:
        m = INST.match(line)
        if not m:
            continue
        a = int(m.group(1), 16)
        byts = m.group(2).strip()
        ins = m.group(3).strip()
        ninsn += 1
        op = ins.split()[0]
        if open_entry and op not in ('nop', 'int3'):
            entries.append(a)
            open_entry = False
        if op in ('ret', 'jmp') or ins.startswith('ret '):
            open_entry = True
        if '0x87e' in ins:
            for mm in HP.finditer(ins):
                if int(mm.group(1), 16) in WSET:
                    refs[a] = (byts, ins)
                    break

ENT = array.array('I', entries)

def func_of(a):
    i = bisect.bisect_right(ENT, a) - 1
    return ENT[i] if i >= 0 else None

def cls(ins, va):
    """W=目的操作数是该绝对地址；R=源操作数；O=常量取用（push/cmp/test/call/jmp/lea）"""
    lit = '0x%x' % va
    if lit not in ins:
        return '?'
    op = ins.split()[0]
    if op in ('push', 'cmp', 'test', 'call', 'jmp', 'lea'):
        return 'O'
    dst = ins.split(',')[0]
    return 'W' if lit in dst else 'R'

print('=== 0 基线 ===')
print('instructions=%d (R265 记录 1392516)  entries=%d  watched_refs=%d' % (ninsn, len(ENT), len(refs)))

print('\n=== 1 逐槽 W/R/O（主会话独立复算）===')
summary = {}
for s in SLOTS:
    rows = []
    for a in sorted(refs):
        byts, ins = refs[a]
        if '0x%x' % s not in ins:
            continue
        rows.append((a, byts, ins, func_of(a), cls(ins, s)))
    W = [r for r in rows if r[4] == 'W']
    R = [r for r in rows if r[4] == 'R']
    O = [r for r in rows if r[4] == 'O']
    fns = sorted({r[3] for r in rows if r[3] is not None})
    summary[s] = (len(W), len(R), len(O), fns)
    print('\n-- 0x%x  W=%d R=%d O=%d  触及函数=%d %s' %
          (s, len(W), len(R), len(O), len(fns), ['%06x' % f for f in fns]))
    for a, byts, ins, f, c in rows:
        print('   %s %06x [%-22s] %-44s in %s' % (c, a, byts, ins, ('%06x' % f) if f else '?'))

print('\n=== 2 负控：七槽整体 +0x1000 ===')
for s in SHIFT:
    rows = [(a,) + refs[a] for a in sorted(refs) if '0x%x' % s in refs[a][1]]
    W = sum(1 for a, b, i in rows if cls(i, s) == 'W')
    R = sum(1 for a, b, i in rows if cls(i, s) == 'R')
    print('  0x%x  W=%d R=%d  sites=%s' % (s, W, R, ['%06x' % a for a, b, i in rows[:8]]))

print('\n=== 3 正控：objdump 直读 PE 复算至少 3 个函数体 ===')
for lo, hi, tag in ((0x406b10, 0x406d32, 'init 0x406b10'), (0x406d40, 0x406dd0, 'shutdown 0x406d40'),
                    (0x407020, 0x407035, '0x407020'), (0x407040, 0x407057, '0x407040')):
    cmd = ['i686-w64-mingw32-objdump', '-d', '-M', 'intel', '--start-address=0x%x' % lo,
           '--stop-address=0x%x' % hi, EXE]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=120).stdout
    except Exception as e:
        out = 'ERR %s' % e
    hit = [l for l in out.splitlines() if '87e7' in l or '87e72' in l or '87e73' in l or '87e75' in l or '87e76' in l]
    print('\n  -- %s : objdump 行数=%d 含 0x87e7xx 的行=%d' % (tag, len(out.splitlines()), len(hit)))
    for l in hit:
        print('     ' + l.strip())

print('\n=== 4 启动表指针归属（.rdata / .data 中是否有这三函数的绝对指针）===')
pe = open(EXE, 'rb').read()
SECS = [('.rdata', 0x7e1000, 0x3e1000, 0x31000), ('.data', 0x812000, 0x412000, 0x6c000)]
def ptrrefs(va):
    b = struct.pack('<I', va)
    r = []
    for nm, bva, off, sz in SECS:
        blob = pe[off:off + sz]
        st = 0
        while True:
            i = blob.find(b, st)
            if i < 0:
                break
            r.append((nm, bva + i))
            st = i + 1
    return r
for f in (0x406b10, 0x406d40, 0x406de0, 0x406e60, 0x406f70, 0x407020, 0x407040,
          0x403ed0, 0x407100, 0x40a940, 0x40a950):
    r = ptrrefs(f)
    print('  fn %06x ptr_refs=%d %s' % (f, len(r), ['%s@0x%x' % x for x in r[:8]]))

print('\n=== 5 字符串实读（PE 原始字节）===')
def s_at(va, n=64):
    for nm, bva, off, sz in SECS + [('.text', 0x401000, 0x1000, 0x3e0000)]:
        if bva <= va < bva + sz:
            o = off + (va - bva)
            return pe[o:o + n].split(b'\x00')[0]
    return None
for va in (0x81c210, 0x81c220, 0x81c22c, 0x81c24c, 0x81c5e8, 0x81c5f0,
           0x849e70, 0x849e94, 0x849ea4, 0x849ecc, 0x849f08, 0x8161e8, 0x81626c):
    print('  0x%06x = %r' % (va, s_at(va)))

print('\n=== 6 0x406f70 帧节流函数体逐条 + 0x21 常量核对 ===')
for line in open(ASM, errors='replace'):
    m = INST.match(line)
    if not m:
        continue
    a = int(m.group(1), 16)
    if 0x406f70 <= a < 0x406ff1:
        print('   ' + line.rstrip())
