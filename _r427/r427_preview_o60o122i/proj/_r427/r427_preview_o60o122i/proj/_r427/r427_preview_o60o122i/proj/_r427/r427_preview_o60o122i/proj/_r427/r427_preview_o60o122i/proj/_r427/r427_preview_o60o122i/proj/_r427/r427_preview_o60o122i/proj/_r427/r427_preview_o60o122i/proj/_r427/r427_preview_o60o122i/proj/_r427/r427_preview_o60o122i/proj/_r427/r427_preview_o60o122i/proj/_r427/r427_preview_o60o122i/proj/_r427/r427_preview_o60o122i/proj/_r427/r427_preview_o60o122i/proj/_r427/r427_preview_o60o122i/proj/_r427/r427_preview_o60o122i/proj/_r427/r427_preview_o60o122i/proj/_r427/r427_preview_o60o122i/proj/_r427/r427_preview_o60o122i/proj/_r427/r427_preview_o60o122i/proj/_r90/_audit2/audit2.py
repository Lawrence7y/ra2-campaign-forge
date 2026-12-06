# -*- coding: utf-8 -*-
"""R90 审计 第二部分：结论二/三的补充控制 + 我发现的额外缺陷。同样只用 /tmp。"""
import io, os, re, sys, hashlib, shutil
ROOT = '/home/t628/projects/ra2-campaign-forge'
R14 = os.path.join(ROOT, 'lead', 'next_re_20261117_r14')
TMP = '/tmp/r90audit'
sys.path.insert(0, R14)
import recheck_verify as V

N = 0; FAILS = []
def chk(cond, msg):
    global N
    N += 1
    print(('  PASS ' if cond else '  FAIL ') + msg)
    if not cond: FAILS.append(msg)
    return cond

dr = io.open(os.path.join(R14, 'DISC_RECHECK.tsv'), encoding='utf-8', newline='').read().split('\n')
ROW = {}
for ln in dr[1:]:
    c = ln.split('\t')
    if len(c) == 7 and c[0].strip().isdigit():
        ROW[int(c[0])] = c
row28 = ROW[28]
A28 = 'sha256:' + hashlib.sha256(row28[3].encode('utf-8')).hexdigest()

def mk(name, line):
    p = os.path.join(TMP, name)
    io.open(p, 'w', encoding='utf-8', newline='').write(line + '\n')
    return p

def line(rt, at, disc=28, a=None):
    return ('DISC_RECHECK discipline=%d round=%s at=%s anchors=%s conclusion=PASS'
            % (disc, rt, at, a or A28))

def call(prod, disc=28):
    r = list(ROW[disc]); r[4] = prod
    return V.verify_recheck_line(ROOT, r)

print('== S1 伪造洞强化：复刻真产物、只换自述行（不重指 row[4]）==')
# S1 用真产物副本，只替换那一条自述行；row[4] 指向副本，内容与真实产物逐字节同长
real = os.path.join(ROOT, row28[4].replace('\\', '/'))
print('  真产物 = %s  size=%d  dir=%s' % (row28[4], os.path.getsize(real),
                                         os.path.basename(os.path.dirname(real))))
src = io.open(real, encoding='utf-8', newline='').read().split('\n')
orig = [l for l in src if 'DISC_RECHECK discipline=28' in l][0]
print('  原自述行 = %s' % orig)
cp = os.path.join(TMP, 'tier_final_swap.tsv')
io.open(cp, 'w', encoding='utf-8', newline='').write(
    '\n'.join([line('R57', '2026-11-22T17:55:00+08:00') if l == orig else l for l in src]))
ok, d = call(cp)
print('  换成 R57/17:55 -> ok=%s | %s' % (ok, d[:90]))
chk(ok is True, 'S1.1 真产物内容 + 自述行改成 R57/17:55 -> True（产物在 R88 目录，门禁不觉察）')
chk(os.path.getsize(cp) == os.path.getsize(real),
    'S1.2 篡改前后字节数完全相同 (%d==%d)：即便 C7 用 bytes=N 也抓不到'
    % (os.path.getsize(cp), os.path.getsize(real)))

def rows_count(p):
    n = 0; hdr = 0
    for ln in io.open(p, encoding='utf-8', errors='replace'):
        s = ln.strip()
        if s.startswith('DISC_RECHECK '): continue
        if hdr == 0: hdr = 1; continue
        n += 1
    return n
chk(rows_count(cp) == 4518, 'S1.3 篡改后 C7 rows 计数仍 == 4518（C7 与 C11 之间无交叉约束）')

print('== S2 追加一条伪造行（重复纪律号）会撞 R1 唯一性 ==')
cp2 = os.path.join(TMP, 'tier_final_append.tsv')
shutil.copyfile(real, cp2)
io.open(cp2, 'a', encoding='utf-8', newline='').write(line('R55', '2026-11-22T17:44:00+08:00') + '\n')
ok, d = call(cp2)
print('  append -> ok=%s | %s' % (ok, d[:100]))
chk(ok is False and 'line_count_for_discipline_28=2' in d,
    'S2.1 追加第二条 discipline=28 行 -> False（R1 唯一性挡住"叠加式"伪造）')
chk(rows_count(cp2) == 4518, 'S2.2 追加行后 C7 rows 计数不变（自述行被跳过）')

print('== S3 路径约束：产物可指到仓库外 ==')
p = mk('outside.tmp', line('R56', '2026-11-22T17:47:00+08:00'))
chk(not os.path.abspath(p).startswith(ROOT + os.sep), 'S3.1 临时产物路径在仓库根之外')
ok, d = call(p)
chk(ok is True, 'S3.2 绝对路径 /tmp/... -> True（无 root 前缀约束）')
r = list(ROW[28]); r[4] = '../../../../tmp/r90audit/outside.tmp'
ok, d = V.verify_recheck_line(ROOT, r)
print('  rel-escape -> ok=%s | %s' % (ok, d[:80]))
chk(ok is True, 'S3.3 相对路径 ../../../../ 跳出仓库 -> True（无越界检查）')

print('== S4 日期维度：窗口固定在 2026-11-22 ==')
ok, d = call(mk('today.tmp', line('R57', '2026-11-23T10:00:00+08:00')))
print('  今天 10:00 + R57 -> ok=%s | %s' % (ok, d[:100]))
chk(ok is False and 'outside R057 window' in d,
    'S4.1 当前真实日期(2026-11-23)的任何时刻都落不进任何窗口 -> 门禁今日已结构性不可达')

print('== S5 窗口区间闭合性 ==')
for rt, at in (('R54', '2026-11-22T17:41:46+08:00'), ('R55', '2026-11-22T17:41:46+08:00'),
               ('R55', '2026-11-22T17:46:45+08:00'), ('R56', '2026-11-22T17:46:45+08:00'),
               ('R57', '2026-11-22T23:59:59+08:00')):
    ok, _ = call(mk('bound_%s_%s.tmp' % (rt, at[11:19].replace(':', '')),
                    line(rt, at)))
    chk(ok is True, 'S5 %s 恰好边界 at=%s -> True（代码用闭区间 []，文档声明 [) ）' % (rt, at[11:19]))

print('== S6 下界：R18..R34 同样无窗口（用纪律 3，立条 11:48:35，使 R3 不先拦）==')
A3 = 'sha256:' + hashlib.sha256(ROW[3][3].encode('utf-8')).hexdigest()
for rt, at in (('R18', '2026-11-22T13:18:00+08:00'), ('R20', '2026-11-22T13:20:00+08:00'),
               ('R34', '2026-11-22T14:00:00+08:00')):
    p = mk('low_%s.tmp' % rt, line(rt, at, disc=3, a=A3))
    ok, d = call(p, disc=3)
    print('  %s at=%s -> ok=%s | %s' % (rt, at[11:19], ok, d[:100]))
    chk(ok is False and 'no round window' in d, 'S6 %s -> False (no round window)' % rt)

print('\n=== 汇总: 自测 %d 项 ; FAIL %d ===' % (N, len(FAILS)))
for f in FAILS: print('  !! ' + f)
