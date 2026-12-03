#!/usr/bin/env python3
# R295 four-piece append with strict write discipline. No backticks in appended text.
import hashlib, pathlib, datetime, sys
ROOT = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT / 'R17_LEAD_BASELINE'
STAMP = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')

FILES = [
    ('R14_COMMON.md', ROOT/'lead/next_re_20261117_r14/R14_COMMON.md', 1081),
    ('GOAL', ROOT/'lead/GOAL_THREE_TARGETS_20261018.md', 337),
    ('LEAD_LOCK', ROOT/'lead/LEAD_LOCK', 137),
    ('STATUS_BOARD.md', ROOT/'lead/next_re_20261117_r14/STATUS_BOARD.md', 0),
]

def sha(b): return hashlib.sha256(b).hexdigest()

adds = {
 'R14_COMMON.md': ('\n## 2.394\n\nR295: 0x556520 实测为标量删除析构器 ret 4 零调用者，真构造器 0x555da0 三调用者先 0x48e740 装 0x7e5358 后 0x555e23 装 0x7ed0a4；薄壳 0x490400 覆写 [esi] 为 0x7e5358。0x5f1960 的 [esi+0x38] 为取 vtable->ff10 调用->置空拥有指针，6 调用者本地无 +0x38 播种；14 处 [esi+0x38] 立即数写其中 6 处 vtable。0x59e2ea 步长 5*16=0x50 网格读取，0x59e2f2 为整数哨兵槽。task 1205/1206 hy4flash-free/exec，task 1207 deepseek/audit 实跑44轮 OVERTIME；主会话 lead_recalc 34 PASS/0 FAIL，audit_recalc 21 PASS/0 FAIL。证据 _r295/EVIDENCE_R295.md。\n').encode('utf-8'),
 'GOAL': ('\n## §1447\n\nR295: 0x556520 标量删除析构器证伪构造器说；0x555da0 真构造器构造顺序与析构镜像，共享偏移0单 vptr 槽。0x5f1960 +0x38 拥有指针生产静态未决；0x59e2ea 步长 0x50 且 0x59e2f2 为哨兵槽，同偏移不构成同布局证据。free 卡 task 1205/1206，deepseek 审计 task 1207 实跑44轮 OVERTIME；主会话复算 34+21 PASS。证据 _r295/EVIDENCE_R295.md。\n').encode('utf-8'),
 'LEAD_LOCK': ('\nTT R295: 新增字节证据 0x556520 ret 4 属标量删除析构器（非构造器），0x555da0 真构造器先 0x48e740 后 0x555e23；0x490400 薄壳最终 vptr 0x7e5358。0x5f1960 [esi+0x38] 指针清理 6 调用者无本地播种，pointee 静态不可判；0x59e2ea 网格步长 0x50、0x59e2f2 哨兵槽，共享 +0x38 非同族证据。未取得：pointee 动态类型、0x578290 返回对象类型、全局 0xabed10/0xaa0e18 语义须 win-main；门禁 C20/C7/C11、F23/F35 次优先。证据 _r295/EVIDENCE_R295.md。\n').encode('utf-8'),
 'STATUS_BOARD.md': ('## R295 (2026-12-02)\n\n- 静态本体主攻：0x556520 证伪构造器说（ret 4/零调用者/标量删除析构器），真构造器 0x555da0 三调用者，构造顺序与析构镜像；0x5f1960 +0x38 拥有指针 6 调用者无本地播种、14 处立即数写其中 6 处 vtable；0x59e2ea 步长 0x50、0x59e2f2 哨兵槽，否认同布局族。task 1205/1206 hy4flash-free/exec，task 1207 deepseek/audit 实跑44轮 OVERTIME；lead_recalc 34 PASS/0 FAIL，audit_recalc 21 PASS/0 FAIL。证据 _r295/EVIDENCE_R295.md。\n').encode('utf-8'),
}

report=[]
for key, path, exp_cr in FILES:
    data = path.read_bytes()
    old_sha = sha(data)
    cr = data.count(b'\r')
    assert cr == exp_cr, (key, 'CR', cr, exp_cr)
    if key == 'STATUS_BOARD.md':
        lines = data.count(b'\n') + (0 if data.endswith(b'\n') else 1)
        assert lines < 260, (key, 'lines', lines, 'archive first')
    backup = BASE / ('%s.r295_four.%s.bak' % (path.name, STAMP))
    with backup.open('xb') as f:
        f.write(data)
    assert backup.read_bytes() == data
    assert sha(backup.read_bytes()) == old_sha
    new = data + adds[key]
    if key == 'STATUS_BOARD.md':
        assert b'\r' not in adds[key]
    path.write_bytes(new)
    back = path.read_bytes()
    assert sha(back[:len(data)]) == old_sha, (key, 'prefix mutated')
    assert back[len(data):] == adds[key], (key, 'append mismatch')
    assert back.count(b'\r') == exp_cr, (key, 'CR changed', back.count(b'\r'))
    report.append((key, old_sha[:12], sha(back)[:12], cr, back.count(b'\n'), str(backup)))

for r in report: print('PASS', *r)
print('FOUR_PIECE_APPEND_OK')
