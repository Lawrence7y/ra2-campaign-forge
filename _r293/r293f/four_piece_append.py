#!/usr/bin/env python3
# R293F four-piece append with strict write discipline. No backticks in appended text.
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
 'R14_COMMON.md': ('\n## 2.395\n\nR293F: 0x5f1960 的 [esi+0x38] 实测为取 vtable->ff10 带参 1 调用后置空；6 处 RTTI VectorClass 族 vptr 写入宿主 0x4f7139/0x6af359/0x6af433/0x6b6f92/0x7b1aa9/0x7b2779 均非 0x5f1960 亦非其 6 个直接调用者，pointee 类属静态未决。0x555da0 真构造器与 0x556520 析构器非字节镜像，仅共享 [esi+0] vptr c706a4d07e00；真 E8 调用点 0x544f74/0x54508f/0x68c4e2。task 1209/1210 hy4flash-free/exec 各申请80轮，cardA 81 PASS/6 FAIL（6 FAIL 为卡面错误期望谓词，细节字节正确），cardB all_pass True；task 1211 deepseek/audit 申请50轮未产出结论不采信；主会话 lead_recalc 38 PASS/0 FAIL。证据 _r293/r293f/EVIDENCE_R293F.md。\n').encode('utf-8'),
 'GOAL': ('\n## §1448\n\nR293F: +0x38 虚拟调用清理证据与 6 处 VectorClass RTTI 宿主排除，pointee 类属仍静态未决；构造/析构仅共享 vptr 非字节镜像；真构造器三调用点订正为 0x544f74/0x54508f/0x68c4e2。free 卡 1209/1210，deepseek 审计 1211 未产出不采信；主会话复算 38 PASS/0 FAIL。证据 _r293/r293f/EVIDENCE_R293F.md。\n').encode('utf-8'),
 'LEAD_LOCK': ('\nTT R293F: 0x5f1960 [esi+0x38] 为拥有指针虚拟槽0带参1调用后置空，6 处 RTTI VectorClass 族 vptr 写入均属无关宿主且非 6 个直接调用者，pointee 类属静态不可判；0x555da0 构造与 0x556520 析构非字节镜像，仅 [esi+0] vptr 相同；真 E8 调用点 0x544f74/0x54508f/0x68c4e2。未取得：pointee 动态类型、运行期容器值须 win-main；门禁 C20/C7/C11、F23/F35 次优先，check_disc 现态仅已知 C16b FAIL。证据 _r293/r293f/EVIDENCE_R293F.md。\n').encode('utf-8'),
 'STATUS_BOARD.md': ('## R293F (2026-12-02)\n\n- 静态本体主攻：0x5f1960 [esi+0x38] 虚拟清理与 6 处 VectorClass RTTI 宿主排除，pointee 静态未决；构造/析构非字节镜像仅共享 vptr；真构造器调用点订正。task 1209/1210 hy4flash-free/exec，1211 deepseek/audit；lead_recalc 38 PASS/0 FAIL。证据 _r293/r293f/EVIDENCE_R293F.md。\n').encode('utf-8'),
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
    backup = BASE / ('%s.r293f_four.%s.bak' % (path.name, STAMP))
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
