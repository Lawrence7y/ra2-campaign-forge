from pathlib import Path
import hashlib
import datetime

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT / 'R17_LEAD_BASELINE'
STAMP = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')

SPECS = [
    (ROOT / 'lead/next_re_20261117_r14/R14_COMMON.md', 1081,
     '\n## 2.387（R293P：0x7c8e17 调用点实参形态全表 + 0x7c9442 分配链边界）\n'
     'EXE sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，insn.tsv=1392706 行升序。'
     '0x7c8e17 精确 call TSV=2832 与 PE E8 rel32=2832 集合相等；8 指令窗口截断规则分类 imm8=1062/imm32=544/register=1143/memory=0/other=0/none=83。'
     '11 个已知 push 0x58 全恢复，严格紧邻仅 10，0x48be97 隔 mov；构造 0x5d5bd9 距 call 9 条指令故不在窗口；全表 6a58 共 12 处。'
     '边界 0x7c8e17=0x7c8e24/6、0x7c9442=0x7c946d/16、0x7c946e=0x7c94bb/30、0x7d06e8=0x7d06ff/11；0x7c946a 非指令边界。'
     '0x7c9442 以 cmp [esp+4],-0x20 / ja 拒绝 0xffffffe1..0xffffffff，零结果且 flag 非零才回退 0x7d06e8。'
     'task 1177/1178 hy4flash-free 实跑 20/14 轮无 OVERTIME，task 1179 deepseek 51 轮失败 OVERTIME，task 1180 重派 38 轮成功标 OVERTIME 14 CONFIRMED/3 PARTIAL/0 REFUTED；'
     '主会话 44+13 PASS/0 FAIL，三条 PARTIAL 与三项额外发现复算成立并订正。证据 _r293/r293p/EVIDENCE_R293P.md。\n'),
    (ROOT / 'lead/GOAL_THREE_TARGETS_20261018.md', 337,
     '\n## §1440（R293P：0x7c8e17 调用点实参形态全表 + 0x7c9442 分配链边界）\n'
     '静态可判：0x7c8e17 的 2832 个精确调用点由 TSV 与 PE E8 双证；8 指令窗口 imm8=1062/imm32=544/register=1143/none=83 分区，11 个已知 push 0x58 可复现但严格紧邻仅 10；'
     '四函数边界与 0x7c946a 非指令边界实测；0x7c9442 的 cmp -0x20/ja 与 eax 零且 flag 非零 conjunction 有字节证据。'
     '静态不可判：其余调用点实参语义、6a58 的运行期字节数含义、全局空闲表头、间接派发落点、分配地址与成功与否。'
     '审计 1180 三条 PARTIAL 均被主会话复算成立，cardA/cardB 三处表述订正后全绿；门禁 C16b unpinned 11 节仍 FAIL。\n'),
    (ROOT / 'lead/LEAD_LOCK', 137,
     '\n=== R293P (R293 轮，SR) ===\n'
     '**A 两问两判据.** 问一 0x7c8e17 全表调用点实参形态与 11 个 push 0x58 窗口规则普适性；判据为 TSV/PE 双证与 8 指令窗口最近 push 分类。'
     '问二 0x7c9442 分配链边界与参数传递；判据为最近 ret、完整指令序列及精确 call 与错址负控。结论：2832 调用点全量分区，分配链边界与 conjunction 成立。\n'
     '**B 实证.** TSV/PE 精确引用均为 2832；imm8=1062、imm32=544、register=1143、none=83；11 已知 push 0x58 全恢复、严格紧邻 10、0x48be97 隔 mov；0x5d5bd9 距 call 9 条指令；全表 6a58=12。'
     '边界 0x7c8e17/0x7c9442/0x7c946e/0x7d06e8 分别首 ret 0x7c8e24/0x7c946d/0x7c94bb/0x7d06ff；0x7c946a 非边界。'
     '0x7c9442 拒绝 0xffffffe1..0xffffffff，eax 零且 flag 非零才回退 0x7d06e8。\n'
     '**C 审计与订正.** task 1177/1178 hy4flash-free 实跑 20/14 轮无 OVERTIME，task 1179 审计 51 轮失败 OVERTIME，task 1180 重派 38 轮成功标 OVERTIME；14 CONFIRMED/3 PARTIAL/0 REFUTED。'
     '主会话 44+13 PASS/0 FAIL；三 PARTIAL 与三额外发现复算成立，cardA 标题、cardB push 上下文与 cmp -0x20 表述均备份订正后重跑全绿。\n'
     '**D 未取得.** 其余 2821 调用点业务语义、运行期 size/分配地址、全局空闲表头与间接落点须 win-main；门禁 C16b unpinned 11 节，C11/C7；台账 F24/F29/F23/F35。'
     '证据 _r293/r293p/EVIDENCE_R293P.md。\n'),
    (ROOT / 'lead/next_re_20261117_r14/STATUS_BOARD.md', 0,
     '\n## R293P（2026-12-02）· 0x7c8e17 调用点形态全表 + 0x7c9442 分配链边界\n'
     '- 两问：2832 调用点的静态实参形态与窗口规则普适性、分配链四函数边界与回退条件；判据为 TSV/PE 双证、8 指令窗口与最近 ret。\n'
     '- 0x7c8e17 精确 call 双证 2832；imm8=1062/imm32=544/register=1143/none=83；11 push 0x58 全恢复但严格紧邻仅 10，0x48be97 隔 mov；0x5d5bd9 距 call 9 条指令，全表 6a58=12。\n'
     '- 四边界 0x7c8e24/0x7c946d/0x7c94bb/0x7d06ff；0x7c946a 非边界；0x7c9442 拒绝 0xffffffe1..0xffffffff，eax 零且 flag 非零才回退 0x7d06e8。\n'
     '- 子代理：1177/1178 hy4flash-free 实跑 20/14 轮无 OVERTIME，1179 审计失败 OVERTIME，1180 重派 38 轮成功标 OVERTIME。审计 14 CONFIRMED/3 PARTIAL/0 REFUTED；主会话 44+13 PASS/0 FAIL；三处表述订正后重跑全绿。\n'
     '- 未取得：其余 2821 调用点语义、运行期 size/分配地址/间接落点须 win-main；门禁 C16b unpinned 11 节、C11/C7；台账 F24/F29/F23/F35。\n'),
]


def write_once(path, expected_cr, suffix):
    old = path.read_bytes()
    old_sha = hashlib.sha256(old).hexdigest()
    old_cr = old.count(b'\r')
    assert old_cr == expected_cr, (path, old_cr, expected_cr)
    backup = BASE / (path.name + '.r293p_' + suffix + '.' + STAMP + '.bak')
    with backup.open('xb') as f:
        f.write(old)
    text = suffix.strip() + '\n'
    new = old + text.encode('utf-8')
    path.write_bytes(new)
    readback = path.read_bytes()
    assert readback == new
    assert readback.count(b'\r') == expected_cr
    print('WROTE', path, 'old_sha', old_sha[:16],
          'new_bytes', len(readback), 'backup', backup.name)


for path, expected_cr, suffix in SPECS:
    write_once(path, expected_cr, suffix)
