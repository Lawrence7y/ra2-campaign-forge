#!/usr/bin/env python3
"""R398 four-piece append: wx backup -> sha256/CR assert -> one write -> readback verify."""
import hashlib, json, os, time

ROOT = '/home/t628/projects/ra2-campaign-forge'
R14 = ROOT + '/lead/next_re_20261117_r14/R14_COMMON.md'
SB = ROOT + '/lead/next_re_20261117_r14/STATUS_BOARD.md'
LOCK = ROOT + '/lead/LEAD_LOCK'
LEDGER = ROOT + '/lead/GOAL_THREE_TARGETS_20261018.md'
BKDIR = ROOT + '/lead/next_re_20261117_r14/R17_LEAD_BASELINE'
STAMP = time.strftime('%Y%m%dT%H%M%S')

R14_ADD = """

## 2.685（R398 · 2026-12-06）

- 静态主攻：0x7c9430 wrapper 调用链实测。0x7c943a call 0x7c9442 的 callee 在 0x7c943f/0x7c9440 两次 pop ecx 平衡参数并返回，ESP 回到入口值；因此 0x7c945d ff742404 的 [esp+4] 是调用者入参 entry_ESP+4，不是 0xb782c4 全局副本（Card A 栈深推导被主会话复算纠正为 H2）。
- 0x7d1040/0x7d3391 两处对齐：0x7d103d/0x7d338e 同为 83c60f add esi,0xf，紧随 83e6f0 and esi,0xfffffff0，前置 test esi,esi 将 0 映射为 16；raw 83e6f0 全 .text 共 5 处。
"""

LOCK_ADD = """

## AAM · R17 第 398 轮（2026-12-06）· wrapper 栈深纠正与对齐 idiom 实证

- 任务 2313(Card A，HY4-free 请求80/harness4轮/自报4，无OVERTIME)：提交 0x7c9430..0x7c9461 完整反汇编列表与 H1 栈深结论。主会话独立复算发现其把 0x7c943a call 0x7c9442 的 callee 两次 pop ecx 误置于调用方路径，纠正为 H2：0x7c945d 的 [esp+4] 是调用者入参 entry_ESP+4，0xb782c4 全局值仅传给 0x7c9442 校验。
- 任务 2314(Card B，请求80/harness6轮/自报6，无OVERTIME)：0x7d103d/0x7d338e 同为 add esi,0xf，紧随 0x7d1040/0x7d3391 and esi,0xfffffff0，判 H1 相同局部 idiom。
- 任务 2315(Audit，deepseek 请求65，未产出产物，未报OVERTIME)：主会话 _r398/lead/lead_final_recompute.json 独立复算 A1-A7 全 PASS（字节串/E8 目标/raw 命中/符号/地址往返）。
- 看板 256 行无需归档，追加后 259 行；五项 CR OK(1081/137/337/0/2952)。未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX。
"""

LEDGER_ADD = """

## §1732（R398 · 2026-12-06）

- R398 wrapper 栈深纠正与 16 字节对齐 idiom：0x7c945d 传 thunk 0x7d06e8 的实参为调用者入参，非 0xb782c4 全局副本；0x7d1040/0x7d3391 共享 add esi,0xf + and esi,0xfffffff0 对齐模式。任务 2313/2314 分别 4/6 harness 轮，无OVERTIME；2315 未产出产物，主会话完成 A1-A7 独立复算全 PASS。
"""

SB_ADD = """

## R398（2026-12-06）

- 静态主攻：0x7c9430 wrapper 栈深纠正，0x7c945d [esp+4] 为调用者入参非全局副本；0x7d1040/0x7d3391 共享 16 字节对齐 idiom。任务 2313/2314/2315 分别 4/6/未产出 harness 轮，主会话 A1-A7 复算全 PASS。看板 259 行，CR OK(1081/137/337/0/2952)；未启动游戏、未整段 detail、无孤儿进程。
"""

SPEC = [
    (R14, 1081, R14_ADD),
    (LOCK, 137, LOCK_ADD),
    (LEDGER, 337, LEDGER_ADD),
    (SB, 0, SB_ADD),
]


def sha(b):
    return hashlib.sha256(b).hexdigest()


def append(path, expected_cr, addition):
    add = addition.encode('utf-8')
    assert b'\r' not in add, ('addition has CR', path)
    assert add.endswith(b'\n'), ('addition not newline-terminated', path)
    old = open(path, 'rb').read()
    oldsha = sha(old)
    oldcr = old.count(b'\r')
    assert oldcr == expected_cr, (path, 'cr', oldcr, expected_cr)
    assert old.endswith(b'\n'), (path, 'no trailing newline')
    name = os.path.basename(path)
    suffix = 'LOCK' if name == 'LEAD_LOCK' else ('GOAL' if name.startswith('GOAL_THREE') else name)
    bak = os.path.join(BKDIR, f'{suffix}.r398.{STAMP}.{oldsha[:12]}.wx.bak')
    with open(bak, 'xb') as f:
        f.write(old)
    assert sha(open(bak, 'rb').read()) == oldsha, ('backup mismatch', bak)
    new = old + add
    assert new.count(b'\r') == oldcr, ('CR changed', path, new.count(b'\r'))
    assert new.startswith(old), ('old prefix changed', path)
    with open(path, 'wb') as f:
        f.write(new)
    back = open(path, 'rb').read()
    assert back == new and sha(back) == sha(new), ('readback mismatch', path)
    assert back.count(b'\r') == expected_cr and back.startswith(old), ('post assert', path)
    return dict(path=path, old_sha=oldsha, new_sha=sha(new), old_cr=oldcr,
                new_cr=back.count(b'\r'), old_lf=old.count(b'\n'),
                new_lf=back.count(b'\n'), backup=bak, ok=True)


if __name__ == '__main__':
    results = [append(p, cr, add) for p, cr, add in SPEC]
    board_lines = results[-1]['new_lf']
    assert board_lines <= 300, ('board lines', board_lines)
    out = ROOT + '/_r398/lead/fourpiece_write.json'
    json.dump(dict(stamp=STAMP, results=results, board_lines=board_lines),
              open(out, 'w'), indent=2)
    print(json.dumps(dict(stamp=STAMP, board_lines=board_lines,
                          results=[{k: r[k] for k in
                                    ('path', 'old_sha', 'new_sha', 'old_cr', 'new_cr',
                                     'old_lf', 'new_lf', 'backup', 'ok')}
                                   for r in results]), indent=2))
