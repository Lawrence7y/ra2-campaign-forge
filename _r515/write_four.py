#!/usr/bin/env python3
"""S515 four-family append with write discipline.

wx exclusive backups, assert old sha256 + CR, append in one write,
readback verify CR/LF/anchor. No backticks in any output or artifacts.
"""
import hashlib
import os
from pathlib import Path

ROOT = Path("/home/t628/projects/ra2-campaign-forge")
BAK = ROOT / "R17_LEAD_BASELINE"
BAK.mkdir(exist_ok=True)

R14 = ROOT / "lead/next_re_20261117_r14/R14_COMMON.md"
GOAL = ROOT / "lead/GOAL_THREE_TARGETS_20261018.md"
LOCK = ROOT / "lead/LEAD_LOCK"
BOARD = ROOT / "lead/next_re_20261117_r14/STATUS_BOARD.md"

def sha(b):
    return hashlib.sha256(b).hexdigest()

def backup(path, tag):
    b = path.read_bytes()
    name = "%s.%s.bak" % (path.name, tag)
    p = BAK / name
    if not p.exists():
        with open(p, "xb") as f:
            f.write(b)
    existing = p.read_bytes()
    return p, sha(existing)

def append_assert(path, payload, tag, old_sha, old_cr, new_anchor, new_cr):
    old = path.read_bytes()
    assert sha(old).startswith(old_sha), "old sha mismatch for %s" % path
    assert old.count(b"\r") == old_cr, "old CR mismatch for %s" % path
    assert payload.count(b"\r") == 0, "payload must be all LF"
    new = old + payload
    tmp = path.with_suffix(path.suffix + ".tmp515")
    tmp.write_bytes(new)
    os.replace(tmp, path)
    got = path.read_bytes()
    assert sha(got) == sha(new)
    assert got.count(b"\r") == new_cr
    assert new_anchor in got
    return len(got.splitlines())

# Expected baselines from get_goal
R14_SHA = "8225df720e3951e3"
GOAL_SHA = "4e73af544b4cb390"
LOCK_SHA = "bd589462708629ed"
BOARD_SHA = "0d54f80f8bd37c41"

# Backups first
_, s14 = backup(R14, "r515pre1")
_, sg = backup(GOAL, "r515pre1")
_, sl = backup(LOCK, "r515pre1")
_, sb = backup(BOARD, "r515pre1")
assert s14.startswith(R14_SHA) and sg.startswith(GOAL_SHA) and sl.startswith(LOCK_SHA) and sb.startswith(BOARD_SHA)

s14_payload = """
## 2.803（R515 · 2026-12-07）0xb077b0 残留写源与 0x887314 写点纠正
本轮两张 HY4-free 执行卡 2693（请80/实60轮816秒，OVERTIME）、2694（请80/实22轮248秒）完成独立静态取证，主会话 _r515/main_recompute.json 29/29 PASS、card_claim_recompute.json 35/35 PASS。0xb077b0 三处残留写源中 0x69e205 的 ebx 来自 0x69e203 pop ebx（栈恢复），0x69e1fc 与 0x69e4bf 在 24 条窗口内无最后定义，不能归入统一对象指针回写；0xb077bc 成功写 0x69e6cc（ecx=[edi+0x14]，门 0x69e6b5 je 0x69e6c7）与失败写 0x69e706（ebp，ret 后新块）静态可分离。订正 R514 关于 0x887314 的 571 处引用与 10 处写点说法：Capstone 操作数级实测 24 处直接写、跨 12 函数、无可执行段立即数，vtable 静态候选仍为 0；211 处 call [reg+0x60] 中 6 处前 8 指令有 0x887314 引用。
""".encode("utf-8")

g_payload = """
## §1849（R515 · 2026-12-07）静态主攻与跨卡计数订正
R515 以两张 HY4-free 卡完成 0xb077b0 残留写源、0xb077bc 状态机与 0x887314 写点/vtable 链取证。主会话独立复算 29/29 与 35/35 PASS，卡 B 纠正 R514 关于 0x887314 引用与写点计数：实测操作数级 24 处写跨 12 函数，call [reg+0x60] 211 处，共享 6 处；业务命名与运行期对象身份仍移交 win-main。
""".encode("utf-8")

l_payload = """
## AEZ · R17 第 515 轮（2026-12-07）· 0xb077b0 残留写源与 0x887314 写点订正
本轮两张 HY4-free 执行卡 2693（请80/实60轮816秒，OVERTIME）、2694（请80/实22轮248秒）完成取证。主会话 _r515/main_recompute.json 29/29 PASS、card_claim_recompute.json 35/35 PASS。
A 卡：0xb077b0 三处残留写源中 0x69e205 ebx 来自 0x69e203 pop ebx，0x69e1fc 与 0x69e4bf 回溯无最后定义，H2 异源支持；0xb077bc 成功写 0x69e6cc 与失败写 0x69e706 由互补分支静态分离，H3 支持。
B 卡：订正 R514 的 0x887314 计数，操作数级实测 24 处直接写跨 12 函数，无可执行段立即数；0x6d4556/455c/455e 链成立，vtable 静态候选 0；211 处 call [reg+0x60] 中 6 处共享 0x887314 对象，H2/H3 支持。
四件套 wx 备份加 sha/CR/LF 断言写入；未改 EXE/FACT_INDEX/check_disc.py/判据；未启动 gamemd.exe；无整段 detail OOM；无孤儿进程。
""".encode("utf-8")

b_payload = """
## R515（2026-12-07）· 残留写源与 0x887314 写点订正
- HY4-free 卡 2693（60轮 OVERTIME）/2694（22轮）取证，主会话复算 29/29、35/35 PASS。
- 0xb077b0 三处残留写源：1 栈恢复 + 2 未还原；0xb077bc 成功/失败路径静态分离。
- 订正 0x887314：操作数级 24 处写跨 12 函数，vtable 静态候选 0；211 处 call [reg+0x60] 中 6 处共享。
- 未改 EXE/FACT_INDEX/门禁，未启动 gamemd.exe，无孤儿进程。
""".encode("utf-8")

n14 = append_assert(R14, s14_payload, "r515append1", R14_SHA, 1081, b"## 2.803", 1081)
ng = append_assert(GOAL, g_payload, "r515append1", GOAL_SHA, 337, b"## \xc2\xa71849", 337)
nl = append_assert(LOCK, l_payload, "r515append1", LOCK_SHA, 137, b"## AEZ \xc2\xb7 R17 \xc2\xb7 515", 137)
nb = append_assert(BOARD, b_payload, "r515append1", BOARD_SHA, 0, b"## R515", 0)
assert nb <= 300, nb

print("R14 lines=%d CR=%d" % (n14, R14.read_bytes().count(b"\r")))
print("GOAL lines=%d CR=%d" % (ng, GOAL.read_bytes().count(b"\r")))
print("LOCK lines=%d CR=%d" % (nl, LOCK.read_bytes().count(b"\r")))
print("BOARD lines=%d CR=%d" % (nb, BOARD.read_bytes().count(b"\r")))
print("ALL_WRITE_CHECKS_PASS")
