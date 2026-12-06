import hashlib
import json
import os
import time

ROOT = "/home/t628/projects/ra2-campaign-forge"
HEAD = ROOT + "/lead/next_re_20261117_r14"
BASE = HEAD + "/R17_LEAD_BASELINE"
stamp = time.strftime("%Y%m%dT%H%M%S") + str(os.getpid())

FILES = {
    "R14": HEAD + "/R14_COMMON.md",
    "LED": ROOT + "/lead/GOAL_THREE_TARGETS_20261018.md",
    "LOCK": ROOT + "/lead/LEAD_LOCK",
    "BOARD": HEAD + "/STATUS_BOARD.md",
    "ARCH": HEAD + "/BOARD_ARCHIVE.md",
}
OLD = {
    "R14": ("338005c7702208724a47b349ac3af46a077fa8e2bdb18b8ef2910ce1c85e3a90", 1081),
    "LED": ("02c5c4a5a7c6dcc7cf1b214768086bb2411785e150c337eb5ec36266720566d1", 337),
    "LOCK": ("92de50ab2c4ee3d70c3c795d52007362f1024d0509eb00326148315fad6196b3", 137),
    "BOARD": ("c7128eea66006ffe1263bbcb9bde700ab289df420b44f048548760d7bdbef5d8", 0),
    "ARCH": ("13dbf48d7e6ef0c9e0f9cc8b3f63fc0268c126cad2116349f7801c6d885fc446", 2952),
}

original = {}
for key, path in FILES.items():
    data = open(path, "rb").read()
    digest, cr = OLD[key]
    assert hashlib.sha256(data).hexdigest() == digest, (key, "old sha mismatch")
    assert data.count(b"\r") == cr, (key, "old CR mismatch")
    original[key] = data
    backup = os.path.join(BASE, "%s_R323N_%s_%s.wx.bak" % (stamp, key, digest[:8]))
    fd = os.open(backup, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    assert hashlib.sha256(open(backup, "rb").read()).hexdigest() == digest
    print("BACKUP", key, backup)

r14_add = """

## 2.588
R323N static. Card A task 1968 H1: the six one-body-only MapSeedClass direct callees 0x526420, 0x528e00, 0x734e60, 0x7c91d0, 0x7ca422 and 0x7ca489 have strict ret bodies of 21, 80, 14, 42, 31 and 17 rows, distinct first stack offsets 0x18, 0x1c, none, 0xc, 0xc and 0x8, distinct argument-setup forms at their single inbound sites, and zero symbols.json vfunc naming, so all six have distinct byte-level signatures. Card B task 1969 H2: the three MultiplayerBattleTeam vfuncs 0x5c10d0, 0x5c1090 and 0x5c10b0 plus installers 0x5c1024 and 0x5c1067 have zero encoded E8 or E9 inbound sources and zero raw hex literal operand references; only the three vfuncs are named in symbols.json. Free executors 1968 at 37 turns 5.33 min and 1969 at 14 turns 2.72 min, both requested 80 turns without OVERTIME; lead rule-D 68/68 PASS in _r323n/lead/verify.txt. Byte-level evidence only; no runtime values, dynamic dispatch, object construction or field semantics asserted.
"""
led_add = """
## §1636
R323N static main attack: the six one-body-only MapSeedClass direct callees are pairwise byte-level distinct by strict body row count, first stack offset and call-site argument setup, while all five MultiplayerBattleTeam vfunc and installer addresses have zero encoded and zero raw inbound references. These results extend the earlier installer zero-inbound result to the three vfuncs and resolve the previously loose entries for the six one-body-only callees. Evidence _r323n/EVIDENCE_R323N.md, lead rule-D 68/68 PASS, free executor tasks 1968 at 37 turns and 1969 at 14 turns, both requested 80 with no OVERTIME. No FACT_INDEX change because coverage.tsv and function_atlas.tsv remain absent; F23 and F35 stay unraised and the 86.19 historical value is untouched. No gate edit.
"""
lock_add = """
EEE - R323N static closure. Card A H1: six one-body-only MapSeedClass callees 0x526420/0x528e00/0x734e60/0x7c91d0/0x7ca422/0x7ca489 have strict ret bodies 21/80/14/42/31/17 rows, first stack offsets 0x18/0x1c/none/0xc/0xc/0x8, six distinct call-site argument setups and zero vfunc naming. Card B H2: vfuncs 0x5c10d0/0x5c1090/0x5c10b0 and installers 0x5c1024/0x5c1067 all have zero encoded E8/E9 and zero raw hex literal inbound references; negative control 0x599999 remains a real TSV row with zero encoded inbound, as reported. Free executors 1968 37 turns 5.33 min and 1969 14 turns 2.72 min, both 80 requested with no overtime; lead rule-D 68/68 PASS. Evidence _r323n/EVIDENCE_R323N.md.
"""
board_add = """
## 第 323 轮 R323N 静态本体收口
- 两问：六个单 body 独有 MapSeedClass 直接 callee 是否字节级可区分；三个 MultiplayerBattleTeam vfunc 与两个安装点是否有编码 E8/E9 或原始 LE32 字面入边。判词 H1/H2。
- 卡 A：六体严格 ret 界行数 21/80/14/42/31/17，首栈偏移 0x18/0x1c/无/0xc/0xc/0x8，入边参数装载形态 6 种，vfunc 命名命中 0；rel32 零分歧。
- 卡 B：五目标编码 E8/E9 入边与原始字面操作数引用全部为 0，全表 71538 条 E8/E9 解码与 PE 复核零分歧；三 vfunc 具名、两安装点不具名。
- 免费执行 #1968 wait 37 轮 5.33 分、#1969 wait 14 轮 2.72 分，均申请 80 轮且无 OVERTIME；主会话规则 D 68/68 PASS。卡 A 报告 0x7c91d0 有两处入边，已按真实数据记录；卡 B 执行员自修 rel32 字节序后 mismatch 归零。证据 _r323n/EVIDENCE_R323N.md；先归档最早两段；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。
"""

for key, addition in [("R14", r14_add), ("LED", led_add), ("LOCK", lock_add)]:
    addition_bytes = addition.encode("utf-8")
    assert b"\r" not in addition_bytes and b"`" not in addition_bytes
    new = original[key] + addition_bytes
    path = FILES[key]
    with open(path, "wb") as fh:
        fh.write(new)
    read = open(path, "rb").read()
    assert read == new
    assert read.count(b"\r") == OLD[key][1]
    print("WRITE", key, "bytes", len(read), "cr", read.count(b"\r"),
          "sha", hashlib.sha256(read).hexdigest())

arch_lines = original["ARCH"].rstrip(b"\n").split(b"\n")
board_lines = original["BOARD"].rstrip(b"\n").split(b"\n")
assert board_lines[0].startswith(b"## R300G ")
assert board_lines[6].startswith(b"## R300H ")
assert board_lines[12].startswith(b"## R301I ")
archived = board_lines[:12]
assert not any(b"\r" in x for x in archived)
new_arch = original["ARCH"] + b"\n" + b"\n".join(archived) + b"\n"
board_add_bytes = board_add.encode("utf-8")
assert b"\r" not in board_add_bytes and b"`" not in board_add_bytes
new_board_lines = board_lines[12:] + board_add.rstrip("\n").encode("utf-8").split(b"\n")
new_board = b"\n".join(new_board_lines) + b"\n"
assert len(new_board_lines) <= 300
assert new_arch.count(b"\r") == OLD["ARCH"][1]
assert new_board.count(b"\r") == 0
for key, new in [("ARCH", new_arch), ("BOARD", new_board)]:
    path = FILES[key]
    with open(path, "wb") as fh:
        fh.write(new)
    read = open(path, "rb").read()
    assert read == new
    assert read.count(b"\r") == OLD[key][1]
    print("WRITE", key, "bytes", len(read), "cr", read.count(b"\r"),
          "lines", len(read.rstrip(b"\n").split(b"\n")),
          "sha", hashlib.sha256(read).hexdigest())

report = {
    "stamp": stamp,
    "old": {k: {"sha256": v[0], "cr": v[1]} for k, v in OLD.items()},
    "new": {},
}
for key, path in FILES.items():
    data = open(path, "rb").read()
    report["new"][key] = {
        "sha256": hashlib.sha256(data).hexdigest(),
        "cr": data.count(b"\r"),
        "bytes": len(data),
        "lines": len(data.rstrip(b"\n").split(b"\n")),
    }
with open(os.path.join(BASE, "%s_R323N_fourpiece.json" % stamp), "w", encoding="utf-8", newline="\n") as fh:
    json.dump(report, fh, indent=2, ensure_ascii=False)
    fh.write("\n")
print("FOURPIECE_OK board_lines", len(new_board_lines), "arch_lines", len(new_arch.rstrip(b"\n").split(b"\n")))
