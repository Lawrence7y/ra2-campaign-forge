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
    "R14": ("3aec420f7b7bf5152e97820e0676a3c207b64ce72b8ca56d2d34fce83491dc28", 1081),
    "LED": ("d1e7eba177582946ebee075a0ca8fad49e8d14ddabb6700cca4460b6e3cf99fd", 337),
    "LOCK": ("1dd6c5eedbd6380cd2a6e469bf90addd80f50841a12fc6a44926ea06d0db66ec", 137),
    "BOARD": ("f25c24b9b9c03c9fcc214098170cdbca992a286c3c8ee98803f9332a58a0fd9d", 0),
    "ARCH": ("e1c42d4c630409284cc3671ddea6a3e6edc7466fb5e2004a0ba9c5258a48d71c", 2952),
}

original = {}
for key, path in FILES.items():
    data = open(path, "rb").read()
    digest, cr = OLD[key]
    assert hashlib.sha256(data).hexdigest() == digest, (key, "old sha mismatch")
    assert data.count(b"\r") == cr, (key, "old CR mismatch")
    original[key] = data
    backup = os.path.join(BASE, "%s_R323L_%s_%s.bak" % (stamp, key, digest[:8]))
    fd = os.open(backup, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    assert hashlib.sha256(open(backup, "rb").read()).hexdigest() == digest
    print("BACKUP", key, backup)

r14_add = """

## 2.586
R323L static. Card A task 1962 H1: three strict MapSeedClass vfunc bodies 0x597760 to 0x5979f4, 0x597a30 to 0x597cf1 and 0x597d60 to 0x597f31 have 185/185/120 rows and 25/25/14 direct E8 calls; exact four-helper call sites are 0x5275c0 x16, 0x5276d0 x16, 0x40e320 x2 and 0x7c8d20 x2. First helper field evidence is esp+16 read at 0x5275c0, esp+24 read at 0x5276d7, eax+4 write at 0x40e324 and ebp+12 read at 0x7c8d26; argument-form and stack-offset distributions are pairwise distinct. Card B task 1963 H1: three strict installation bodies 0x595674 to 0x59570b, 0x5c1004 to 0x5c102d and 0x5c1030 to 0x5c1087 have 55/24/34 rows and call sets with pairwise symmetric differences 5/8/3; body A has push 0x82ba48 at 0x5956ec, whose PE bytes are D:\\ra2mdpost\\MapGen.cpp, while bodies B and C differ by stack offsets 0x8/0xc versus 0xc/0x14. Free executors 1962 28 turns 7.40 min and 1963 8 turns 1.78 min, both 80 requested, no OVERTIME; lead rule-D 27/27 PASS in _r323l/lead/verify.txt. Byte-level distinction only; no runtime values, dynamic dispatch, object identity or field meaning asserted.
"""
led_add = """
## §1634
R323L static evidence: the three MapSeedClass exact vfunc bodies have pairwise distinct argument-form distributions, stack-offset sets and helper first-field offsets, and the three vtable installation bodies have pairwise distinct non-empty E8 callee sets plus non-vtable string or stack anchors. These are byte-level distinctions only. Free executors 1962 28 turns and 1963 8 turns, both requested 80 with no OVERTIME; rule D 27/27 PASS in _r323l/lead/verify.txt. No FACT_INDEX change: F23 and F35 remain unraised because coverage.tsv and function_atlas.tsv are absent; 86.19 historical value unchanged. No gate or FACT_INDEX edit.
"""
lock_add = """
CCC - R323L static closure. Card A H1: three vfunc bodies 0x597760/0x597a30/0x597d60 have distinct argument-form distributions, stack offsets and helper first-field offsets, with 0x5275c0 x16, 0x5276d0 x16, 0x40e320 x2 and 0x7c8d20 x2 at exact sites; no runtime or field semantics. Card B H1: three installer bodies have distinct callee sets with symmetric differences 5/8/3 and distinct non-vtable anchors; push 0x82ba48 at 0x5956ec resolves to D:\\ra2mdpost\\MapGen.cpp. Free executors 1962 28 turns 7.40 min and 1963 8 turns 1.78 min, both 80 requested, no overtime; lead rule-D 27/27 PASS. Evidence _r323l/EVIDENCE_R323L.md.
"""
board_add = """
## 第 323 轮 R323L 静态本体收口
- 两问：三个 MapSeedClass vfunc 体是否有字节级参数形态与 helper 字段差异；三个虚表安装体是否可由非虚表调用集和锚点区分。判词 H1/H1。
- 卡 A：三体行数 185/185/120，E8 直接调用 25/25/14；helper 精确调用点 0x5275c0 x16、0x5276d0 x16、0x40e320 x2、0x7c8d20 x2；参数形态、栈偏移与 helper 首字段偏移两两不同。
- 卡 B：安装体行数 55/24/34，调用集对称差 5/8/3；0x5956ec push 0x82ba48 对应 D:\\ra2mdpost\\MapGen.cpp，B/C 栈偏移为 0x8/0xc 与 0xc/0x14。
- 免费执行 1962 wait 28 轮 7.40 分、1963 wait 8 轮 1.78 分，均申请 80 轮且无 OVERTIME；主会话规则 D 27/27 PASS。
- 证据 _r323l/EVIDENCE_R323L.md；先归档最早两段；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。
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
archived = board_lines[:10]
assert archived[0].startswith(b"## R298FN2 ")
assert archived[5].startswith(b"## R299FN ")
assert not any(b"\r" in x for x in archived)
new_arch = original["ARCH"] + b"\n" + b"\n".join(archived) + b"\n"
new_board_lines = board_lines[10:] + board_add.rstrip("\n").split("\n")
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
with open(os.path.join(BASE, "%s_R323L_fourpiece.json" % stamp), "w", encoding="utf-8", newline="\n") as fh:
    json.dump(report, fh, indent=2, ensure_ascii=False)
    fh.write("\n")
print("FOURPIECE_OK")
