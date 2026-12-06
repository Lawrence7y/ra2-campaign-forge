import hashlib
import json
import os
import time

HEAD = "/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14"
BASE = HEAD + "/R17_LEAD_BASELINE"
BOARD = HEAD + "/STATUS_BOARD.md"
ARCH = HEAD + "/BOARD_ARCHIVE.md"
OLD = {
    "BOARD": ("f25c24b9b9c03c9fcc214098170cdbca992a286c3c8ee98803f9332a58a0fd9d", 0),
    "ARCH": ("e1c42d4c630409284cc3671ddea6a3e6edc7466fb5e2004a0ba9c5258a48d71c", 2952),
}
stamp = time.strftime("%Y%m%dT%H%M%S") + str(os.getpid())

orig = {}
for key, path in [("BOARD", BOARD), ("ARCH", ARCH)]:
    data = open(path, "rb").read()
    digest, cr = OLD[key]
    assert hashlib.sha256(data).hexdigest() == digest, (key, "old sha mismatch")
    assert data.count(b"\r") == cr, (key, "old CR mismatch")
    orig[key] = data
    backup = os.path.join(BASE, "%s_R323L_%s_%s.bak" % (stamp, key, digest[:8]))
    fd = os.open(backup, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    assert hashlib.sha256(open(backup, "rb").read()).hexdigest() == digest
    print("BACKUP", key, backup)

board_add = """
## 第 323 轮 R323L 静态本体收口
- 两问：三个 MapSeedClass vfunc 体是否有字节级参数形态与 helper 字段差异；三个虚表安装体是否可由非虚表调用集和锚点区分。判词 H1/H1。
- 卡 A：三体行数 185/185/120，E8 直接调用 25/25/14；helper 精确调用点 0x5275c0 x16、0x5276d0 x16、0x40e320 x2、0x7c8d20 x2；参数形态、栈偏移与 helper 首字段偏移两两不同。
- 卡 B：安装体行数 55/24/34，调用集对称差 5/8/3；0x5956ec push 0x82ba48 对应 D:\\ra2mdpost\\MapGen.cpp，B/C 栈偏移为 0x8/0xc 与 0xc/0x14。
- 免费执行 1962 wait 28 轮 7.40 分、1963 wait 8 轮 1.78 分，均申请 80 轮且无 OVERTIME；主会话规则 D 27/27 PASS。
- 证据 _r323l/EVIDENCE_R323L.md；先归档最早两段；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。
""".encode("utf-8")
assert b"\r" not in board_add and b"`" not in board_add

board_lines = orig["BOARD"].rstrip(b"\n").split(b"\n")
archived = board_lines[:10]
assert archived[0].startswith(b"## R298FN2 ")
assert archived[5].startswith(b"## R299FN ")
assert all(b"\r" not in line for line in archived)
new_arch = orig["ARCH"] + b"\n" + b"\n".join(archived) + b"\n"
new_board_lines = board_lines[10:] + board_add.rstrip(b"\n").split(b"\n")
new_board = b"\n".join(new_board_lines) + b"\n"
assert len(new_board_lines) <= 300
assert new_arch.count(b"\r") == OLD["ARCH"][1]
assert new_board.count(b"\r") == 0
for key, path, new in [("ARCH", ARCH, new_arch), ("BOARD", BOARD, new_board)]:
    with open(path, "wb") as fh:
        fh.write(new)
    read = open(path, "rb").read()
    assert read == new
    assert read.count(b"\r") == OLD[key][1]
    print("WRITE", key, "bytes", len(read), "cr", read.count(b"\r"),
          "lines", len(read.rstrip(b"\n").split(b"\n")),
          "sha", hashlib.sha256(read).hexdigest())

report = {"stamp": stamp, "new": {}}
for key, path in [("BOARD", BOARD), ("ARCH", ARCH)]:
    data = open(path, "rb").read()
    report["new"][key] = {
        "sha256": hashlib.sha256(data).hexdigest(),
        "cr": data.count(b"\r"),
        "bytes": len(data),
        "lines": len(data.rstrip(b"\n").split(b"\n")),
    }
with open(os.path.join(BASE, "%s_R323L_board_archive.json" % stamp), "w", encoding="utf-8", newline="\n") as fh:
    json.dump(report, fh, indent=2, ensure_ascii=False)
    fh.write("\n")
print("BOARD_ARCHIVE_OK")
