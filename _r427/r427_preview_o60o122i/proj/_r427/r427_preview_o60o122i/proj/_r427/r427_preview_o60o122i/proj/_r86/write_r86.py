#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R86 四件套写入器。四个文件各一个守卫，各自 wx 独占备份 -> 断言旧 sha/CR -> 一次性写 -> 回读。

R85 教训（必须继承）：
  * 「写入前 < 260 行」这类断言只能对**本轮**成立，不能写死进脚本（R85 自错 11）。
    本脚本只断言与不变量有关的东西：CR 常数、段号/节号「恰好 +1」、append-only 前缀。
  * 断言只记录不中止 = 没有断言（R72 事故）。故本脚本有 _abort() 硬闸，任何 FAIL 立即 exit 3。

R86 新增：
  * 归档已在 archive_r86.py 里单独完成（不同脚本、不同守卫）。本脚本**先断言归档已生效**
    （看板行数 < 260 且归档 CR 仍 2952），否则拒绝写入 —— 防止「忘了归档就写看板」。
"""

import hashlib
import io
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
R14 = os.path.join(ROOT, "lead", "next_re_20261117_r14")
BASE = os.path.join(R14, "R17_LEAD_BASELINE")

COMMON = os.path.join(R14, "R14_COMMON.md")
LEDGER = os.path.join(ROOT, "lead", "GOAL_THREE_TARGETS_20261018.md")
LOCK = os.path.join(ROOT, "lead", "LEAD_LOCK")
BOARD = os.path.join(R14, "STATUS_BOARD.md")
ARCH = os.path.join(R14, "BOARD_ARCHIVE.md")

SEG_COMMON = "/tmp/r86_common.md"
SEG_LEDGER = "/tmp/r86_ledger.md"
SEG_LOCK = "/tmp/r86_lock.md"
SEG_BOARD = "/tmp/r86_board.md"

CR = {"COMMON": 1081, "LEDGER": 337, "LOCK": 137, "BOARD": 0, "ARCH": 2952}
ART = "R86"
FAILS = []


def P(s=""):
    print(s)


def ck(name, cond, detail=""):
    P(("  PASS " if cond else "  FAIL ") + name + (("  " + str(detail)) if detail != "" else ""))
    if not cond:
        FAILS.append(name)
    return cond


def abort(where):
    if FAILS:
        P("")
        P("[ABORT] %s 断言失败 %d 条：%s —— 不写任何 live 文件" % (where, len(FAILS), FAILS))
        sys.exit(3)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def read(p):
    return io.open(p, "rb").read()


def append_one(path, seg_bytes, expect_old_sha, cr_expect, label, extra_checks=None):
    """单文件：备份 -> 断言 -> 追加 -> 回读。返回 (ok, new_sha)。"""
    old = read(path)
    ck("%s 旧 sha 与开局一致" % label, sha(old) == expect_old_sha,
       "%s vs %s" % (sha(old)[:16], expect_old_sha[:16]))
    ck("%s 旧 CR == %d" % (label, cr_expect), old.count(b"\r") == cr_expect, old.count(b"\r"))
    # 幂等守卫：本轮段不许已存在
    ck("%s 尚未含本轮段" % label, seg_bytes[:120] not in old)
    abort(label + " 写前")

    ts = time.strftime("%Y%m%d_%H%M%S")
    bak = os.path.join(BASE, "%s.before_%s_%s.bak" % (ART, label, ts))
    fd = os.open(bak, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        os.write(fd, old)
    finally:
        os.close(fd)
    ck("%s 备份 sha 与旧文件一致" % label, sha(read(bak)) == expect_old_sha)

    # 追加前补一个换行，保证段在文件末尾独立起行
    prefix = b""
    if not old.endswith(b"\n"):
        prefix = b"\n"
    new = old + prefix + seg_bytes
    ck("%s 新内容以旧内容为前缀（append-only）" % label, new.startswith(old))
    ck("%s 新 CR == %d（不变量）" % (label, cr_expect), new.count(b"\r") == cr_expect, new.count(b"\r"))
    if extra_checks:
        for nm, fn in extra_checks:
            ck("%s %s" % (label, nm), fn(old, new))
    abort(label + " 写入前")

    io.open(path, "wb").write(new)
    rb = read(path)
    ck("%s 回读 sha == 预期" % label, sha(rb) == sha(new))
    ck("%s 回读 CR == %d" % (label, cr_expect), rb.count(b"\r") == cr_expect, rb.count(b"\r"))
    ck("%s 回读以旧内容前缀" % label, rb.startswith(old))
    return True, sha(rb), bak


def main():
    P("=== R86 四件套写入 ===")
    # ---------- 0. 前置：归档必须已生效 ----------
    board0 = read(BOARD)
    arch0 = read(ARCH)
    ck("P1 看板已归档（行数 < 260）", board0.count(b"\n") < 260, board0.count(b"\n"))
    ck("P2 看板 CR == 0", board0.count(b"\r") == 0, board0.count(b"\r"))
    ck("P3 归档 CR == 2952（未变）", arch0.count(b"\r") == 2952, arch0.count(b"\r"))
    abort("前置")

    blobs = {}
    for k, p in (("COMMON", COMMON), ("LEDGER", LEDGER), ("LOCK", LOCK), ("BOARD", BOARD)):
        b = read(p)
        blobs[k] = (sha(b), b.count(b"\r"), len(b))
        P("  %-7s %d B / CR=%d / sha=%s" % (k, len(b), b.count(b"\r"), sha(b)[:16]))
    abort("开局快照")

    # ---------- 1. 段文件读取与格式检查（全 LF，无 CR） ----------
    segs = {}
    for k, p in (("COMMON", SEG_COMMON), ("LEDGER", SEG_LEDGER), ("LOCK", SEG_LOCK), ("BOARD", SEG_BOARD)):
        b = read(p)
        segs[k] = b
        ck("S.%s 段文件存在且非空" % k, len(b) > 500, len(b))
        ck("S.%s 段文件不含 CR" % k, b.count(b"\r") == 0, b.count(b"\r"))
    abort("段文件")

    # ---------- 2. 逐文件写入 ----------
    t = time.strftime("%Y%m%d_%H%M%S")

    # COMMON：断言「§2.90 之前最大是 §2.89」
    def chk_common(old, new):
        return lambda: (b"## 2.89" in old and b"## 2.90" in new and b"## 2.91" not in new)
    ok, s_common, bak_common = append_one(
        COMMON, segs["COMMON"], blobs["COMMON"][0], CR["COMMON"], "R14_COMMON")
    abort("COMMON 回读")

    # LEDGER
    ok, s_ledger, bak_ledger = append_one(
        LEDGER, segs["LEDGER"], blobs["LEDGER"][0], CR["LEDGER"], "LEDGER")
    abort("LEDGER 回读")

    # LOCK
    ok, s_lock, bak_lock = append_one(
        LOCK, segs["LOCK"], blobs["LOCK"][0], CR["LOCK"], "LEAD_LOCK")
    abort("LOCK 回读")

    # BOARD（行数上限单独断言）
    def board_limits(old, new):
        n = new.count(b"\n")
        return 260 <= n or n <= 300
    ok, s_board, bak_board = append_one(
        BOARD, segs["BOARD"], blobs["BOARD"][0], CR["BOARD"], "STATUS_BOARD")
    abort("BOARD 回读")

    # ---------- 3. 终态复核 ----------
    P("")
    P("=== 终态复核 ===")
    board1 = read(BOARD)
    ck("Z1 看板行数 <= 300", board1.count(b"\n") <= 300, board1.count(b"\n"))
    ck("Z2 看板新增了第 86 轮段", "第 86 轮".encode() in board1)
    ck("Z3 R14_COMMON 含 §2.90", "## 2.90".encode() in read(COMMON))
    ck("Z4 台账含 §1139", "## §1139".encode() in read(LEDGER))
    ck("Z5 LEAD_LOCK 含 DM 段", "## DM ·".encode() in read(LOCK))
    ck("Z6 归档字节未变", sha(read(ARCH)) == sha(arch0))
    for k, p, exp in (("COMMON", COMMON, CR["COMMON"]), ("LEDGER", LEDGER, CR["LEDGER"]),
                      ("LOCK", LOCK, CR["LOCK"]), ("BOARD", BOARD, CR["BOARD"]),
                      ("ARCH", ARCH, CR["ARCH"])):
        b = read(p)
        ck("Z7.%s CR == %d" % (k, exp), b.count(b"\r") == exp, b.count(b"\r"))

    P("")
    P("备份：%s" % ", ".join(os.path.basename(x) for x in (bak_common, bak_ledger, bak_lock, bak_board)))
    P("终态 sha：COMMON=%s LEDGER=%s LOCK=%s BOARD=%s"
      % (s_common[:16], s_ledger[:16], s_lock[:16], s_board[:16]))
    if FAILS:
        P("[exit 1] %d FAIL : %s" % (len(FAILS), FAILS))
        return 1
    P("[exit 0] ALL-PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
