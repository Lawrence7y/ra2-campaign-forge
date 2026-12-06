# -*- coding: utf-8 -*-
"""R77 · 四件套落盘（严格遵守写入纪律）

每文件每步：
  1. 在 R17_LEAD_BASELINE/ 用 os.O_CREAT|O_EXCL 独占创建唯一备份（拒绝覆盖已有备份）
  2. 断言旧 sha256 与旧 CR（数字来自本轮开局实测，不读取时现算后就地相信）
  3. 纯追加：新文本必须以旧文本为前缀（逐字节）
  4. 一次性写入
  5. 回读校验：新 CR、新字节数、前缀关系、新增段存在性、新增段内 C0 控制字节为 0

本轮四份都按 **纯 LF** 追加（R14_COMMON / 台账 / LEAD_LOCK 都是 CR 少 LF 多的混合文件，
过去一轮按 CRLF 追加过一次已造成事故，见 INCIDENT.r74_crlf_append）。
目标 CR：R14_COMMON 1081 / 台账 337 / LEAD_LOCK 137 / 看板 0，全部**不变**。
"""

import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)                       # .../ra2-campaign-forge
R14 = os.path.join(ROOT, "lead", "next_re_20261117_r14")
BASE = os.path.join(R14, "R17_LEAD_BASELINE")
assert os.path.isfile(os.path.join(R14, "R14_COMMON.md")), R14
assert os.path.isfile(os.path.join(ROOT, "lead", "LEAD_LOCK")), ROOT

TARGETS = [
    # (段文件, 目标文件, 期望旧字节数, 期望旧 sha16, 期望旧 CR, 新段起始标记)
    ("seg_common.md", os.path.join(R14, "R14_COMMON.md"),
     608328, "2eabf80af82021d1", 1081, "## 2.81 "),
    ("seg_ledger.md", os.path.join(ROOT, "lead", "GOAL_THREE_TARGETS_20261018.md"),
     4712909, "1828311b66f58788", 337, "## §1130 "),
    ("seg_lock.md", os.path.join(ROOT, "lead", "LEAD_LOCK"),
     404469, "da6f4dc8898a8844", 137, "## DD "),
    ("seg_board.md", os.path.join(R14, "STATUS_BOARD.md"),
     66648, "d1ba2339f6f9874c", 0, "## \U0001f534 R17 第 77 轮"),
]

fails = []


def ck(name, cond, detail=""):
    print(("  PASS " if cond else "  FAIL ") + name + (("  " + str(detail)) if detail != "" else ""))
    if not cond:
        fails.append(name)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def c0_count(b):
    return sum(1 for x in b if x < 0x20 and x not in (0x09, 0x0A, 0x0D))


def backup_name(target, seg):
    stamp = __import__("datetime").datetime.now().strftime("%Y%m%d_%H%M%S")
    return os.path.join(BASE, "R77.before_%s_%s_%s.bak" % (os.path.basename(target), seg, stamp))


def main():
    print("=== R77 四件套落盘 ===")
    total = 0
    for i, (seg, target, old_size, old_sha16, old_cr, marker) in enumerate(TARGETS, 1):
        print("\n[%d/4] %s -> %s" % (i, seg, os.path.basename(target)))
        segpath = os.path.join(HERE, seg)
        ck("%d-a 段文件存在" % i, os.path.isfile(segpath))
        seg_bytes = open(segpath, "rb").read()
        # 段自身干净度（在最终字节串上量，不看源码）
        ck("%d-b 段内 CR = 0（纯 LF）" % i, seg_bytes.count(b"\r") == 0, seg_bytes.count(b"\r"))
        ck("%d-c 段内 C0 控制字节 = 0" % i, c0_count(seg_bytes) == 0, c0_count(seg_bytes))
        ck("%d-d 段以单个 LF 结尾" % i, seg_bytes.endswith(b"\n") and not seg_bytes.endswith(b"\n\n"))

        old = open(target, "rb").read()
        ck("%d-e 旧字节数 = %d" % (i, old_size), len(old) == old_size, len(old))
        ck("%d-f 旧 sha256 前 16 位 = %s" % (i, old_sha16), sha(old)[:16] == old_sha16, sha(old)[:16])
        ck("%d-g 旧 CR = %d" % (i, old_cr), old.count(b"\r") == old_cr, old.count(b"\r"))

        # 旧内容不得已含本轮标记（防重复追加）
        mb = marker.encode("utf-8")
        ck("%d-h 旧内容不含本轮标记 %r" % (i, marker), old.count(mb) == 0, old.count(mb))

        # 独占备份
        bpath = backup_name(target, seg)
        fd = os.open(bpath, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
        try:
            os.write(fd, old)
        finally:
            os.close(fd)
        ck("%d-i 备份已用 wx 独占创建" % i, os.path.isfile(bpath))
        ck("%d-j 备份与旧文件逐字节相同" % i, open(bpath, "rb").read() == old)

        # 纯追加
        new = old + seg_bytes
        ck("%d-k 新文本以旧文本为前缀（逐字节）" % i, new[:len(old)] == old)
        ck("%d-l 新段起始标记出现在追加处" % i,
           new.find(mb, len(old)) == len(old), new.find(mb, len(old)))

        open(target, "wb").write(new)

        # 回读
        rb = open(target, "rb").read()
        ck("%d-m 回读字节数 = %d" % (i, len(new)), len(rb) == len(new), len(rb))
        ck("%d-n 回读 sha256 与预期相同" % i, sha(rb) == sha(new))
        ck("%d-o 回读 CR 仍为 %d" % (i, old_cr), rb.count(b"\r") == old_cr, rb.count(b"\r"))
        ck("%d-p 新增段内 C0 = 0" % i, c0_count(rb[len(old):]) == 0, c0_count(rb[len(old):]))
        print("     %d B -> %d B  CR %d -> %d  sha256 %s" % (
            len(old), len(rb), old.count(b"\r"), rb.count(b"\r"), sha(rb)[:16]))
        total += len(new)

    # 看板行数上限
    board = open(TARGETS[3][1], "rb").read()
    nlines = board.count(b"\n")
    print("\n看板总行数 = %d（上限 300）" % nlines)
    ck("Z1 看板 <= 300 行", nlines <= 300, nlines)
    ck("Z2 看板 CR = 0", board.count(b"\r") == 0, board.count(b"\r"))

    # 归档未动
    arch = os.path.join(R14, "BOARD_ARCHIVE.md")
    ab = open(arch, "rb").read()
    ck("Z3 BOARD_ARCHIVE 字节数仍 637002", len(ab) == 637002, len(ab))
    ck("Z4 BOARD_ARCHIVE CR 仍 2952", ab.count(b"\r") == 2952, ab.count(b"\r"))

    print("\nFAIL %d" % len(fails))
    if fails:
        for f in fails:
            print("  !!", f)
        return 1
    print("ALL-PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
