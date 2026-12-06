# -*- coding: utf-8 -*-
"""R78 · 四件套落盘（严格遵守写入纪律）

每文件每步：
  1. 在 R17_LEAD_BASELINE/ 用 os.O_CREAT|O_EXCL 独占创建唯一备份（拒绝覆盖已有备份）
  2. 断言旧 sha256 与旧 CR / 旧字节数（数字来自本轮开局实测，不读取时现算后就地相信）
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
     622171, "41c23117b4d3a8b4", 1081, "## 2.82 "),
    ("seg_ledger.md", os.path.join(ROOT, "lead", "GOAL_THREE_TARGETS_20261018.md"),
     4722336, "81320a4d282e55cc", 337, "## §1131 "),
    ("seg_lock.md", os.path.join(ROOT, "lead", "LEAD_LOCK"),
     414939, "af1de088080936aa", 137, "## DE "),
    ("seg_board.md", os.path.join(R14, "STATUS_BOARD.md"),
     52587, "aba49d090f834ebc", 0, "## \U0001f534 R17 第 78 轮"),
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
    return os.path.join(BASE, "R78.before_%s_%s_%s.bak" % (os.path.basename(target), seg, stamp))


def main():
    print("=== R78 四件套落盘 ===")
    for i, (seg, target, old_size, old_sha16, old_cr, marker) in enumerate(TARGETS, 1):
        print("\n[%d/4] %s -> %s" % (i, seg, os.path.basename(target)))
        segpath = os.path.join(HERE, seg)
        ck("%d-a 段文件存在" % i, os.path.isfile(segpath))
        seg_bytes = open(segpath, "rb").read()
        ck("%d-b 段内 CR = 0（纯 LF）" % i, seg_bytes.count(b"\r") == 0, seg_bytes.count(b"\r"))
        ck("%d-c 段内 C0 控制字节 = 0" % i, c0_count(seg_bytes) == 0, c0_count(seg_bytes))
        ck("%d-d 段以单个 LF 结尾" % i, seg_bytes.endswith(b"\n") and not seg_bytes.endswith(b"\n\n"))

        old = open(target, "rb").read()
        ck("%d-e 旧字节数 = %d" % (i, old_size), len(old) == old_size, len(old))
        ck("%d-f 旧 sha256 前 16 位 = %s" % (i, old_sha16), sha(old)[:16] == old_sha16, sha(old)[:16])
        ck("%d-g 旧 CR = %d" % (i, old_cr), old.count(b"\r") == old_cr, old.count(b"\r"))
        ck("%d-g2 旧文本里不含本轮标记（防重复追加）" % i, marker.encode("utf-8") not in old)

        new = old + seg_bytes
        ck("%d-h 纯追加：旧文本是新文本的逐字节前缀" % i, new[:len(old)] == old)
        ck("%d-i 新 CR 不变 = %d" % (i, old_cr), new.count(b"\r") == old_cr, new.count(b"\r"))
        ck("%d-j 新字节数 = 旧 + 段" % i, len(new) == old_size + len(seg_bytes),
           "%d vs %d" % (len(new), old_size + len(seg_bytes)))
        ck("%d-k 新文本含本轮段起始标记" % i, marker.encode("utf-8") in new)
        ck("%d-l 新增区间内 C0 = 0" % i, c0_count(new[len(old):]) == 0)

        bk = backup_name(target, seg)
        ck("%d-m 备份目标不存在（wx 独占前提）" % i, not os.path.exists(bk), bk)
        with open(bk, "xb") as f:
            f.write(old)
        ck("%d-n 备份字节与原文本逐字节相同" % i,
           sha(open(bk, "rb").read()) == sha(old))

        with open(target, "wb") as f:
            f.write(new)
        back = open(target, "rb").read()
        ck("%d-o 回读 sha = 预期" % i, sha(back) == sha(new), sha(back)[:16])
        ck("%d-p 回读字节数 = %d" % (i, len(new)), len(back) == len(new), len(back))
        ck("%d-q 回读 CR = %d" % (i, old_cr), back.count(b"\r") == old_cr, back.count(b"\r"))

    print("\n四件套落盘结束：自测失败 %d 条" % len(fails))
    if fails:
        print("FAILS: %s" % fails)
    return 0 if not fails else 3


if __name__ == "__main__":
    sys.exit(main())
