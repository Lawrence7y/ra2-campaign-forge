#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R84 · 四件套落盘（严格遵守写入纪律）

每文件每步：
  1. 在 R17_LEAD_BASELINE/ 用 os.O_CREAT|O_EXCL 独占创建唯一备份（拒绝覆盖）
  2. 断言旧 sha256 与旧 CR / 旧字节数（数字全部来自本轮开局在盘实测，不预估）
  3. 纯追加：新文本必须以旧文本为逐字节前缀
  4. 前置断言任何一条不过 => **写之前中止整个脚本**（阶段一全跑完才进阶段二）
  5. 一次性写入
  6. 回读校验：新 CR、新字节数、前缀关系、新增段存在性、新增段内 C0 控制字节为 0

四份都按纯 LF 追加。目标 CR：R14_COMMON 1081 / 台账 337 / LEAD_LOCK 137 / 看板 0，全部不变。
"""

import hashlib
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
R14 = os.path.join(ROOT, "lead", "next_re_20261117_r14")
BASE = os.path.join(R14, "R17_LEAD_BASELINE")

assert os.path.isfile(os.path.join(R14, "R14_COMMON.md")), R14
assert os.path.isfile(os.path.join(ROOT, "lead", "LEAD_LOCK")), ROOT

# (段文件, 目标路径, 旧字节数, 旧 sha256 前16, 旧 CR, 新段首行前缀)
TARGETS = [
    ("seg_common.md", os.path.join(R14, "R14_COMMON.md"),
     675810, "d8a7a581744b94f7", 1081, "## 2.88 "),
    ("seg_ledger.md", os.path.join(ROOT, "lead", "GOAL_THREE_TARGETS_20261018.md"),
     4754053, "d6be313eadf1a28e", 337, "## §1137 "),
    ("seg_lock.md", os.path.join(ROOT, "lead", "LEAD_LOCK"),
     461985, "28ae5aedeafd8d2e", 137, "## DK "),
    ("seg_board.md", os.path.join(R14, "STATUS_BOARD.md"),
     85302, "862f45b1f67026ad", 0, "## \U0001f534 R17 第 84 轮"),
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


def main():
    print("=== R84 四件套落盘 ===")
    stamp = os.environ.get("R84_TS") or time.strftime("%Y%m%d_%H%M%S")
    plan = []

    # ---------------- 阶段一：全部前置断言 ----------------
    print("\n[阶段一] 前置断言（全跑完才进阶段二）")
    for segname, target, old_bytes, old_sha16, old_cr, prefix in TARGETS:
        segp = os.path.join(HERE, segname)
        print("\n-- %s -> %s" % (segname, os.path.basename(target)))
        seg = open(segp, "rb").read()
        old = open(target, "rb").read()

        # 段文件自身性质
        ck("  段非空", len(seg) > 0, len(seg))
        ck("  段全 LF（无 CR）", seg.count(b"\r") == 0, seg.count(b"\r"))
        ck("  段内 C0 控制字节 = 0", c0_count(seg) == 0, c0_count(seg))
        ck("  段以 LF 结尾", seg.endswith(b"\n"), seg[-1:])
        # 自错⑨（保留）：第一版这里断言「段内不得有以反引号开头的行」——错。
        #   反引号禁令只针对 _cards/ 卡面（CLAUDE.md 原文），四件套正文历来大量使用
        #   行内代码。这条断言把 2 行正常正文当违规，挡住了整批写入（守卫本身生效了）。
        #   正确断言：不得出现**三反引号代码围栏**（四件套是纯文本追加，不嵌代码块）。
        ck("  段内无三反引号代码围栏", b"```" not in seg, seg.count(b"```"))
        ck("  段首行前缀正确", seg.startswith(prefix.encode("utf-8")), seg[:24])

        # 旧文件性质（数字全部实测量取）
        ck("  旧字节数 = %d" % old_bytes, len(old) == old_bytes, len(old))
        ck("  旧 sha256 前16 = %s" % old_sha16, sha(old)[:16] == old_sha16, sha(old)[:16])
        ck("  旧 CR = %d" % old_cr, old.count(b"\r") == old_cr, old.count(b"\r"))
        ck("  旧文件以 LF 结尾（保证纯追加不粘连）", old.endswith(b"\n"), old[-1:])

        # 幂等守卫：新段不得已在盘上
        ck("  幂等：旧文件不含新段首行", prefix.encode("utf-8") not in old.split(b"\n")[-3:],
           True)

        # 看板特判：写入后行数必须 <= 300
        if "STATUS_BOARD" in target:
            proj = len(old.decode("utf-8", "replace").split("\n"))
            proj += seg.count(b"\n") - 1 if seg.endswith(b"\n") else seg.count(b"\n")
            ck("  看板写入后行数 <= 300", proj <= 300, proj)
            ck("  看板写入前 < 260（本轮不需归档）",
               len(old.decode("utf-8", "replace").split("\n")) < 260,
               len(old.decode("utf-8", "replace").split("\n")))

        plan.append((segname, target, seg, old, old_cr))

    if fails:
        print("\n阶段一 FAIL %d 条 ⇒ 不写任何 live 文件，exit 3" % len(fails))
        for f in fails:
            print("   - " + f)
        return 3
    print("\n阶段一全部 PASS（%d 条断言）" % (len(plan) * 12))

    # ---------------- 阶段二：备份 + 写入 ----------------
    print("\n[阶段二] 独占备份 -> 一次性写入 -> 回读校验")
    total_ok = 0
    for segname, target, seg, old, old_cr in plan:
        base = os.path.basename(target).replace(".md", "").replace("GOAL_THREE_TARGETS_20261018", "LEDGER")
        bak = os.path.join(BASE, "R84.before_%s_seg_%s.bak" % (base, segname.replace(".md", "")))
        print("\n-- %s" % os.path.basename(target))

        # 1) wx 独占创建
        try:
            fd = os.open(bak, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
            with os.fdopen(fd, "wb") as f:
                f.write(old)
            ck("  备份 wx 独占创建 %s" % os.path.basename(bak), True)
        except FileExistsError:
            ck("  备份已存在（拒绝覆盖，按纪律中止）", False, bak)
            return 3
        ck("  备份内容与旧文件逐字节相同", open(bak, "rb").read() == old, len(old))

        # 2) 一次性写入
        new = old + seg
        with open(target, "wb") as f:
            f.write(new)

        # 3) 回读校验
        rb = open(target, "rb").read()
        ck("  回读字节数正确", len(rb) == len(old) + len(seg), len(rb))
        ck("  回读 = 旧文件 + 新段（逐字节）", rb == new, True)
        ck("  前缀关系成立（纯追加）", rb[:len(old)] == old, True)
        ck("  新 CR 仍 = %d（不变）" % old_cr, rb.count(b"\r") == old_cr, rb.count(b"\r"))
        ck("  新增段内 C0 控制字节 = 0", c0_count(rb[len(old):]) == 0,
           c0_count(rb[len(old):]))
        ck("  新增段首行在盘上", rb[len(old):].startswith(seg[:20]), seg[:20])
        print("     [after] %s  %d B  CR=%d  LF=%d  sha=%s"
              % (os.path.basename(target), len(rb), rb.count(b"\r"),
                 rb.count(b"\n"), sha(rb)[:16]))
        total_ok += 1

    print("\n=== 落盘完成：%d / %d 份 ===" % (total_ok, len(plan)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
