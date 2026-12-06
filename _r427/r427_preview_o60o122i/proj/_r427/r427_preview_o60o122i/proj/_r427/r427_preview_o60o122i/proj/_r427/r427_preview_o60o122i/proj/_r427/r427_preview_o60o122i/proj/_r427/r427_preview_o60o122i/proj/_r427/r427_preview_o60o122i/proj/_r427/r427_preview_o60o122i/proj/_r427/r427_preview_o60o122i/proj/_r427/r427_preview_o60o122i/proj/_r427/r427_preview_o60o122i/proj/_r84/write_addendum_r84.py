#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R84 · 追加补记（落盘阶段新增的两处自错：⑨⑩）

同一套纪律：wx 独占备份 -> 断言旧 sha256/CR/字节数 -> 纯追加 -> 一次性写入 -> 回读校验。
目标 CR 不变：R14_COMMON 1081 / 台账 337 / LEAD_LOCK 137 / 看板 0。
"""

import hashlib
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
R14 = os.path.join(ROOT, "lead", "next_re_20261117_r14")
BASE = os.path.join(R14, "R17_LEAD_BASELINE")

# (段文件, 目标, 旧字节数, 旧 sha16, 旧 CR)
TARGETS = [
    ("add_common.md", os.path.join(R14, "R14_COMMON.md"), 682397, "a38509fd6abf9a0d", 1081),
    ("add_ledger.md", os.path.join(ROOT, "lead", "GOAL_THREE_TARGETS_20261018.md"),
     4756842, "e68999434d66e8ca", 337),
    ("add_lock.md", os.path.join(ROOT, "lead", "LEAD_LOCK"), 469450, "64a7bf318d23b342", 137),
    ("add_board.md", os.path.join(R14, "STATUS_BOARD.md"), 92272, "92df30865e09fff0", 0),
]

fails = []


def ck(name, cond, detail=""):
    print(("  PASS " if cond else "  FAIL ") + name + (("  " + str(detail)) if detail != "" else ""))
    if not cond:
        fails.append(name)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def c0(b):
    return sum(1 for x in b if x < 0x20 and x not in (0x09, 0x0A, 0x0D))


def main():
    print("=== R84 追加补记 ===")
    stamp = os.environ.get("R84_TS2") or time.strftime("%Y%m%d_%H%M%S")
    plan = []

    print("\n[阶段一] 前置断言")
    for segname, target, ob, osha, ocr in TARGETS:
        seg = open(os.path.join(HERE, segname), "rb").read()
        old = open(target, "rb").read()
        print("\n-- %s -> %s" % (segname, os.path.basename(target)))
        ck("  段非空", len(seg) > 0, len(seg))
        ck("  段全 LF", seg.count(b"\r") == 0, seg.count(b"\r"))
        ck("  段内 C0 = 0", c0(seg) == 0, c0(seg))
        ck("  段以 LF 结尾", seg.endswith(b"\n"), seg[-1:])
        ck("  段内无反引号围栏", b"```" not in seg, seg.count(b"```"))
        ck("  旧字节数 = %d" % ob, len(old) == ob, len(old))
        ck("  旧 sha16 = %s" % osha, sha(old)[:16] == osha, sha(old)[:16])
        ck("  旧 CR = %d" % ocr, old.count(b"\r") == ocr, old.count(b"\r"))
        ck("  旧文件以 LF 结尾", old.endswith(b"\n"), old[-1:])
        # 幂等：段首行不得已在
        first = seg.split(b"\n")[1][:40] if seg.startswith(b"\n") else seg[:40]
        ck("  幂等：新旧段首行不在盘上", first not in old, first[:30])
        if "STATUS_BOARD" in target:
            proj = len(old.decode("utf-8", "replace").split("\n")) + seg.count(b"\n") - 1
            ck("  看板写入后 <= 300 行", proj <= 300, proj)
        plan.append((segname, target, seg, old, ocr))

    if fails:
        print("\n阶段一 FAIL %d ⇒ 不写，exit 3" % len(fails))
        for f in fails:
            print("   - " + f)
        return 3
    print("\n阶段一全部 PASS")

    print("\n[阶段二] 备份 -> 写入 -> 回读")
    for segname, target, seg, old, ocr in plan:
        base = os.path.basename(target).replace(".md", "")
        if "GOAL_THREE" in base:
            base = "LEDGER"
        bak = os.path.join(BASE, "R84b.addendum_%s_%s.bak" % (base, segname.replace(".md", "")))
        print("\n-- %s" % os.path.basename(target))
        try:
            fd = os.open(bak, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
            with os.fdopen(fd, "wb") as f:
                f.write(old)
            ck("  备份 wx 独占", True, os.path.basename(bak))
        except FileExistsError:
            ck("  备份已存在，中止", False, bak)
            return 3
        ck("  备份逐字节相同", open(bak, "rb").read() == old, len(old))

        new = old + seg
        with open(target, "wb") as f:
            f.write(new)

        rb = open(target, "rb").read()
        ck("  回读字节数", len(rb) == len(new), len(rb))
        ck("  回读逐字节一致", rb == new, True)
        ck("  纯追加前缀", rb[:len(old)] == old, True)
        ck("  CR 不变 = %d" % ocr, rb.count(b"\r") == ocr, rb.count(b"\r"))
        ck("  新增段 C0 = 0", c0(rb[len(old):]) == 0, c0(rb[len(old):]))
        print("     [after] %s  %d B  CR=%d  LF=%d  sha=%s"
              % (os.path.basename(target), len(rb), rb.count(b"\r"),
                 rb.count(b"\n"), sha(rb)[:16]))

    print("\n=== 补记完成 ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
