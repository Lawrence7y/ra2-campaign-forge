#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R83 · 四件套落盘（严格遵守写入纪律）

每文件每步（与 R80/R81/R82 同一套，流程不"改进"）：
  1. 在 R17_LEAD_BASELINE/ 用 os.O_CREAT|O_EXCL 独占创建唯一备份（拒绝覆盖已有备份）
  2. 断言旧 sha256 与旧 CR / 旧字节数（数字全部来自本轮开局在盘实测，不预估）
  3. 纯追加：新文本必须以旧文本为逐字节前缀
  4. 前置断言任何一条不过 ⇒ **写之前中止整个脚本**（阶段一全跑完才进阶段二）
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
     665777, "5877e348cdd85b94", 1081, "## 2.87 "),
    ("seg_ledger.md", os.path.join(ROOT, "lead", "GOAL_THREE_TARGETS_20261018.md"),
     4748702, "310b18d908949003", 337, "## §1136 "),
    ("seg_lock.md", os.path.join(ROOT, "lead", "LEAD_LOCK"),
     454575, "829770ca23c5ef78", 137, "## DJ "),
    ("seg_board.md", os.path.join(R14, "STATUS_BOARD.md"),
     79827, "b8ce459afb456f6d", 0, "## \U0001f534 R17 第 83 轮"),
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
    print("=== R83 四件套落盘 ===")
    stamp = os.environ.get("R83_TS") or time.strftime("%Y%m%d_%H%M%S")

    # ---- 阶段一：全部前置断言先跑完，一条不过就不写任何文件 ----
    print("\n[阶段一] 前置断言（不通过则不写任何目标）")
    plan = []
    for seg_name, tgt, old_len, old_sha16, old_cr, new_head in TARGETS:
        seg_path = os.path.join(HERE, seg_name)
        ck("%s 段文件存在" % seg_name, os.path.isfile(seg_path), seg_path)
        if not os.path.isfile(seg_path):
            continue
        seg = open(seg_path, "rb").read()
        cur = open(tgt, "rb").read()
        ck("%s 旧字节数 == %d" % (os.path.basename(tgt), old_len), len(cur) == old_len, len(cur))
        ck("%s 旧 sha256 前16 == %s" % (os.path.basename(tgt), old_sha16),
           sha(cur).startswith(old_sha16), sha(cur)[:16])
        ck("%s 旧 CR == %d" % (os.path.basename(tgt), old_cr), cur.count(b"\r") == old_cr,
           cur.count(b"\r"))
        ck("%s 段文件纯 LF（无 CR）" % seg_name, seg.count(b"\r") == 0, seg.count(b"\r"))
        ck("%s 段文件 C0（非 tab/LF/CR）= 0" % seg_name, c0_count(seg) == 0, c0_count(seg))
        ck("%s 段文件以 LF 结尾（追加后不留粘连行）" % seg_name, seg.endswith(b"\n"))
        head_ok = seg.decode("utf-8").startswith(new_head)
        ck("%s 段首行符合预期前缀 %r" % (seg_name, new_head), head_ok)
        # 前置守卫：目标里不得已经含有本轮的段（防重复追加，R72 事故教训）
        ck("%s 目标尚未含本轮段（防重复追加）" % os.path.basename(tgt),
           new_head.encode("utf-8") not in cur)
        bname = "R83.before_%s_%s.bak" % (os.path.basename(tgt).replace(".", "_"), stamp)
        ck("%s 备份名未被占用（wx 可独占）" % bname, not os.path.exists(os.path.join(BASE, bname)))
        plan.append((seg_name, tgt, seg, cur, old_len, old_sha16, old_cr, new_head, bname))

    if fails:
        print("\n!! 阶段一有 %d 项 FAIL ⇒ 中止，未写任何文件" % len(fails))
        return 3

    # ---- 阶段二：独占备份 + 一次性写入 + 回读校验 ----
    print("\n[阶段二] 备份 → 写入 → 回读")
    for seg_name, tgt, seg, cur, old_len, old_sha16, old_cr, new_head, bname in plan:
        bpath = os.path.join(BASE, bname)
        fd = os.open(bpath, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
        try:
            os.write(fd, cur)
        finally:
            os.close(fd)
        ck("备份 %s 与旧件逐字节相同" % bname, open(bpath, "rb").read() == cur)

        new = cur + seg
        with open(tgt, "wb") as f:
            f.write(new)
        rb = open(tgt, "rb").read()
        ck("%s 回读 = 旧件 + 段（纯追加）" % os.path.basename(tgt), rb == new)
        ck("%s 回读以旧件为逐字节前缀" % os.path.basename(tgt), rb.startswith(cur))
        ck("%s 新 CR 仍 == %d" % (os.path.basename(tgt), old_cr), rb.count(b"\r") == old_cr,
           rb.count(b"\r"))
        ck("%s 新字节数 == %d" % (os.path.basename(tgt), len(new)), len(rb) == len(new), len(rb))
        ck("%s 新增段首行存在" % os.path.basename(tgt),
           new_head in rb[len(cur):].decode("utf-8"))
        added = rb[len(cur):]
        ck("%s 新增段 C0（非 tab/LF/CR）= 0" % os.path.basename(tgt), c0_count(added) == 0,
           c0_count(added))

    # ---- 阶段三：看板行数上限 ----
    board = open(os.path.join(R14, "STATUS_BOARD.md"), "rb").read()
    lines = board.count(b"\n")
    ck("看板总行数 %d <= 300" % lines, lines <= 300, lines)

    print("\n=== 落盘 %s，FAIL %d ===" % ("成功" if not fails else "有失败", len(fails)))
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
