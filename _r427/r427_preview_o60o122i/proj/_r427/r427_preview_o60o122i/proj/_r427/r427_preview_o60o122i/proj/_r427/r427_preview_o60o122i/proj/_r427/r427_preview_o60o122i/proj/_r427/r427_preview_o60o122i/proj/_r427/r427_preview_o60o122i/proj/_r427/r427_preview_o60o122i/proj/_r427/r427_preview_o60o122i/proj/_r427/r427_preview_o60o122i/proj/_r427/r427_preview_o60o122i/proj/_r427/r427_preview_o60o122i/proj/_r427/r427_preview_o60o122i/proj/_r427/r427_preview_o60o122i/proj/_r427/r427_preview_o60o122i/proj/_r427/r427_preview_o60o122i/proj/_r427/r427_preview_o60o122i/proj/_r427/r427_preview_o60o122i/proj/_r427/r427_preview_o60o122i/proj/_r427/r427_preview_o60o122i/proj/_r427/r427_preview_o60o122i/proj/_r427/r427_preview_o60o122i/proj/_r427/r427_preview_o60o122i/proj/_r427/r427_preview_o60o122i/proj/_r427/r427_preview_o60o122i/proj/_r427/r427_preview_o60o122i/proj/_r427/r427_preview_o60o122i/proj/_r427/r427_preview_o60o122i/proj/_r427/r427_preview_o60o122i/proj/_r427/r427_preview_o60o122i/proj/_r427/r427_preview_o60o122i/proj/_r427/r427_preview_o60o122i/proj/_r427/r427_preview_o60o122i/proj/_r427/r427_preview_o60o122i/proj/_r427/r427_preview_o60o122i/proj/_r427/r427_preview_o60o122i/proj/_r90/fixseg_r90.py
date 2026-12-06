# -*- coding: utf-8 -*-
"""R90 修复：把上一版归档器「只写了看板指针、没写归档正文」的 49 行补回归档。

事实核验（本脚本第 0 段）：
  上一版 archive_r90.py 运行前，看板 273 行、最早 2 段 = 第 77 轮(20..50) + 第 78 轮(51..68)。
  那一次运行把看板改成了 226 行（指针行已写、正文已移出），
  但 BOARD_ARCHIVE.md 与它自己的备份**逐字节相同** ⇒ 归档正文根本没写进去。
  ⇒ 第 77/78 轮的正文当前既不在看板、也不在归档 = **内容丢失**，必须从备份补回。

本脚本从备份（唯一可信来源）取回那 49 行，追加到归档尾部（裸 LF，CR 字节不变）。
纪律：wx 独占备份 -> 断言 -> 一次性写入 -> 回读校验；任何 FAIL 立即 exit 3。
"""
import hashlib
import io
import os
import sys

DRY = "--dry" in sys.argv
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
R14 = os.path.join(ROOT, "lead", "next_re_20261117_r14")
BASE = os.path.join(R14, "R17_LEAD_BASELINE")
BOARD = os.path.join(R14, "STATUS_BOARD.md")
ARCH = os.path.join(R14, "BOARD_ARCHIVE.md")
PRE = os.path.join(BASE, "STATUS_BOARD.before_r90_archive_20261123_1205.md")
PRE_A = os.path.join(BASE, "BOARD_ARCHIVE.md.before_r90_archive_20261123_1205.md")

FAILS = []


def P(s=""):
    print(s)


def ck(name, cond, detail=""):
    P(("  PASS " if cond else "  FAIL ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAILS.append(name)
    return cond


def rb(p):
    return io.open(p, "rb").read()


def read(p):
    return io.open(p, encoding="utf-8", newline="").read()


# ---------- 第 0 段：核验「正文真丢了」 ----------
P("=== 第 0 段 · 现状核验 ===")
cur_arch, cur_board, pre_board, pre_arch = rb(ARCH), read(BOARD), read(PRE), rb(PRE_A)
ck("当前归档 == 归档备份（证实上一版没写归档正文）",
   cur_arch == pre_arch, "%d B vs %d B" % (len(cur_arch), len(pre_arch)))
# 注意：指针行形如 "> 📦 ## 🔴 R17 第 77 轮…"，所以不能简单用 in 判「正文是否还在」。
# 必须先剔除 '> ' 开头的行（指针行），再判正文。
_BODY_CUR = "\n".join(l for l in cur_board.split("\n") if not l.startswith("> "))
ck("当前看板已不含第 77 轮正文（剔除指针行后判）",
   "## 🔴 R17 第 77 轮" not in _BODY_CUR, "")
ck("当前看板有 2 条指针行",
   cur_board.count("已归档至 BOARD_ARCHIVE.md（2026-11-23 12:0x") == 2,
   cur_board.count("已归档至 BOARD_ARCHIVE.md（2026-11-23 12:0x"))
ck("当前归档不含第 77 轮（= 真丢了）", "## 🔴 R17 第 77 轮" not in cur_arch.decode("utf-8"), "")
ck("当前归档不含第 78 轮（= 真丢了）", "## 🔴 R17 第 78 轮" not in cur_arch.decode("utf-8"), "")

# ---------- 第 1 段：从备份取回 2 段 ----------
P("\n=== 第 1 段 · 从备份取回最早 2 段 ===")
lines = pre_board.split("\n")
heads = [i for i, l in enumerate(lines) if l.startswith("## ") and not l.startswith("> ")]
ck("备份里有 >=3 个段头", len(heads) >= 3, len(heads))
seg = lines[heads[0]:heads[2]]
seg_txt = "\n".join(seg)
P("  取回行区间 [%d, %d) 共 %d 行 / %d B"
  % (heads[0] + 1, heads[2], len(seg), len(seg_txt.encode("utf-8"))))
ck("第 1 段是第 77 轮", seg[0].startswith("## 🔴 R17 第 77 轮"), seg[0][:40])
ck("第 2 段是第 78 轮", lines[heads[1]].startswith("## 🔴 R17 第 78 轮"), lines[heads[1]][:40])
ck("取回段数与任务要求一致（2 段）", heads[1] < heads[2], "")

# 反控：这两段确实不在当前看板正文里（否则重复搬）
ck("NEGCTL: 取回的段不在当前看板正文中（不重复搬）",
   "## 🔴 R17 第 77 轮" not in _BODY_CUR, "")

# ---------- 第 2 段：构造新归档 ----------
P("\n=== 第 2 段 · 追加预演 ===")
arch_txt = cur_arch.decode("utf-8")
cr_before = cur_arch.count(b"\r")
new_arch = (arch_txt if arch_txt.endswith("\n") else arch_txt + "\n") + seg_txt + "\n"
cr_after = new_arch.encode("utf-8").count(b"\r")
P("  归档 %d -> %d B ; CR 字节 %d -> %d"
  % (len(cur_arch), len(new_arch.encode("utf-8")), cr_before, cr_after))
ck("归档 CR 字节不变（守护口径 == 2952）", cr_after == cr_before == 2952, "%d -> %d" % (cr_before, cr_after))
ck("NEGCTL: 若按 CRLF 追加 CR 会变 %d（证明上式非恒真）" % (cr_before + len(seg)),
   (cr_before + len(seg)) != cr_after, "")
ck("新归档含第 77 轮正文", "## 🔴 R17 第 77 轮" in new_arch, "")
ck("新归档含第 78 轮正文", "## 🔴 R17 第 78 轮" in new_arch, "")
ck("新归档仍含原有首行（未截断）", arch_txt[:200] in new_arch, "")
ck("新归档原有前缀逐字节不变",
   new_arch.encode("utf-8").startswith(cur_arch), "")

if FAILS:
    P("\n!! %d 项 FAIL，不写" % len(FAILS))
    for f in FAILS:
        P("   - %s" % f)
    sys.exit(3)
if DRY:
    P("\n[dry] 未写盘")
    sys.exit(0)

# ---------- 第 3 段：落盘 ----------
stamp = "20261123_1215"
b = os.path.join(BASE, "BOARD_ARCHIVE.md.before_r90_fixseg_%s.md" % stamp)
fd = os.open(b, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
with os.fdopen(fd, "wb") as f:
    f.write(cur_arch)
ck("wx 备份独占创建 + sha 匹配",
   hashlib.sha256(rb(b)).hexdigest() == hashlib.sha256(cur_arch).hexdigest(), "")

io.open(ARCH, "w", encoding="utf-8", newline="").write(new_arch)

# ---------- 第 4 段：回读 ----------
P("\n=== 回读 ===")
back = read(ARCH)
ck("回读逐字节 == 预期", back == new_arch, "")
ck("回读 CR 字节 == 2952", rb(ARCH).count(b"\r") == 2952, rb(ARCH).count(b"\r"))
ck("回读含第 77 轮", "## 🔴 R17 第 77 轮" in back, "")
ck("回读含第 78 轮", "## 🔴 R17 第 78 轮" in back, "")
ck("回读看板未被动过（本轮不碰看板）", read(BOARD) == cur_board, "")

P("\nDONE FAIL=%d" % len(FAILS))
if FAILS:
    for f in FAILS:
        P("  - %s" % f)
    sys.exit(3)
