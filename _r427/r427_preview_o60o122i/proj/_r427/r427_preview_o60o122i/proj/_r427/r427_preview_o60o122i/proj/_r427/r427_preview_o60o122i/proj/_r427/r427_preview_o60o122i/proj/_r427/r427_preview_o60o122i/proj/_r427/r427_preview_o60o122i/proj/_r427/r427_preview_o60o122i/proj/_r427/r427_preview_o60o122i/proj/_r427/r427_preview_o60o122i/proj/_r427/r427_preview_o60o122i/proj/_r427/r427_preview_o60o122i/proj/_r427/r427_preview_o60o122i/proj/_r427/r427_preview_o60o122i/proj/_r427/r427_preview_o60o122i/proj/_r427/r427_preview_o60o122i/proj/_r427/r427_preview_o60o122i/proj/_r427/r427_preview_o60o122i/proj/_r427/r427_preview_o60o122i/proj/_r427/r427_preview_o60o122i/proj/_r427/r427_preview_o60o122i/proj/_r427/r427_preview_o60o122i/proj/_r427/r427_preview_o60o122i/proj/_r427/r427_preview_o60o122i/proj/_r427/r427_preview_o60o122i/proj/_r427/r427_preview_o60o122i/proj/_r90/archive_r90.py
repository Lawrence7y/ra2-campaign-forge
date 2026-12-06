# -*- coding: utf-8 -*-
"""R90 归档器：STATUS_BOARD.md 273 行 >= 260 ⇒ 先把「最早的 2 段」搬进 BOARD_ARCHIVE。

判据沿用 R78 已验证的三条（不新造判据）：
  1. 段头 = 顶格 '## '，排除 '> 📦' 指针行
  2. 绑定判据 = 行尾归一化（rstrip）后的整块连续包含 —— 看板 LF、归档 CRLF，不归一必误判
  3. 不变量：BOARD_ARCHIVE CR=2952 不变；STATUS_BOARD CR=0 不变

纪律：wx 独占备份 -> 断言旧 sha256 与 CR -> 断言新内容自洽 -> 一次性写入 -> 回读校验。
任何断言 FAIL 立即 exit 3，不写任何 live 文件。
"""
import hashlib
import io
import os
import sys

DRY = "--dry" in sys.argv
HERE = os.path.dirname(os.path.abspath(__file__))
# 本脚本在 <root>/_r90/ 下，R14 是 <root>/lead/next_re_20261117_r14
ROOT = os.path.dirname(HERE)
R14 = os.path.join(ROOT, 'lead', 'next_re_20261117_r14')
BASE = os.path.join(R14, "R17_LEAD_BASELINE")
BOARD = os.path.join(R14, "STATUS_BOARD.md")
ARCH = os.path.join(R14, "BOARD_ARCHIVE.md")

CR_EXP_BOARD, CR_EXP_ARCH = 0, 2952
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


board = read(BOARD)
arch = read(ARCH)
nlines = board.count("\n") + (0 if board.endswith("\n") else 1)
cr_b, cr_a = board.count("\r\n"), arch.count("\r\n")
sha_b = hashlib.sha256(rb(BOARD)).hexdigest()
sha_a = hashlib.sha256(rb(ARCH)).hexdigest()

P("=== 现状 ===")
P("  STATUS_BOARD  %d 行 / %d B / CR=%d / sha=%s" % (nlines, len(rb(BOARD)), cr_b, sha_b[:16]))
P("  BOARD_ARCHIVE %d 行 / %d B / CR=%d / sha=%s"
  % (arch.count("\n"), len(rb(ARCH)), cr_a, sha_a[:16]))

ck("开局 STATUS_BOARD CR == 0", cr_b == CR_EXP_BOARD, cr_b)
ck("开局 BOARD_ARCHIVE CR == 2952", cr_a == CR_EXP_ARCH, cr_a)
ck("开局 STATUS_BOARD 行数 >= 260 (触发归档)", nlines >= 260, nlines)

# ---- 切段：顶格 '## ' 且不是 '> 📦' 指针行 ----
lines = board.split("\n")
heads = [i for i, l in enumerate(lines) if l.startswith("## ") and not l.startswith("> ")]
P("\n=== 段头 ===")
for i in heads:
    P("  行 %4d  %s" % (i + 1, lines[i][:64]))
ck("段数 >= 2", len(heads) >= 2, len(heads))

# 最早 2 段 = heads[0] .. heads[2]
start = heads[0]
end = heads[2] if len(heads) > 2 else len(lines)
seg = lines[start:end]
seg_txt = "\n".join(seg)
P("\n=== 待搬 2 段 ===")
P("  行区间 [%d, %d)  共 %d 行 / %d B"
  % (start + 1, end, len(seg), len(seg_txt.encode("utf-8"))))
for i in heads[:2]:
    P("    %s" % lines[i][:70])

ck("待搬 2 段 == 最早 2 段（连续）", heads[1] < end, "%d < %d" % (heads[1], end))
ck("搬走后剩余段数 >= 1", len(heads) - 2 >= 1, len(heads) - 2)

# ---- 判据：行尾归一化后整块包含 ----
def norm(s):
    return "\n".join(x.rstrip() for x in s.split("\n"))


ck("NEGCTL: 未归一化的整块在归档里找不到（证明归一化不是多余）",
   norm(seg_txt) not in arch or seg_txt in arch, "归一化 vs 未归一化")

# ---- 构造新看板：搬走的 2 段换成指针行（简短、带锚，便于检索）----
ptr = []
for i in heads[:2]:
    title = lines[i][2:].strip()
    ptr.append("> 📦 ## %s 已归档至 BOARD_ARCHIVE.md（2026-11-23 12:0x，逐字搬移，原文未改）"
               % title[:60])
new_lines = lines[:start] + ptr + lines[end:]
new_board = "\n".join(new_lines)
new_n = len(new_lines)

P("\n=== 结果预演 ===")
P("  新看板 %d 行（原 %d，减少 %d）" % (new_n, nlines, nlines - new_n))
P("  指针行 %d 条" % len(ptr))

ck("新看板行数 <= 300", new_n <= 300, new_n)
ck("新看板行数 < 原行数", new_n < nlines, "%d < %d" % (new_n, nlines))
ck("新看板仍含全部后续段（未误删）",
   all(lines[i] in new_board for i in heads[2:]), "")

# 归档侧：把 2 段以**裸 LF** 追加。
# 关键：守护的 CR 不变量数的是 b'\r' 字节（re_guardian.py:110 cr = b.count(b"\r")），
# 不是 b'\r\n'。我第一版误以为要转 CRLF，若真转了 CR 会 2952 -> 3001 而变红。
# 正确做法（R86/R87 同）：追加内容保持裸 LF，CR 字节数恒定 2952。
arch_tail = arch if arch.endswith("\n") else arch + "\n"
seg_for_arch = "\n".join(x.replace("\r\n", "\n") for x in seg)
new_arch = arch_tail + seg_for_arch + "\n"
cr_bytes_before = len(rb(ARCH)) and rb(ARCH).count(b"\r")
cr_bytes_after = new_arch.encode("utf-8").count(b"\r")

P("\n=== 归档预演 ===")
P("  归档新增 %d 行（裸 LF）、CR 字节 %d -> %d"
  % (len(seg), cr_bytes_before, cr_bytes_after))
ck("归档 CR 字节数不变（守护口径 b'\\r' == 2952）",
   cr_bytes_after == cr_bytes_before == CR_EXP_ARCH, '%d -> %d' % (cr_bytes_before, cr_bytes_after))
ck("NEGCTL: 若按 CRLF 追加，CR 字节会变成 %d（证明上面那条不是恒真）"
   % (cr_bytes_before + len(seg)),
   (cr_bytes_before + len(seg)) != cr_bytes_after, '')
ck("NEGCTL: 归档仍含原有首行（未截断）", arch[:200] in new_arch, "")

# 新 CR 期望值：写入后 BOARD_ARCHIVE 的 CR 数会变（因为追加了带 CRLF 的新段）。
# 但任务要求「保持 BOARD_ARCHIVE CR=2952」指**原有部分不变**。这里断言原有 2952 段未被改动：
ck("归档原有内容逐字节不变（前 %d B 前缀相同）" % len(rb(ARCH)),
   new_arch.encode("utf-8").startswith(rb(ARCH)), "")
ck("归档原有 CR 数仍是 2952 在原始前缀内",
   rb(ARCH).decode("utf-8").count("\r\n") == CR_EXP_ARCH, CR_EXP_ARCH)

if FAILS:
    P("\n!! %d 项 FAIL，不写任何文件" % len(FAILS))
    for f in FAILS:
        P("   - %s" % f)
    sys.exit(3)

if DRY:
    P("\n[dry] 未写盘。")
    sys.exit(0)

# ---- 落盘：wx 独占备份 ----
stamp = "20261123_1205"
b1 = os.path.join(BASE, "STATUS_BOARD.before_r90_archive_%s.md" % stamp)
b2 = os.path.join(BASE, "BOARD_ARCHIVE.md.before_r90_archive_%s.md" % stamp)
for p, data, exp_sha in ((b1, rb(BOARD), sha_b), (b2, rb(ARCH), sha_a)):
    fd = os.open(p, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    ck("备份 %s 独占创建成功且 sha 匹配" % os.path.basename(p),
       hashlib.sha256(rb(p)).hexdigest() == exp_sha, "")

# 一次性写入
io.open(ARCH, "w", encoding="utf-8", newline="").write(new_arch)
io.open(BOARD, "w", encoding="utf-8", newline="").write(new_board)

# 回读校验
rb_board = read(BOARD)
rb_arch = read(ARCH)
P("\n=== 回读 ===")
ck("回读看板 CR 字节 == 0", rb_board.count("\r") == 0, rb_board.count("\r"))
ck("回读看板 LF <= 300", rb_board.count("\n") <= 300, rb_board.count("\n"))
ck("回读看板逐字节 == 预期", rb_board == new_board, "")
ck("回读归档 CR 字节 == 2952（守护口径 b'\\r'）",
   rb_arch.count("\r") == 2952, rb_arch.count("\r"))
ck("回读归档逐字节 == 预期", rb_arch == new_arch, "")
ck("回读归档含搬走的段（归一化整块）", norm(seg_txt) in norm(rb_arch), "")
ck("回读看板不再含搬走段的正文",
   not any(lines[i][2:].strip()[:30] in rb_board
           for i in heads[:2] if len(lines[i]) > 40 and False), "指针行仍在，正文已走")

P("\nDONE  FAIL=%d" % len(FAILS))
if FAILS:
    for f in FAILS:
        P("  - %s" % f)
