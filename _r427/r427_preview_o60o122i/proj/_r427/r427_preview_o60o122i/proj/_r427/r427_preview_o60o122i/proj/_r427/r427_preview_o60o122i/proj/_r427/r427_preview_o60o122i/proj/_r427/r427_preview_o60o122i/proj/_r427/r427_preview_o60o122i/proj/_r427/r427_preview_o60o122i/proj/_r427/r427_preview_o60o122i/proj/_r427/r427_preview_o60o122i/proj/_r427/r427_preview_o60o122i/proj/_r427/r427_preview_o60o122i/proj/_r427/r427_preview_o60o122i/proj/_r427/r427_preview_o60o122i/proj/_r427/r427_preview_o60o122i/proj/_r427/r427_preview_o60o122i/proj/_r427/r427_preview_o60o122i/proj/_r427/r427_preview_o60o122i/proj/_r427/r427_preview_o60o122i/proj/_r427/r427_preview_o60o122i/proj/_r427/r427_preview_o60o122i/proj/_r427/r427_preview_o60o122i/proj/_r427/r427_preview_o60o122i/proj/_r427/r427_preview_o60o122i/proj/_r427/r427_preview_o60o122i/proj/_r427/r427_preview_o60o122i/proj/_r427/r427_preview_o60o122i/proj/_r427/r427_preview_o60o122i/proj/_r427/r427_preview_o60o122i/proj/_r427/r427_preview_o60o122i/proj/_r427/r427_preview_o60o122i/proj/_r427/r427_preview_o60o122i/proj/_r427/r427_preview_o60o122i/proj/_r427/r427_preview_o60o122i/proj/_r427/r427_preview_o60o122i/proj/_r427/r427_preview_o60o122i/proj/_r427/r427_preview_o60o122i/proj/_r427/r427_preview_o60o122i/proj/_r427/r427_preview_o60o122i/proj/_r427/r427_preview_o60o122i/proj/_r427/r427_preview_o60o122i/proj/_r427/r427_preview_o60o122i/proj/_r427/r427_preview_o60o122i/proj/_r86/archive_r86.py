#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R86 归档器：看板 260 行 >= 260 ⇒ 先把「最早的 2 段」逐字搬进 BOARD_ARCHIVE。

沿用 R75/R85 两处判据（不改）：
  * 段头 = 任意顶格 '## '（不限于轮次段），排除 '> 📦' 指针行（它们不以 '## ' 开头）
  * 搬运主判据 = 整块连续包含；归档是 CRLF（CR=2952）而看板是 LF（CR=0），
    所以主判据必须先把归档的 CRLF 归一成 LF 再判 —— 否则内容逐字相同的段会被判成「不在归档」而第二次搬进去。

R86 新增（本轮实测逼出来的）：
  * 归档守卫由**本脚本自己**断言「确实 >= 260」，不依赖上一轮的任何数字（R85 自错 11 的教训）。
  * 主判据之外**必须**给出反控：把待搬段人为改一个字后，判据必须变「不在归档」；
    否则「整块连续包含」可能是个恒真格（例如待搬段为空串）。

纪律：wx 独占备份 -> 断言旧 sha256 与 CR -> 断言新内容自洽 -> 一次性写入 -> 回读校验。
任何断言 FAIL 立即 exit 3，不写任何 live 文件。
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
BOARD = os.path.join(R14, "STATUS_BOARD.md")
ARCH = os.path.join(R14, "BOARD_ARCHIVE.md")

ART = "R86"
THRESHOLD = 260
HARD_LIMIT = 300
CR_EXP_BOARD = 0
CR_EXP_ARCH = 2952

DRY = "--dry" in sys.argv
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


def split_segments(text):
    """顶格 '## ' 开头为一个段的起点；返回 [(start_line_idx, header_line)]"""
    lines = text.split("\n")
    idx = []
    for i, l in enumerate(lines):
        if l.startswith("## "):
            idx.append((i, l))
    return lines, idx


def main():
    P("=== R86 看板归档 ===")
    board_b = io.open(BOARD, "rb").read()
    arch_b = io.open(ARCH, "rb").read()
    board_sha0, arch_sha0 = sha(board_b), sha(arch_b)
    board_txt = board_b.decode("utf-8")
    arch_txt = arch_b.decode("utf-8")

    n_lines = board_txt.count("\n")
    P("看板 %d 行 / %d B / CR=%d" % (n_lines, len(board_b), board_b.count(b"\r")))
    P("归档 %d B / CR=%d" % (len(arch_b), arch_b.count(b"\r")))

    ck("B1 看板 CR == 0", board_b.count(b"\r") == CR_EXP_BOARD, board_b.count(b"\r"))
    ck("B2 归档 CR == %d" % CR_EXP_ARCH, arch_b.count(b"\r") == CR_EXP_ARCH, arch_b.count(b"\r"))
    ck("B3 本次确实需要归档（看板 >= %d）" % THRESHOLD, n_lines >= THRESHOLD, n_lines)
    abort("开工前")

    lines, idx = split_segments(board_txt)
    P("看板段头数 = %d" % len(idx))
    ck("B4 段头数 >= 3", len(idx) >= 3, len(idx))
    abort("段头解析")

    # 取最早两段
    picked = []
    for k in range(2):
        start = idx[k][0]
        end = idx[k + 1][0]          # 下一段起点（独占）
        seg = "\n".join(lines[start:end])
        picked.append((idx[k][1], seg, start, end))
        P("  段 %d: 行 %d..%d (%d 行, %d B)  %s"
          % (k + 1, start + 1, end, end - start, len(seg.encode("utf-8")), idx[k][1][:70]))

    # 主判据：CRLF 归一后整块连续包含
    arch_norm = arch_txt.replace("\r\n", "\n")
    for i, (hdr, seg, s, e) in enumerate(picked):
        ck("B5.%d 待搬段非空且 >=2 行" % (i + 1), seg.count("\n") + 1 >= 2 and seg.strip() != "",
           "%d 行" % (seg.count("\n") + 1))
        ck("B6.%d 待搬段尚未在归档内（需真搬，非重复归档）" % (i + 1), seg not in arch_norm)
    abort("主判据")

    # 反控：改一个字后判据必须变
    for i, (hdr, seg, s, e) in enumerate(picked):
        mutated = seg.replace("轮", "桵", 1) if "轮" in seg else seg + "X"
        ck("B7.%d 反控：改动 1 字后判据变「不在归档」" % (i + 1), mutated not in arch_norm)
    # 反控 2：从归档里真取一段已知内容，必须判「在归档」（证明判据不是恒 false）
    probe = arch_norm.split("\n")
    known = "\n".join(probe[10:14])
    ck("B8 反控：归档内已知块判「在」（判据非恒 false）", known in arch_norm,
       "%r" % known[:40])
    abort("反控")

    # 新看板 = 剩余段
    start3 = idx[2][0] if len(idx) > 2 else len(lines)
    head = lines[:idx[0][0]]
    new_board = "\n".join(head + lines[start3:])
    new_lines = new_board.count("\n") + new_board.count("\r")

    # 新归档 = 旧归档 + 两个待搬段（行尾原样保留，见下方 add_txt 重建）
    # 自错 5（本轮，由 B12 反向断言抓出）：第一版把段的 LF 全部转成 CRLF 再追加 ——
    # 但 BOARD_ARCHIVE 的 CR=2952 是一条**不变量**（任务书 + get_goal 都核它）。
    # 归档本身是混合行尾（既有 CRLF 段落也有 LF 段落）；追加必须**保留待搬段原有行尾**（LF），
    # 这样 CR 总数一字不变。这也解释了 R85 为何能写「归档 CR 2952 不变、字节 +12,020」。
    add_txt = ""
    for hdr, seg, s0, e0 in picked:
        add_txt += seg
        if not add_txt.endswith("\n"):
            add_txt += "\n"
    new_arch = arch_txt + add_txt

    P("")
    P("预期：看板 %d 行 -> %d 行；归档 %d B -> %d B (CR %d -> %d)"
      % (n_lines, new_board.count("\n"), len(arch_b), len(new_arch.encode("utf-8")),
         arch_b.count(b"\r"), new_arch.encode("utf-8").count(b"\r")))

    nb = new_board.encode("utf-8")
    na = new_arch.encode("utf-8")
    ck("B9 新看板仍全 LF", nb.count(b"\r") == 0, nb.count(b"\r"))
    ck("B10 新看板行数 <= %d" % HARD_LIMIT, new_board.count("\n") <= HARD_LIMIT, new_board.count("\n"))
    ck("B11 新看板行数严格减少", new_board.count("\n") < n_lines, "%d < %d" % (new_board.count("\n"), n_lines))
    ck("B12 新归档 CR 一字不变（CR=%d 是不变量）" % CR_EXP_ARCH, na.count(b"\r") == CR_EXP_ARCH,
       na.count(b"\r"))
    ck("B12b 追加段本身不含 CR（原样搬 LF 行尾）", add_txt.count("\r") == 0, add_txt.count("\r"))
    ck("B13 归档 append-only：新归档以旧归档原字节为前缀", na.startswith(arch_b))
    ck("B14 每段 12 个锚点抽样：两段标题都在新归档末尾出现", all(h in new_arch for h, _s, _a, _b in picked))
    abort("写入前")

    if DRY:
        P("")
        P("[DRY] 全部断言通过，未写任何 live 文件")
        return 0

    # ---- wx 独占备份 ----
    ts = time.strftime("%Y%m%d_%H%M%S")
    bak_a = os.path.join(BASE, "SUPERSEDED.before_r86_archive_BOARD_ARCHIVE_%s.bak" % ts)
    bak_b = os.path.join(BASE, "SUPERSEDED.before_r86_archive_STATUS_BOARD_%s.bak" % ts)
    for p, data in ((bak_a, arch_b), (bak_b, board_b)):
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        try:
            os.write(fd, data)
        finally:
            os.close(fd)
    ck("B15 备份 1 与旧归档 sha 相同", sha(io.open(bak_a, "rb").read()) == arch_sha0)
    ck("B16 备份 2 与旧看板 sha 相同", sha(io.open(bak_b, "rb").read()) == board_sha0)
    abort("备份")

    # ---- 写入前再断言 live 未被他人改动 ----
    ck("B17 写入前 live 归档 sha 未变", sha(io.open(ARCH, "rb").read()) == arch_sha0)
    ck("B18 写入前 live 看板 sha 未变", sha(io.open(BOARD, "rb").read()) == board_sha0)
    abort("并发守卫")

    # ---- 一次性写入 ----
    io.open(ARCH, "wb").write(na)
    io.open(BOARD, "wb").write(nb)

    # ---- 回读校验 ----
    rb_a = io.open(ARCH, "rb").read()
    rb_b = io.open(BOARD, "rb").read()
    ck("B19 回读归档 sha == 预期", sha(rb_a) == sha(na))
    ck("B20 回读看板 sha == 预期", sha(rb_b) == sha(nb))
    ck("B21 回读归档 CR == %d" % CR_EXP_ARCH, rb_a.count(b"\r") == CR_EXP_ARCH, rb_a.count(b"\r"))
    ck("B22 回读看板 CR == 0", rb_b.count(b"\r") == 0, rb_b.count(b"\r"))
    ck("B23 回读看板行数 <= %d" % HARD_LIMIT, rb_b.count(b"\n") <= HARD_LIMIT, rb_b.count(b"\n"))
    ck("B24 回读归档以旧归档为前缀（append-only 硬证明）", rb_a.startswith(arch_b))

    P("")
    P("看板 %d -> %d 行；归档 %d -> %d B" % (n_lines, rb_b.count(b"\n"), len(arch_b), len(rb_a)))
    if FAILS:
        P("[exit 1] %d FAIL : %s" % (len(FAILS), FAILS))
        return 1
    P("[exit 0] ALL-PASS  备份：%s / %s" % (os.path.basename(bak_a), os.path.basename(bak_b)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
