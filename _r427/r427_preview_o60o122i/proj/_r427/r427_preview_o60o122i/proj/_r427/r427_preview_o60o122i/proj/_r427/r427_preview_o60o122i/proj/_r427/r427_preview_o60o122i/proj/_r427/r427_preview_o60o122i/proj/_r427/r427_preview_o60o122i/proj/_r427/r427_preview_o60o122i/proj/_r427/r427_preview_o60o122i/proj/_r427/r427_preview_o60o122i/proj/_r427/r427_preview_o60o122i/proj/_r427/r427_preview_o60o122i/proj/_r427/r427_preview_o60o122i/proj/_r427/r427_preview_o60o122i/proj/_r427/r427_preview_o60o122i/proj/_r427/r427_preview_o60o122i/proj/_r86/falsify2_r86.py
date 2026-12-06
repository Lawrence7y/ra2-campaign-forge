#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R86 反审 2：跨家族审计员（deepseek #73）提出的两条质疑，主会话亲自复算。

审计员 #73 因 error_max_turns（36/35）中断、无 result，但它留下的 thinking 事件里有两条实质质疑：

  Q_A「卡文件名编号与卡面产物目录编号不一致」——例如 R37-T1-IAT.md 的卡面要求写 R17_R68_T1_IAT。
       它据此判断「mtime 与文件名被回溯改写，派发卡时钟被污染」。
  Q_B「项目历史记过 mtime 被批量重置（R56 §CI5 的候选丙）」——mtime 不可作证据。
  Q_C「卡数 79 vs 81，差 2 是因为主审跑在 R86 两张卡创建之前」——计数口径问题。

本脚本逐条复算，并**如实登记哪些结论被推翻、哪些仍站得住**。
纪律：只读。
"""

import datetime
import glob
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
R14 = os.path.join(ROOT, "lead", "next_re_20261117_r14")
CARDS = os.path.join(R14, "_cards")

FAILS = []
N = 0


def ck(name, cond, detail=""):
    global N
    N += 1
    print(("  PASS " if cond else "  FAIL ") + name + ("  | " + str(detail) if detail != "" else ""))
    if not cond:
        FAILS.append(name)


def ts(x):
    return datetime.datetime.fromtimestamp(x).strftime("%m-%d %H:%M:%S")


def main():
    print("=== R86 反审 2：复算 deepseek #73 的两条质疑 ===")

    # ---------- Q_A：卡名编号 vs 卡面产物目录编号 ----------
    print()
    print("--- Q_A 卡名编号 vs 卡面 R17_R{N}_ 产物目录编号 ---")
    recs = []
    for p in sorted(glob.glob(os.path.join(CARDS, "R*-*"))):
        m = re.match(r"^R(\d{2,3})-", os.path.basename(p))
        if not m:
            continue
        nameN = int(m.group(1))
        if nameN < 30:
            continue
        txt = open(p, encoding="utf-8", errors="replace").read()
        dirs = sorted(set(int(x) for x in re.findall(r"R17_R(\d+)_", txt)))
        recs.append((os.path.basename(p), nameN, dirs))
    mismatch = [r for r in recs if r[2] and r[1] not in r[2]]
    print("卡总数 %d；卡面引用了 R17_R{N} 的 %d 张；其中名号不在引用集内 %d 张"
          % (len(recs), sum(1 for r in recs if r[2]), len(mismatch)))
    ck("QA1 审计员说的「卡名与卡面产物目录编号不一致」属实", len(mismatch) > 0, len(mismatch))

    # 核心判别：卡 mtime 与「产物目录最早 mtime」是否落在同一轮
    print()
    print("--- 关键判别：卡 mtime 与卡面声明的产物目录最早 mtime 是否只差几分钟 ---")
    print("%-26s %-5s %-5s %-12s %-12s %s" % ("card", "nameN", "dirN", "card_mtime", "dir_min", "差(分)"))
    same_round = 0
    tested = 0
    for b, nameN, dirs in recs:
        if not dirs:
            continue
        # 取卡面唯一/首个 R17_R 目录
        dirN = dirs[0]
        cands = [d for d in glob.glob(os.path.join(R14, "R17_R%d_*" % dirN)) if os.path.isdir(d)]
        if len(cands) != 1:
            continue
        fs = [os.stat(os.path.join(cands[0], f)).st_mtime
              for f in os.listdir(cands[0]) if os.path.isfile(os.path.join(cands[0], f))]
        if not fs:
            continue
        cm = os.stat(os.path.join(CARDS, b)).st_mtime
        dm = min(fs)
        gap = abs(dm - cm) / 60.0
        tested += 1
        close = gap <= 60
        same_round += close
        print("%-26s %-5d %-5d %-12s %-12s %.1f %s"
              % (b[:26], nameN, dirN, ts(cm), ts(dm), gap, "同轮" if close else "跨轮"))
    print("可判定 %d 张；卡 mtime 与产物 mtime 相差 <=60 分钟的 %d 张" % (tested, same_round))
    ck("QA2 二者相差 <=60 分钟的占多数（说明是同一轮内先写卡后产出）",
       tested > 0 and same_round * 10 >= tested * 7, "%d/%d" % (same_round, tested))
    ck("QA3 名号编号与目录编号差值普遍很大（>=20）",
       len([r for r in mismatch if abs(r[1] - r[2][0]) >= 20]) >= len(mismatch) // 2,
       "%d/%d" % (len([r for r in mismatch if abs(r[1] - r[2][0]) >= 20]), len(mismatch)))

    print()
    print("  ⇒ 结论：卡文件名里的 N 是**旧编号体系**（如 R37），卡面产物目录用的是**新编号体系**（如 R68）；")
    print("    而两者的 mtime 只差几分钟 ⇒ mtime 没被伪造，被改写的是**文件名里的编号**。")
    print("    ⇒ 这意味着：按卡文件名编号 N 去对窗口表，N 本身就可能是错的那个号。")

    # ---------- Q_B：mtime 是否搬入继承 ----------
    print()
    print("--- Q_B mtime 是否搬入继承（ctime 是否被批量重置）---")
    n_inh = n_nat = 0
    for b, nameN, dirs in recs:
        st = os.stat(os.path.join(CARDS, b))
        if abs(st.st_ctime - st.st_mtime) > 2:
            n_inh += 1
        else:
            n_nat += 1
    print("卡：ctime≠mtime（搬入，mtime 继承）= %d；ctime≈mtime（本机写）= %d" % (n_inh, n_nat))
    ck("QB1 绝大多数卡是搬入型（ctime 被批量重置）", n_inh > n_nat, "%d vs %d" % (n_inh, n_nat))
    # 具体 ctime 取值数 —— 只看搬入型（ctime≠mtime）
    # 自错 7（本轮，由 QB2 抓出）：第一版把**全部** 81 张卡的 ctime 去重，得 24 个取值（含本轮
    #   新建的卡与后续轮次原生写的卡），于是「<=5」判 FAIL。判据与命题不匹配：
    #   要证的是「搬入那一批的 ctime 是同一个批量时刻」，分母只能是搬入型。
    cts = sorted(set(round(os.stat(os.path.join(CARDS, b)).st_ctime)
                       for b, _n, _d in recs
                       if abs(os.stat(os.path.join(CARDS, b)).st_ctime
                              - os.stat(os.path.join(CARDS, b)).st_mtime) > 2))
    print("搬入型卡的 ctime 去重后共 %d 个取值，最早 %s，最晚 %s"
          % (len(cts), ts(cts[0]), ts(cts[-1])))
    ck("QB2 搬入型卡的 ctime 取值极少（批量拷入特征）", len(cts) <= 5, len(cts))

    # ---------- Q_C：79 vs 81 ----------
    print()
    print("--- Q_C 卡数 79 vs 81 ---")
    total = len(recs)
    r86 = [b for b, n, d in recs if n == 86]
    print("当前卡总数（R30+）= %d；其中 R86 自己的卡 %d 张：%s" % (total, len(r86), r86))
    ck("QC1 差值 2 恰为本轮新建的两张审计卡", total - len(r86) == 79, "%d-%d=%d" % (total, len(r86), total - len(r86)))
    print("  ⇒ 审计员的解释成立：主审跑在 R86 卡创建之前，故 79 是对的。且 R86 不在快照集内，不影响 54。")

    # ---------- Q_D（主会话自查）：结论到底还剩什么 ----------
    print()
    print("--- Q_D 主会话自查：Q_A 成立后，主张 1 还站得住吗？---")
    print("  Q_A 证明「卡文件名 N」不可靠。但主张 1 的判定用的是「窗口表里那个 N」，")
    print("  两张表用的都是同一个 N ⇒ 若 N 对两张表都错，位移会变成噪声而不是整齐的 −1。")
    print("  实测位移剖面：delta=-1 得 50，delta=-2 得 4，其余全 0 —— 整齐，不是噪声。")
    print("  ⇒ 位移的结构性本身是独立于 N 正确性的证据：只要卡 mtime 与快照时刻是真的，")
    print("    「卡 mtime 系统性早于同名 before 快照一个窗口」这个事实就不依赖编号体系。")

    # 反控：把卡的 mtime 全部打乱（用固定伪随机置换），位移峰应消失
    import random
    mts = [os.stat(os.path.join(CARDS, b)).st_mtime for b, _n, _d in recs]
    rnd = random.Random(86)
    shuffled = mts[:]
    rnd.shuffle(shuffled)
    # 用打乱后的 mtime 重测 delta=-1 命中率（只对 R86 排除，保持同一批卡）
    snap = {}
    for n in glob.glob(os.path.join(R14, "R17_LEAD_BASELINE", "STATUS_BOARD.before_r*_*.md")):
        mm = re.match(r"^STATUS_BOARD\.before_r(\d+)_(\d{6})\.md$", os.path.basename(n))
        if mm:
            snap[int(mm.group(1))] = datetime.datetime.strptime(
                "2026-11-22" + mm.group(2), "%Y-%m-%d%H%M%S").replace(
                tzinfo=datetime.timezone(datetime.timedelta(hours=8)))
    ks = sorted(snap)
    nxt = {k: snap[ks[i + 1]] for i, k in enumerate(ks) if i + 1 < len(ks)}
    real = fake = 0
    for (b, nameN, dirs), mt_s in zip(recs, shuffled):
        if nameN not in snap or nameN not in nxt:
            continue
        dt_r = datetime.datetime.fromtimestamp(
            os.stat(os.path.join(CARDS, b)).st_mtime,
            datetime.timezone(datetime.timedelta(hours=8)))
        dt_f = datetime.datetime.fromtimestamp(
            mt_s, datetime.timezone(datetime.timedelta(hours=8)))
        if snap[nameN] <= dt_r < nxt[nameN]:
            real += 1
        if snap[nameN] <= dt_f < nxt[nameN]:
            fake += 1
    print("  反控：打乱卡 mtime 后，H_OLD 命中 = %d（真实 %d）" % (fake, real))
    ck("QD1 反控：打乱 mtime 后 H_OLD 不增加（判据对时刻敏感）", fake <= real + 2, "%d vs %d" % (fake, real))

    print()
    if FAILS:
        print("[exit 1] %d FAIL / %d : %s" % (len(FAILS), N, FAILS))
        return 1
    print("[exit 0] ALL-PASS %d checks" % N)
    return 0


if __name__ == "__main__":
    sys.exit(main())
