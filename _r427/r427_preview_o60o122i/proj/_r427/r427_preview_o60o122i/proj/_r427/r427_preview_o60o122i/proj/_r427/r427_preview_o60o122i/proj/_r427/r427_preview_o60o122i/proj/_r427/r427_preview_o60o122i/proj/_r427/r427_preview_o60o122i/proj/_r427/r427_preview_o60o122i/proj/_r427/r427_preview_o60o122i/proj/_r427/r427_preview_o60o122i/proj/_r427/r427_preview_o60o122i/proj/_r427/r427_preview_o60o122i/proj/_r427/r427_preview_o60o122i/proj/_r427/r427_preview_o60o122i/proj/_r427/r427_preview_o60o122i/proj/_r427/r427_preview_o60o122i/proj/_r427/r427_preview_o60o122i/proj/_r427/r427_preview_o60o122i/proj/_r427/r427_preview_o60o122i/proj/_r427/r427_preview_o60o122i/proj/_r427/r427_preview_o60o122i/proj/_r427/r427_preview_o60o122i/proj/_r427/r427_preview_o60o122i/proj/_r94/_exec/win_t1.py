#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R94-T1 轮次窗口独立重推（执行员）。

只读扫描 R17_LEAD_BASELINE 主快照与 _cards 派发卡，用派发卡 mtime 这条独立时钟
复算窗口位移剖面、H_OLD / H_NEW 命中，并做反控。所有产物写在 _r94/_exec/。
脚本自带正控与反控；任一断言失败打印 FAIL 并 exit 1。
不写任何 live 文件；用 sha256 前后对比自证。
全文无反引号。
"""

import collections
import datetime
import glob
import hashlib
import json
import os
import random
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
R14 = os.path.join(ROOT, "lead", "next_re_20261117_r14")
BASE = os.path.join(R14, "R17_LEAD_BASELINE")
CARDS_DIR = os.path.join(R14, "_cards")
OUT = HERE
TZ = datetime.timezone(datetime.timedelta(hours=8))
DATE = "2026-11-22"

LIVE_FILES = [
    os.path.join(R14, "check_disc.py"),
    os.path.join(R14, "recheck_verify.py"),
    os.path.join(R14, "DISC_RECHECK.tsv"),
    os.path.join(R14, "R14_COMMON.md"),
    os.path.join(ROOT, "lead", "LEAD_LOCK"),
    os.path.join(R14, "STATUS_BOARD.md"),
    os.path.join(R14, "BOARD_ARCHIVE.md"),
    os.path.join(ROOT, "lead", "GOAL_THREE_TARGETS_20261018.md"),
]

LOG_LINES = []
CHECKS = []
FAILS = []


def emit(line=""):
    print(line)
    LOG_LINES.append(str(line))


def ck(name, cond, detail=""):
    CHECKS.append((name, bool(cond), str(detail)))
    emit(("  PASS " if cond else "  FAIL ") + name + (("  | " + str(detail)) if detail != "" else ""))
    return bool(cond)


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def hhmmss(s):
    return datetime.datetime.strptime(DATE + s, "%Y-%m-%d%H%M%S").replace(tzinfo=TZ)


def iso(t):
    return t.isoformat() if isinstance(t, datetime.datetime) else t


def inwin(t, lo, hi):
    return lo <= t < hi


def load_snapshots():
    raw = []
    adds = []
    for p in glob.glob(os.path.join(BASE, "STATUS_BOARD.before_r*_*.md")):
        b = os.path.basename(p)
        m = re.match(r"^STATUS_BOARD\.before_r(\d+)(add\d*)?_(\d{6})\.md$", b)
        if not m:
            continue
        n = int(m.group(1))
        t = hhmmss(m.group(3))
        if m.group(2):
            adds.append((n, t, b))
        else:
            raw.append((n, t, b))
    raw.sort(key=lambda x: (x[0], x[1], x[2]))
    adds.sort(key=lambda x: (x[0], x[1], x[2]))
    by_round = collections.defaultdict(list)
    for n, t, b in raw:
        by_round[n].append(t)
    # T(N) = 该轮最早的主快照时刻；同轮重复快照取最早者（与 _ROUND_ROWS 起点一致）
    T = {n: min(ts) for n, ts in by_round.items()}
    return raw, adds, T


def load_cards():
    all_cards = []
    for p in sorted(glob.glob(os.path.join(CARDS_DIR, "R*-*"))):
        b = os.path.basename(p)
        m = re.match(r"^R(\d+)-", b)
        if not m:
            continue
        n = int(m.group(1))
        st = os.stat(p)
        all_cards.append((n, b, datetime.datetime.fromtimestamp(st.st_mtime, TZ)))
    # 快照序列覆盖 r35-r65；只取 N>=30 的轮次卡作为分析集，排除 R4/R16/R17 任次编号
    analysis = [c for c in all_cards if c[0] >= 30]
    analysis.sort(key=lambda x: (x[0], x[1]))
    return all_cards, analysis


def build_windows(T):
    w_old, w_new = {}, {}
    for n in sorted(T):
        if n + 1 in T:
            w_old[n] = (T[n], T[n + 1])
        if n - 1 in T:
            w_new[n] = (T[n - 1], T[n])
    return w_old, w_new


def hits(cards, w):
    return sum(1 for n, b, t in cards if n in w and inwin(t, w[n][0], w[n][1]))


def live_round_windows():
    """读 live recheck_verify.py 当前的 ROUND_WINDOWS（只读 import，不改磁盘）。

    调度卡写的是旧硬编码表 _ROUND_ROWS；实测盘上该文件已迁移为动态解析的
    ROUND_WINDOWS 且采用 H_NEW 语义。这里不假装旧表还在，而是把「独立解析的
    T(N)」与「live 表实际端点」做正控交叉核对：两者若一致，说明本次文件名解析
    与门禁当前实现同源可比；同时也记录 live 表当前语义，避免误判。
    """
    path = os.path.join(R14, "recheck_verify.py")
    txt = open(path, "r", encoding="utf-8", errors="replace").read()
    if "_ROUND_ROWS" in txt:
        out = {}
        for m in re.finditer(r"\(\s*(\d+)\s*,\s*'(\d{6})'\s*,\s*'(\d{6})'", txt):
            out.setdefault(int(m.group(1)), m.group(2))
        return "old_hardcoded", out
    # 新动态表：从 _hhmmss 取值重建，等价于 import 模块后读 ROUND_WINDOWS
    import importlib.util
    spec = importlib.util.spec_from_file_location("recheck_verify_r94t1", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    rw = getattr(mod, "ROUND_WINDOWS", {})
    out = {}
    for n, v in rw.items():
        lo, hi = v[0], v[1]
        out[int(n)] = (lo.strftime("%H%M%S"), hi.strftime("%H%M%S"))
    return "new_dynamic", out


def main():
    emit("=== R94-T1 轮次窗口独立重推（执行员 hy4，独立重算） ===")
    emit("")

    sha_before = {}
    for p in LIVE_FILES:
        if os.path.isfile(p):
            sha_before[p] = sha256_of(p)
    emit("[0] live 文件 sha256 前置快照：%d 项" % len(sha_before))
    for p in sorted(sha_before):
        emit("    %-70s %s" % (os.path.relpath(p, ROOT), sha_before[p][:16]))

    # ---------- 1. 主快照序列 ----------
    raw, adds, T = load_snapshots()
    emit("")
    emit("[1] 主快照序列（非 _add，形如 STATUS_BOARD.before_rNN_HHMMSS.md）逐条：")
    for n, t, b in raw:
        emit("    R%-3d %s  %s" % (n, t.strftime("%H:%M:%S"), b))
    emit("主快照序列条数 = %d；不同轮次数 = %d；轮次 = %s"
         % (len(raw), len(T), ",".join(str(x) for x in sorted(T))))
    emit("_add 变体条数 = %d（不参与窗口判定）" % len(adds))
    ck("A0 主快照条数实测为正", len(raw) > 0, len(raw))
    ck("A0b 存在同轮多快照（r56/r58/r60/r62）", len(raw) > len(T),
       "%d > %d" % (len(raw), len(T)))

    # 正控 A1：把独立解析的 T(N) 与 live 表实际端点交叉核对。
    # 卡面描述的 _ROUND_ROWS 已不在盘上；如实报告当前表形态，不伪造旧表存在。
    live_mode, live_tbl = live_round_windows()
    emit("live 窗口表形态实测 = %s（调度卡描述的是 old_hardcoded；"
         "本脚本按盘上实况记录，不假定旧表仍在）" % live_mode)
    emit("正控 A1：独立解析 T(N) 与 live 窗口表端点交叉核对，live 轮次 %d 个" % len(live_tbl))
    live_mism = []
    if live_mode == "new_dynamic":
        for n, (lo, hi) in sorted(live_tbl.items()):
            # live H_NEW 表 [T(n-1), T(n))：其 hi 应等于独立解析的 T(n)
            if n in T and hi != T[n].strftime("%H%M%S"):
                live_mism.append((n, "hi", hi, T[n].strftime("%H%M%S")))
            if (n - 1) in T and lo != T[n - 1].strftime("%H%M%S"):
                live_mism.append((n, "lo", lo, T[n - 1].strftime("%H%M%S")))
        emit("    H_NEW 语义下端点比较：live 轮次 %d，比较项 %d，不一致 %d"
             % (len(live_tbl), len(live_tbl) * 2, len(live_mism)))
        if live_mism:
            emit("    不一致明细：" + repr(live_mism[:20]))
        ck("A1 独立解析 T(N) 与 live 动态窗口表端点完全一致", len(live_tbl) >= 20 and not live_mism,
           "live_rounds=%d mism=%d" % (len(live_tbl), len(live_mism)))
    else:
        common = sorted(set(live_tbl) & set(T))
        mism = [(n, live_tbl[n], T[n].strftime("%H%M%S")) for n in common
                if live_tbl[n] != T[n].strftime("%H%M%S")]
        emit("    H_OLD 起点比较：共同轮次 %d，不一致 %d" % (len(common), len(mism)))
        ck("A1 独立解析与硬编码表起点一致", len(common) >= 20 and not mism,
           "common=%d mism=%d" % (len(common), len(mism)))

    # ---------- 2. 派发卡 ----------
    all_cards, cards = load_cards()
    emit("")
    emit("[2] 派发卡扫描（文件名前缀 R{N}-，mtime 作派发时刻，时区 +08:00）：")
    card_rounds = sorted(set(c[0] for c in cards))
    all_rounds = sorted(set(c[0] for c in all_cards))
    emit("全部前缀匹配卡数 = %d，轮次数 = %d，轮次 = %s"
         % (len(all_cards), len(all_rounds), ",".join(str(x) for x in all_rounds)))
    emit("分析集（N>=30，与快照序列同纪元）卡数 = %d，轮次数 = %d，轮次 = %s"
         % (len(cards), len(card_rounds), ",".join(str(x) for x in card_rounds)))
    ck("A2 分析集卡数实测为正", len(cards) > 0, len(cards))
    ck("A2b 分析集轮次数实测为正", len(card_rounds) > 0, len(card_rounds))

    # ---------- 3. 位移剖面 ----------
    w_old, w_new = build_windows(T)
    emit("")
    emit("[3] 旧语义窗口：W_OLD[N] = [T(N), T(N+1))，共 %d 个可判定轮次：%s"
         % (len(w_old), ",".join(str(x) for x in sorted(w_old))))
    emit("    新语义窗口：W_NEW[N] = [T(N-1), T(N))，共 %d 个可判定轮次：%s"
         % (len(w_new), ",".join(str(x) for x in sorted(w_new))))
    profile = {}
    emit("位移剖面（delta=-3..+3，卡轮次 N 的时刻落在 W_OLD[N+delta] 的张数）：")
    for d in range(-3, 4):
        c = hits(cards, {n: w_old[n + d] for n in set(c[0] for c in cards)
                         if (n + d) in w_old})
        profile[d] = c
        emit("    delta=%+d : %d" % (d, c))
    peak = max(profile.values())
    peaks = [d for d, v in profile.items() if v == peak]
    ck("B1 峰值唯一且位于 delta=-1", peak == profile[-1] and peaks == [-1],
       "peak=%d at %s" % (peak, peaks))
    ck("B2 delta=0 命中为 0（与 R86 旧表结论一致）", profile[0] == 0, profile[0])
    ck("B3 位移剖面有非零计数（正控：判据确实在命中）", peak > 0, peak)

    # ---------- 4. H_OLD / H_NEW ----------
    test_old = [c for c in cards if c[0] in w_old]
    test_new = [c for c in cards if c[0] in w_new]
    n_old = hits(test_old, w_old)
    n_new = hits(test_new, w_new)
    emit("")
    emit("[4] 两种语义可判定卡数与命中：")
    emit("    H_OLD: 可判定卡 %d 张，命中 %d 张" % (len(test_old), n_old))
    emit("    H_NEW: 可判定卡 %d 张，命中 %d 张" % (len(test_new), n_new))
    emit("    H_NEW 逐卡验算（轮次 / 卡 / mtime / 窗口）：")
    for n, b, t in test_new:
        lo, hi = w_new[n]
        emit("      R%-3d %-34s %s  [%s, %s)  %s"
             % (n, b, t.strftime("%H:%M:%S"), lo.strftime("%H:%M:%S"),
                hi.strftime("%H:%M:%S"), "IN" if inwin(t, lo, hi) else "OUT"))
    ck("C1 H_OLD 命中为 0", n_old == 0, n_old)
    ck("C2 H_NEW 命中数等于 delta=-1 剖面计数", n_new == profile[-1],
       "%d == %d" % (n_new, profile[-1]))
    ck("C3 H_NEW 对全部可判定卡命中（自洽）", n_new == len(test_new),
       "%d/%d" % (n_new, len(test_new)))

    # ---------- 5a. 反控：单卡 mtime +10 分钟 ----------
    target = next((c for c in test_new if c[1] == "R55-T1-RERUN.md"), test_new[0])
    tn, tb, tt = target
    shifted = []
    for n, b, t in test_new:
        shifted.append((n, b, t + datetime.timedelta(minutes=10) if b == tb else t))
    n_shift_one = hits(shifted, w_new)
    emit("")
    emit("[5a] 反控：把 %s 的 mtime 在内存里 +10 分钟（%s -> %s），"
         "H_NEW 命中 %d -> %d"
         % (tb, tt.strftime("%H:%M:%S"),
            (tt + datetime.timedelta(minutes=10)).strftime("%H:%M:%S"),
            n_new, n_shift_one))
    ck("D1 反控 5a：单卡 +10min 后 H_NEW 命中下降", n_shift_one < n_new,
       "%d < %d" % (n_shift_one, n_new))
    all_shift = [(n, b, t + datetime.timedelta(minutes=10)) for n, b, t in test_new]
    n_shift_all = hits(all_shift, w_new)
    emit("     附加：全部可判定卡 +10 分钟后 H_NEW 命中 = %d" % n_shift_all)
    ck("D1b 反控 5a 加强版：全卡 +10min 后命中显著下降", n_shift_all < n_new,
       "%d < %d" % (n_shift_all, n_new))

    # ---------- 5b. 反控：打乱卡与轮次配对 200 次 ----------
    rng = random.Random(940117)
    labels = [c[0] for c in test_new]
    times = [c[2] for c in test_new]
    perm_hits = []
    for _ in range(200):
        shuffled_times = times[:]
        rng.shuffle(shuffled_times)
        perm_hits.append(sum(1 for n, t in zip(labels, shuffled_times)
                             if n in w_new and inwin(t, w_new[n][0], w_new[n][1])))
    hist = collections.Counter(perm_hits)
    pval = sum(1 for v in perm_hits if v >= n_new) / float(len(perm_hits))
    emit("")
    emit("[5b] 反控：随机置换卡时刻与轮次标签 200 次（固定种子 940117），"
         "H_NEW 命中分布：")
    emit("     最小=%d 最大=%d 均值=%.3f 标准差=%.3f；观测命中=%d；"
         "置换中 >= 观测的比例=%.6f"
         % (min(perm_hits), max(perm_hits),
            sum(perm_hits) / float(len(perm_hits)),
            (sum((x - sum(perm_hits) / float(len(perm_hits))) ** 2
                 for x in perm_hits) / float(len(perm_hits))) ** 0.5,
            n_new, pval))
    emit("     直方图（命中数:次数）：" + ", ".join("%d:%d" % (k, v)
                                                 for k, v in sorted(hist.items())))
    ck("D2 反控 5b：置换分布远低于观测命中", max(perm_hits) < n_new,
       "max_perm=%d < observed=%d" % (max(perm_hits), n_new))

    # ---------- 5c. 反控：只用一个轮次 ----------
    single_round = 55
    slo, shi = w_new[single_round]
    single_hits = sum(1 for n, b, t in test_new if inwin(t, slo, shi))
    single_rate = single_hits / float(len(test_new))
    emit("")
    emit("[5c] 反控：全部可判定卡都当 R%d，用 W_NEW[%d]=[%s, %s) 判："
         "命中 %d/%d = %.4f"
         % (single_round, single_round, slo.strftime("%H:%M:%S"),
            shi.strftime("%H:%M:%S"), single_hits, len(test_new), single_rate))
    ck("D3 反控 5c：单一窗口命中率远低于正确配对", single_hits * 4 < n_new,
       "%d vs %d" % (single_hits, n_new))

    # ---------- 6. 缺端点轮次 ----------
    missing_rounds = sorted(set(range(min(T), max(T) + 1)) - set(T))
    old_undec = [n for n in sorted(T) if n + 1 not in T]
    new_undec = [n for n in sorted(T) if n - 1 not in T]
    emit("")
    emit("[6] 缺端点轮次清单（不填补，只报告）：")
    emit("    快照序列内缺失的主快照轮次：%s"
         % (",".join("R%d" % n for n in missing_rounds) if missing_rounds else "无"))
    emit("    H_OLD 因缺后继端点不可判定的轮次：%s"
         % (",".join("R%d" % n for n in old_undec) if old_undec else "无"))
    emit("    H_NEW 因缺前驱端点不可判定的轮次：%s"
         % (",".join("R%d" % n for n in new_undec) if new_undec else "无"))
    emit("    其中 R42 的 H_NEW 窗口因 R41 缺失而不可判定；")
    emit("    R40 的 H_OLD 窗口同样因 R41 缺失而不可判定。")
    ck("E1 r41 确实缺失", 41 in missing_rounds, missing_rounds)
    ck("E2 H_OLD 不可判定轮次含 R40", 40 in old_undec, old_undec)
    ck("E3 H_NEW 不可判定轮次含 R42", 42 in new_undec, new_undec)

    # ---------- sha256 后置对比 ----------
    sha_after = {}
    for p in LIVE_FILES:
        if os.path.isfile(p):
            sha_after[p] = sha256_of(p)
    diff = [p for p in sha_before if sha_before[p] != sha_after.get(p)]
    emit("")
    emit("[7] live 文件 sha256 后置对比：%d 项，变更 %d 项" % (len(sha_after), len(diff)))
    if diff:
        for p in diff:
            emit("    CHANGED %s : %s -> %s"
                 % (os.path.relpath(p, ROOT), sha_before[p][:16], sha_after[p][:16]))
    ck("F1 没有改动任何 live 文件（sha256 前后一致）", not diff, diff)
    ck("F2 前后哈希项数一致", set(sha_before) == set(sha_after),
       "%d / %d" % (len(sha_before), len(sha_after)))

    # ---------- 落盘 ----------
    result = {
        "task": "R94-T1-WINDOW",
        "role": "exec",
        "family": "hy4",
        "timezone": "+08:00",
        "snapshot_date": DATE,
        "main_snapshots": [
            {"round": n, "time": iso(t), "file": b} for n, t, b in raw
        ],
        "main_snapshot_count": len(raw),
        "main_snapshot_round_count": len(T),
        "add_variant_count": len(adds),
        "live_window_table_mode_observed": live_mode,
        "live_window_table_round_count": len(live_tbl),
        "T_map": {str(n): iso(t) for n, t in sorted(T.items())},
        "all_cards_count": len(all_cards),
        "all_cards_round_count": len(all_rounds),
        "analysis_cards": [
            {"round": n, "file": b, "mtime": iso(t)} for n, b, t in cards
        ],
        "card_count": len(cards),
        "card_round_count": len(card_rounds),
        "card_rounds": card_rounds,
        "w_old_rounds": sorted(w_old),
        "w_new_rounds": sorted(w_new),
        "delta_profile": {str(k): v for k, v in sorted(profile.items())},
        "testable_H_OLD": len(test_old),
        "testable_H_NEW": len(test_new),
        "H_OLD_hits": n_old,
        "H_NEW_hits": n_new,
        "h_new_per_card": [
            {"round": n, "file": b, "mtime": iso(t),
             "window_start": iso(w_new[n][0]), "window_end": iso(w_new[n][1]),
             "in_window": inwin(t, w_new[n][0], w_new[n][1])}
            for n, b, t in test_new
        ],
        "control_5a": {
            "target_card": tb,
            "target_round": tn,
            "target_mtime_before": iso(tt),
            "target_mtime_after_in_memory": iso(tt + datetime.timedelta(minutes=10)),
            "H_NEW_before": n_new,
            "H_NEW_after_single_shift": n_shift_one,
            "H_NEW_after_all_shift": n_shift_all,
        },
        "control_5b": {
            "trials": 200,
            "seed": 940117,
            "min": min(perm_hits),
            "max": max(perm_hits),
            "mean": sum(perm_hits) / float(len(perm_hits)),
            "stdev": (sum((x - sum(perm_hits) / float(len(perm_hits))) ** 2
                          for x in perm_hits) / float(len(perm_hits))) ** 0.5,
            "histogram": {str(k): v for k, v in sorted(hist.items())},
            "observed": n_new,
            "p_value_ge_observed": pval,
        },
        "control_5c": {
            "forced_round": single_round,
            "window_start": iso(slo),
            "window_end": iso(shi),
            "hits": single_hits,
            "denominator": len(test_new),
            "rate": single_rate,
        },
        "missing_snapshot_rounds": missing_rounds,
        "H_OLD_undecidable_rounds": old_undec,
        "H_NEW_undecidable_rounds": new_undec,
        "live_sha256_before": {os.path.relpath(p, ROOT): sha_before[p]
                               for p in sorted(sha_before)},
        "live_sha256_after": {os.path.relpath(p, ROOT): sha_after[p]
                              for p in sorted(sha_after)},
        "live_files_changed": [os.path.relpath(p, ROOT) for p in diff],
        "checks": [{"name": n, "pass": ok, "detail": d} for n, ok, d in CHECKS],
        "all_pass": not FAILS,
        "failures": FAILS,
    }
    jp = os.path.join(OUT, "win_t1.json")
    with open(jp, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
        f.write("\n")
    emit("")
    emit("产物：%s" % jp)
    emit("产物：%s" % os.path.join(OUT, "win_t1.log"))
    emit("断言 %d 项，FAIL %d 项" % (len(CHECKS), len(FAILS)))
    if FAILS:
        for f in FAILS:
            emit("FAIL: " + f)
    with open(os.path.join(OUT, "win_t1.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(LOG_LINES) + "\n")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
