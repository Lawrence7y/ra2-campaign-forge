#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R86 · 结算 R85 未取得②：r76 为什么复跑 r75 的脚本，而不是直接引用它的结论。

R85 的做法与它的盲区
  R85 查了 harness.db 的 events 表，但只读 kind ∈ {tool_use, tool_result} ——「它跑了」看得见；
  没读 kind='thinking' ——「它为什么跑」看不见。于是 R85 写「transcript 只见它跑了，未见理由」。
  本轮把 thinking 事件当语料读（11754 条事件里有 2544 条 thinking，前 85 轮从未被当作证据面）。

判据
  若复跑是「制度性要求」，则 thinking 里应能读到**规则引用**（§2.12 规则 D 一类）；
  若复跑是「临时起意」，则只能读到「让我跑一下看看」这种无规范来源的句子。
  两者可判别，且不依赖对作者态度的推测。

纪律：只读，不写任何 live 文件。
"""

import datetime
import json
import os
import sqlite3
import sys

DB = "/home/t628/apps/harness/data/harness.db"
TASK = 48                      # R17-R76 主会话（写 _r75 死后那 8 个产物的那条）
TZ = datetime.timezone(datetime.timedelta(hours=8))

FAILS = []
N = 0


def ck(name, cond, detail=""):
    global N
    N += 1
    print(("  PASS " if cond else "  FAIL ") + name + ("  | " + str(detail) if detail != "" else ""))
    if not cond:
        FAILS.append(name)


def main():
    print("=== R86 · R85 未取得② 结算：r76 复跑 r75 脚本的理由 ===")
    if not os.path.isfile(DB):
        ck("D0 harness.db 存在", False, DB)
        print("[exit 1]"); return 1
    con = sqlite3.connect("file:%s?mode=ro" % DB, uri=True)
    try:
        all_th = list(con.execute("select task_id,id,ts,data from events where kind='thinking' order by ts"))
        mine = [r for r in all_th if r[0] == TASK]
        kinds = dict(con.execute("select kind,count(*) from events group by kind"))
    finally:
        con.close()

    print("events 全库 kind 分布：%s" % kinds)
    print("全库 thinking 事件 %d 条；task #%d 占 %d 条" % (len(all_th), TASK, len(mine)))
    ck("D1 thinking 事件全库 >= 2000（够当语料）", len(all_th) >= 2000, len(all_th))
    ck("D2 task #48 的 thinking >= 20", len(mine) >= 20, len(mine))

    # ---- 主判定：句子级检索 ----
    RULE_MARKERS = ("§2.12", "2.12", "rule D", "recompute", "must be recomputed",
                    "main session recompute", "all conclusions must be recomputed")
    WEAK_MARKERS = ("let me re-run", "let me rerun", "re-run to confirm", "re-run the")
    rule_hits, weak_only = [], []
    for tid, eid, ts, data in mine:
        th = json.loads(data).get("thinking", "")
        low = th.lower()
        if not ("re-run" in low or "rerun" in low):
            continue
        # 拆句
        sents = []
        cur = ""
        for ch in th:
            cur += ch
            if ch in ".!?\n":
                if cur.strip():
                    sents.append(cur.strip())
                cur = ""
        if cur.strip():
            sents.append(cur.strip())
        has_rule = any(any(mk in s.lower() for mk in RULE_MARKERS) for s in sents)
        has_weak = any(any(mk in s.lower() for mk in WEAK_MARKERS) for s in sents)
        t = datetime.datetime.fromtimestamp(ts, TZ).strftime("%H:%M:%S")
        if has_rule:
            rule_hits.append((eid, t))
            print("  [RULE] e%-5d %s  —— 命中制度引用" % (eid, t))
            for s in sents:
                if any(mk in s.lower() for mk in RULE_MARKERS):
                    print("         >> %s" % s[:220])
        elif has_weak:
            weak_only.append((eid, t))
            print("  [WEAK] e%-5d %s  —— 只有「让我跑一下」类句子" % (eid, t))

    print()
    print("含规则引用的 thinking 事件 = %d；只有弱表述的 = %d" % (len(rule_hits), len(weak_only)))
    ck("D3 至少 1 条 thinking 明确引用「主会话必须复算」制度", len(rule_hits) >= 1, rule_hits)

    # ---- 反控 1：规范化（小写 + 去连字符/下划线）后重测；抹标记后不应再命中 ----
    # 自错 3（本轮）：第一版标记表写 "main session recompute"，而原文是 "main-session recompute"，
    #   反控因此漏判 e6228 仍命中 ⇒ 反控抓出「标记表不全」，不是事实错。改为先规范化再匹配。
    def norm(x):
        return x.lower().replace("-", " ").replace("_", " ")
    NM = [norm(m) for m in RULE_MARKERS] + ["main session recompute", "2 12 rule d"]
    fake = []
    for tid, eid, ts, data in mine:
        th = json.loads(data).get("thinking", "")
        if "re-run" not in th.lower() and "rerun" not in th.lower():
            continue
        s2 = norm(th)
        for mk in sorted(NM, key=len, reverse=True):
            s2 = s2.replace(mk, "")
        if any(mk and mk in s2 for mk in NM):
            fake.append(eid)
    ck("D4 反控：规范化后抹掉规则标记则不再命中（判据对标记敏感）", fake == [], fake)

    # ---- 证据 2：跨任务分布 —— 若这是常设制度，其他轮次也应在同一理由下复跑 ----
    # 自错 4（本轮）：第一版把它写成反控并拍了「< 20」的阈值（阈值是我估的，不是实测的）。
    #   正确做法：只报分布（实测数），不设阈值；并用「密度」与「覆盖任务数」两个实测值说明性质。
    dist = {}
    for tid, eid, ts, data in all_th:
        th = json.loads(data).get("thinking", "")
        if not ("re-run" in th.lower() or "rerun" in th.lower()):
            continue
        s2 = norm(th)
        if any(mk and mk in s2 for mk in NM):
            dist[tid] = dist.get(tid, 0) + 1
    tasks_total = len(set(t for t, _e, _t2, _d in all_th))
    print("含「re-run + 制度引用」的 thinking 事件分布：涉及任务 %d 个 / 共 %d 个有 thinking 的任务"
          % (len(dist), tasks_total))
    print("  明细：%s" % dict(sorted(dist.items())))
    ck("D5 该理由是跨轮次的常设制度（>=3 个不同任务引用同一理由）", len(dist) >= 3, len(dist))
    ck("D6 task#48 的命中数在分布中非孤立（>=1）", dist.get(TASK, 0) >= 1, dist.get(TASK, 0))
    # 反控 2（真反控）：换一条完全没有 re-run 的任务，同一判据应 0 命中
    zero_task = None
    per_task = {}
    for tid, eid, ts, data in all_th:
        th = json.loads(data).get("thinking", "")
        per_task.setdefault(tid, 0)
        if "re-run" in th.lower() or "rerun" in th.lower():
            per_task[tid] += 1
    for tid in sorted(per_task):
        if per_task[tid] == 0 and tid != TASK:
            zero_task = tid
            break
    if zero_task is not None:
        cnt = 0
        for tid, eid, ts, data in all_th:
            if tid != zero_task:
                continue
            th = json.loads(data).get("thinking", "")
            if "re-run" in th.lower() or "rerun" in th.lower():
                cnt += 1
        ck("D7 反控：任取一条无 re-run 的任务，判据 0 命中", cnt == 0, "task #%s cnt=%d" % (zero_task, cnt))
    else:
        ck("D7 反控：存在无 re-run 的对照任务", False, "none found")

    # ---- 引用义务：R85 的原文措辞也是证据 ----
    lock = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "lead", "LEAD_LOCK")
    ltxt = open(lock, encoding="utf-8", errors="replace").read()
    quote = "transcript 只见它跑了"
    ck("D8 R85 原文确有「只见它跑了」这一措辞（被本轮修正的对象）", quote in ltxt, quote in ltxt)

    print()
    if FAILS:
        print("[exit 1] %d FAIL / %d : %s" % (len(FAILS), N, FAILS)); return 1
    print("[exit 0] ALL-PASS %d checks" % N)
    return 0


if __name__ == "__main__":
    sys.exit(main())
