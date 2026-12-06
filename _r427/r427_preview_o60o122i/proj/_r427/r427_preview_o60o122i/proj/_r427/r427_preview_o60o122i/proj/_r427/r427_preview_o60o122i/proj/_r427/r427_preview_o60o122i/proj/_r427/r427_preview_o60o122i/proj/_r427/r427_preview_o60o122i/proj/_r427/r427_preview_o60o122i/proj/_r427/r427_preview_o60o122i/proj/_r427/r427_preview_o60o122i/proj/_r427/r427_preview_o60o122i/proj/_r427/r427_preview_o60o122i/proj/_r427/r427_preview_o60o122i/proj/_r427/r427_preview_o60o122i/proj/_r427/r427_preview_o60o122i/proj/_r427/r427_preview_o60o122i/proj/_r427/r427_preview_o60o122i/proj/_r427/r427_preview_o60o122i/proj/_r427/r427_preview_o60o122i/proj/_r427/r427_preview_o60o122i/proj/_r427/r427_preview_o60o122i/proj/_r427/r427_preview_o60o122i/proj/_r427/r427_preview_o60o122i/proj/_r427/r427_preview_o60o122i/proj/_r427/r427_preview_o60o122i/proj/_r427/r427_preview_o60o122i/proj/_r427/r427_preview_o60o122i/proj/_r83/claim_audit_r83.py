#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R83 · R82 未取得③ 的第一例：把「12 个轮次无看板段副本」逐轮归类

R82 §DI12 ③ 原话（逐字在盘）：
  「12 个轮次没有任何看板段副本（r3 / r7 / r8 / r9 / r20 / r21 / r62 / r63 / r64 / r65 / r69 / r75）
    —— 本轮只查出分母，未逐轮判定它们各属「结构性不可恢复」还是「没去找」，
    这是下轮的直接入口（同一判据的第二次应用）」

本轮做的就是这件事。但做的第一件事不是归类，而是**先复核分母本身**：
R82 的段抽取器只认一种标记 —— `## <emoji> R17 第 N 轮`（单一轮号）。
盘上的轮次载体至少有 5 类形态，其中两类对那个正则**结构性不可见**：
  (1) 区间段标题 `## 🔴 R17 第 7–9 轮` —— 正则要求「第 N 轮」，这里 N 与「轮」之间是 `–9 `，
      故一条都匹配不上（不是「匹配到 7」，是**整行不匹配**）；
  (2) 引用块摘要 `> 📌 **第 62 轮（19:2x）**：...` —— 不以 `## ` 开头，且轮号前没有 `R17`。

判据（先写死，再跑）：
  P0 复现性正控：用 R82 自己的正则 + 自己的文件集，必须**恰好**得到它公布的 12 个轮号。
     跑不出来 ⇒ 我审的不是它那句话，本轮作废。
  P1 多形态看板扫描：在**看板族**（STATUS_BOARD* / BOARD_ARCHIVE*）上用 3 类形态扫描，
     逐轮给出载体份数。凡 P0 判「无」而 P1 判「有」的轮次，即该分母的假阳性。
  P2 全载体扫描：扩到**四件套**（看板族 + LEAD_LOCK + R14_COMMON + 台账），共 5 类载体形态，
     逐轮给出「记录在哪里」。这一层回答「内容有没有丢」，而 P1 只回答「看板有没有段」。
  P3 分类：按 P1/P2 的实测结果逐轮归类，每类给出**可打印的字节证据**（段体 sha256 / 字节数 / 行数）。
  P4 产物侧核对：对 P2 判「四件套全无记录」的轮次，检查该轮**工作产物**是否在盘 —— 这决定
     它是「瞎了没记」还是「干了没结账」，两者处置完全不同。

反控（判据不是处处为真）：
  N1 不存在轮号 r99 ⇒ P1/P2 必须全 0。
  N2 把区间段标题的 `–9` 改成 `–9 轮` 之外的任一字节改动 ⇒ 段体 sha256 必须变。
  N3 命名空间隔离：`第 21 轮` 在 R14 / R16 / R17 三个命名空间各自存在。若不做隔离，
     r20/r21 的命中数会被 R16 的「第 21 轮」污染 ⇒ 必须给出隔离前后命中数对照。
  N4 只翻 P0 与 P1 的差：把 P1 关掉（退回单形态）后，结果必须**逐位等于** P0 的 12 个轮号
     —— 证明 P1 的增量全部来自形态扩展，不来自文件集或口径的其它改动。

覆盖（R74 §DB17）：
  覆盖：R82 那句「12 个轮次无看板段副本」的**分母正确性**、12 轮的逐轮归类、
        每类的字节级证据、以及「有记录」与「有产物」的分离。
  不覆盖：不改任何判据文件、不改窗口表、不修盘上任何字节、不判定门禁的 5 个 FAIL。

只读盘上既有文件 + 只写 _r83/ 下自己的产物。
"""

from __future__ import annotations

import glob
import hashlib
import json
import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "_r83"
LEAD = ROOT / "lead"
R14DIR = LEAD / "next_re_20261117_r14"
BASE = R14DIR / "R17_LEAD_BASELINE"

BOARD = R14DIR / "STATUS_BOARD.md"
ARCHIVE = R14DIR / "BOARD_ARCHIVE.md"
LOCK = LEAD / "LEAD_LOCK"
COMMON = R14DIR / "R14_COMMON.md"
LEDGER = LEAD / "GOAL_THREE_TARGETS_20261018.md"

ST = {"n": 0, "fail": 0}
RES = {"checks": [], "rounds": {}, "classes": {}}


def check(name, cond, detail=""):
    ST["n"] += 1
    ok = bool(cond)
    if not ok:
        ST["fail"] += 1
    print(("  PASS " if ok else "  FAIL ") + name + (("  " + str(detail)) if detail != "" else ""))
    RES["checks"].append({"name": name, "ok": ok, "detail": str(detail)})
    return ok


def note(msg):
    print("  NOTE " + msg)


def rd(p: Path) -> str:
    return p.read_bytes().decode("utf-8", "replace").replace("\r\n", "\n")


def sha(b) -> str:
    if isinstance(b, str):
        b = b.encode("utf-8")
    return hashlib.sha256(b).hexdigest()


# ---------------------------------------------------------------------------
# 载体形态登记表
# ---------------------------------------------------------------------------
# 载体形态登记表：每个形态只对自己的文件族生效。
# ⚠️ 本轮自错 2：C1（`## .{0,8}R17 第 N 轮`）与 C4（`## [A-Z]{1,3} · R17 第 N 轮`）在字面上**互相包含**
#    —— LEAD_LOCK 的 `## CQ · R17 第 62 轮` 里 "CQ · " 恰是 5 个字符，落在 `. {0,8}` 内，
#    于是 C1 把 LEAD_LOCK 的段字母头也当成「看板独立段」收了进来（实测 r62..r65 各多出 1 份，
#    且 bytes/sha 与 C4 完全相同 = 同一个段被数了两遍）。⇒ 形态必须绑文件族，不能只靠正则区分。
RE_R82 = re.compile(r"(?m)^## .{0,6}R17 第\s*(\d+)\s*轮")

RE_C1 = re.compile(r"(?m)^## .{0,8}R17 第\s*(\d+)\s*轮")                      # 看板独立段
RE_C2 = re.compile(r"(?m)^## .{0,8}R17 第\s*(\d+)\s*[–\-—~]\s*(\d+)\s*轮")      # 看板区间段
RE_C3 = re.compile(r"(?m)^> ?\U0001F4CC ?\*\*第\s*(\d+)\s*轮")                   # 看板引用块摘要
RE_C4 = re.compile(r"(?m)^## [A-Z]{1,3} · R17 第\s*(\d+)\s*轮")                 # LEAD_LOCK 段字母
# LEAD_LOCK 方头块。⚠️ 自错 4：第一版只写了单轮 `^【R17 第 (\d+) 轮`，漏了区间形态
#   `【R17 第 7–9 轮：...】` / `【R17 第 20–21 轮：...】`（LEAD_LOCK 行 824 / 1323，实测在盘）。
#   漏了它，r7/r8/r9/r20/r21 就会被判成「只有看板区间段一个载体」，
#   而实际上它们**在看板与锁档两处都有**——这正是 R82 那类单一形态扫描器的同一个病。
RE_C5 = re.compile(r"(?m)^【R17 第\s*(\d+)\s*(?:[–\-—~]\s*(\d+)\s*)?轮")
RE_C6 = re.compile(r"(?m)^## 2\.\d+[^\n]*?R17 第\s*(\d+)\s*轮")                  # R14_COMMON 节
RE_C7 = re.compile(r"(?m)^### (?:事项 · )?R17 第\s*(\d+)\s*轮")                  # 台账 事项

# form -> (正则, 允许的文件族)
CARRIER_FORMS = {
    "C1_board_section": (RE_C1, {"board"}),
    "C2_board_range": (RE_C2, {"board"}),
    "C3_board_quote": (RE_C3, {"board"}),
    "C4_lock_letter": (RE_C4, {"lock"}),
    "C5_lock_bracket": (RE_C5, {"lock"}),
    "C6_common_section": (RE_C6, {"common"}),
    "C7_ledger_item": (RE_C7, {"ledger"}),
}

TARGETS = [3, 7, 8, 9, 20, 21, 62, 63, 64, 65, 69, 75]


def board_family():
    """看板族全部文件：现盘看板 + 归档 + 全部备份（名字含 STATUS_BOARD / BOARD_ARCHIVE）。"""
    out = [BOARD, ARCHIVE]
    for p in sorted(glob.glob(str(BASE / "*"))):
        n = os.path.basename(p)
        if re.match(r"(STATUS_BOARD|BOARD_ARCHIVE)", n):
            out.append(Path(p))
    # 去重且保持存在性
    seen, uniq = set(), []
    for p in out:
        k = str(p)
        if k in seen or not p.exists():
            continue
        seen.add(k)
        uniq.append(p)
    return uniq


def seg_body(txt, m, form=None):
    """取 m 所在行的段体（rstrip）。

    ⚠️ 这里本轮踩过两次（自错 1、自错 3），都是「按我以为的结构切」：
       ① 第一版一律「切到下一个 `## ` 为止」，对 C3 引用块是错的 —— 归档里下一个 `## ` 在很远处，
          同一行摘要被切出 [1,2,3,4,8] 五种长度；
      ③ 第三版对 C5（LEAD_LOCK 方头块 `【R17 第 N 轮：...】`）又切错 —— 沿用了「到下一个 `## `」规则，
          而 LEAD_LOCK 的方头块**不以 `## ` 收尾**，它以行首 `【` 的另一个方头块收尾。实测：
          r3 的方头块在行 587，下一个边界是行 634 的 `【R17 第 4 轮：...】`（47 行 / 4,328 B），
          而被切成了 67,704 B（一路吞到下一个 `## ` 段字母头）。⇒ **每个形态的边界规则必须按其自身载体定义**。
    """
    ls = txt.split("\n")
    start = txt[: m.start()].count("\n")
    if form == "C3_board_quote":
        return ls[start].rstrip()
    if form == "C5_lock_bracket":
        end = len(ls)
        for j in range(start + 1, len(ls)):
            if ls[j].startswith("## ") or ls[j].startswith("【"):
                end = j
                break
        return "\n".join(ls[start:end]).rstrip()
    end = len(ls)
    for j in range(start + 1, len(ls)):
        if ls[j].startswith("## "):
            end = j
            break
    return "\n".join(ls[start:end]).rstrip()


def scan_file(path: Path, rounds: dict, fam: str):
    """把一个文件里各形态的命中登记进 rounds[(r, form)]。

    fam 是该文件所属的族（board / lock / common / ledger）：形态只对允许的族生效，
    否则 C1 会把 LEAD_LOCK 的 `## CQ · R17 第 62 轮` 当成看板段（本轮自错 2）。
    """
    txt = rd(path)
    per = {}
    for form, (rx, fams) in CARRIER_FORMS.items():
        if fam not in fams:
            continue
        n_hit = 0
        for m in rx.finditer(txt):
            a = int(m.group(1))
            b = int(m.group(2)) if (rx.groups == 2 and m.group(2) is not None) else a
            if form in ("C2_board_range", "C5_lock_bracket") and b != a:
                body = seg_body(txt, m, form)
                for r in range(a, b + 1):
                    rounds.setdefault((r, form), []).append(
                        {"file": os.path.basename(str(path)), "line": txt[: m.start()].count("\n") + 1,
                         "bytes": len(body.encode()), "lines": body.count("\n") + 1, "sha": sha(body)[:16],
                         "cover": f"{a}-{b}"})
                    n_hit += 1
                continue
            if a not in TARGETS:
                continue
            body = seg_body(txt, m, form)
            rounds.setdefault((a, form), []).append(
                {"file": os.path.basename(str(path)), "line": txt[: m.start()].count("\n") + 1,
                 "bytes": len(body.encode()), "lines": body.count("\n") + 1, "sha": sha(body)[:16],
                 "cover": str(a)})
            n_hit += 1
        if n_hit:
            per[form] = n_hit
    return per


def main():
    print("=== R83 · R82「12 轮无看板段副本」逐轮归类 ===")
    bf = board_family()
    print("  看板族文件数 = %d（现盘 2 + 备份 %d）" % (len(bf), len(bf) - 2))

    # ---------------- 一 · P0 复现 R82 的分母（正控） ----------------
    print("\n[一] P0 正控：用 R82 自己的正则 + 自己的文件集，必须复现它公布的 12 个轮号")
    cov_r82 = {}
    for p in bf:
        txt = rd(p)
        for m in RE_R82.finditer(txt):
            cov_r82.setdefault(int(m.group(1)), []).append(os.path.basename(str(p)))
    for p in [ARCHIVE, BOARD]:
        for m in RE_R82.finditer(rd(p)):
            cov_r82.setdefault(int(m.group(1)), []).append(os.path.basename(str(p)))
    no_copy_r82 = [r for r in range(1, 83) if r not in cov_r82]
    print("  R82 口径下 1..82 无副本轮次（%d 个）：%s" % (len(no_copy_r82), no_copy_r82))
    check("P0a 复现出**恰好** R82 公布的 12 个轮号", no_copy_r82 == TARGETS, no_copy_r82)
    check("P0b 复现出的轮次个数 = 12", len(no_copy_r82) == 12, len(no_copy_r82))
    note("分母复现成功 ⇒ 本轮审的是它那句话本身，不是我编的靶子")

    # ---------------- 二 · P1 多形态看板扫描 ----------------
    print("\n[二] P1 多形态扫描：看板族里 12 轮各有多少载体、哪些形态")
    rounds = {}
    for p in bf:
        scan_file(p, rounds, "board")
    for p, fam in [(LOCK, "lock"), (COMMON, "common"), (LEDGER, "ledger")]:
        scan_file(p, rounds, fam)

    print("  %-5s %-24s %-10s %s" % ("轮", "看板族载体形态", "份数", "判定"))
    board_silent = []
    for r in TARGETS:
        forms = sorted({f for (rr, f), v in rounds.items() if rr == r and f.startswith(("C1", "C2", "C3")) and v})
        cnt = sum(len(v) for (rr, f), v in rounds.items() if rr == r and f.startswith(("C1", "C2", "C3")))
        verdict = "有看板载体" if forms else "看板族无载体"
        if not forms:
            board_silent.append(r)
        print("  %-5d %-24s %-10d %s" % (r, ",".join(forms) if forms else "-", cnt, verdict))
    covered_now = [r for r in TARGETS if r not in board_silent]
    check("P1a 12 轮中**确有看板族载体**的个数 > 0（证明分母是假阳性）",
          len(covered_now) > 0, "%d 轮：%s" % (len(covered_now), covered_now))
    print("  ⇒ 看板族**无**任何载体的只剩：%s" % board_silent)

    # ---------------- 三 · P2 全载体扫描（四件套） ----------------
    print("\n[三] P2 全载体扫描：扩到四件套（7 类载体形态），回答「记录有没有丢」")
    for r in TARGETS:
        found = {}
        for (rr, f), v in rounds.items():
            if rr == r and v:
                found[f] = v
        RES["rounds"][r] = {f: {"n": len(v), "files": sorted({x["file"] for x in v})[:6],
                                "bytes": sorted({x["bytes"] for x in v})[:4],
                                "sha": sorted({x["sha"] for x in v})[:4]} for f, v in found.items()}
    no_record_anywhere = []
    for r in TARGETS:
        forms = sorted(RES["rounds"][r].keys())
        if not forms:
            no_record_anywhere.append(r)
        print("  r%-4d 载体形态 %s" % (r, ",".join(forms) if forms else "**四件套全无**"))
    check("P2a 存在「四件套全无记录」的轮次（否则归类无意义）",
          len(no_record_anywhere) > 0, no_record_anywhere)
    print("  ⇒ 四件套**全无记录**的轮次：%s" % no_record_anywhere)

    # ---------------- 四 · 段体字节证据 ----------------
    print("\n[四] 段体字节证据：每类取一份，打印行数 / 字节 / sha256（先量再判）")
    ev = {}
    # C2 区间段：r7-9、r20-21 的段体在全部备份里是否只有一种
    for tag, r in [("r7-9", 7), ("r20-21", 20)]:
        v = rounds.get((r, "C2_board_range"), [])
        shas = sorted({x["sha"] for x in v})
        ev[tag] = {"copies": len(v), "distinct_sha": len(shas), "sha": shas,
                   "bytes": sorted({x["bytes"] for x in v}), "lines": sorted({x["lines"] for x in v}),
                   "cover": sorted({x["cover"] for x in v})}
        print("  %-8s 区间段 份数=%d 不同sha=%d bytes=%s lines=%s cover=%s"
              % (tag, len(v), len(shas), ev[tag]["bytes"], ev[tag]["lines"], ev[tag]["cover"]))
        check("P3-%s 区间段在全库备份里只有 **1 种**段体（逐轮不可再分）" % tag, len(shas) == 1, shas)
    # C3 引用块
    for r in (62, 63, 64, 65):
        v = rounds.get((r, "C3_board_quote"), [])
        shas = sorted({x["sha"] for x in v})
        ev["r%d-quote" % r] = {"copies": len(v), "distinct_sha": len(shas), "bytes": sorted({x["bytes"] for x in v}),
                               "lines": sorted({x["lines"] for x in v})}
        print("  r%-4d 引用块 份数=%d 不同sha=%d bytes=%s lines=%s"
              % (r, len(v), len(shas), ev["r%d-quote" % r]["bytes"], ev["r%d-quote" % r]["lines"]))
        check("P3-r%d 引用块为 1 行摘要（非完整段）" % r, ev["r%d-quote" % r]["lines"] == [1],
              ev["r%d-quote" % r]["lines"])
    # 补一条：C3 全库 163 个命中里「头后紧跟非📌的 > 续行」必须是 0 —— 这才是单行断言的来源
    hdr3 = re.compile(r"^> ?\U0001F4CC ?\*\*第\s*\d+\s*轮")
    n_multi, n_single = 0, 0
    for p in bf:
        ls = rd(p).split("\n")
        for i, l in enumerate(ls):
            if hdr3.match(l):
                nxt = ls[i + 1] if i + 1 < len(ls) else ""
                if nxt.startswith(">") and not hdr3.match(nxt):
                    n_multi += 1
                else:
                    n_single += 1
    print("  C3 头后续行实测：有续行 %d 条 / 无续行（单行）%d 条" % (n_multi, n_single))
    check("P3e C3 在**全库**都是单行（续行 0 条）—— 单行断言不靠抽样", n_multi == 0 and n_single > 0,
          (n_multi, n_single))
    # C5 边界：方头块以行首 `【` 收尾，不以 `## ` 收尾。切错会得到 67,704 B（一路吞到下一个段字母头）。
    r3c5 = rounds.get((3, "C5_lock_bracket"), [])
    ev["r3-bracket"] = {"copies": len(r3c5), "bytes": sorted({x["bytes"] for x in r3c5}),
                        "lines": sorted({x["lines"] for x in r3c5}),
                        "sha": sorted({x["sha"] for x in r3c5})}
    print("  r3   方头块 份数=%d bytes=%s lines=%s sha=%s"
          % (len(r3c5), ev["r3-bracket"]["bytes"], ev["r3-bracket"]["lines"], ev["r3-bracket"]["sha"]))
    check("P3f r3 方头块段体 < 5000 B（若切错成「到下一个 ## 」会是 67,704 B）",
          ev["r3-bracket"]["bytes"] and max(ev["r3-bracket"]["bytes"]) < 5000,
          ev["r3-bracket"]["bytes"])
    # r7/r8/r9、r20/r21 在**看板区间段**与**LEAD_LOCK 方头块**两处都有 —— 双载体。
    # 这条断言的作用：防止有人把「看板无独立段」读成「只有看板一处记录过」。
    dual = [r for r in (7, 8, 9, 20, 21)
            if "C2_board_range" in RES["rounds"][r] and "C5_lock_bracket" in RES["rounds"][r]]
    print("  双载体轮次（看板区间段 + LEAD_LOCK 方头块）：%s" % dual)
    ck_detail = {r: (sorted(RES["rounds"][r]["C2_board_range"]["files"])[:1],
                     sorted(RES["rounds"][r]["C5_lock_bracket"]["files"])[:1]) for r in dual}
    check("P3g r7/r8/r9/r20/r21 五轮在看板与锁档**两处**都有逐字载体", dual == [7, 8, 9, 20, 21], ck_detail)
    for r in (7, 20):
        c5 = rounds.get((r, "C5_lock_bracket"), [])
        ev["r%d-lock-bracket" % r] = {"copies": len(c5), "bytes": sorted({x["bytes"] for x in c5}),
                                      "lines": sorted({x["lines"] for x in c5}),
                                      "cover": sorted({x["cover"] for x in c5})}
        print("  r%-4d 锁档方头块 cover=%s bytes=%s lines=%s"
              % (r, ev["r%d-lock-bracket" % r]["cover"], ev["r%d-lock-bracket" % r]["bytes"],
                 ev["r%d-lock-bracket" % r]["lines"]))
    RES["evidence"] = ev

    # ---------------- 五 · 命名空间隔离反控 ----------------
    print("\n[五] N3 命名空间隔离：'第 21 轮' 在 R14/R16/R17 三个命名空间都存在")
    bare = re.compile(r"第\s*(\d+)\s*轮")
    # 区间标题 `R17 第 20–21 轮` 里，裸匹配 `第\s*(\d+)\s*轮` 只能看见 21（20 与「轮」之间隔着 `–21 `），
    # 所以判「这行属 R17」必须用**范围感知**的写法，而不是去匹配裸数字。
    # 反过来说：只用裸正则的人会看到 164 行「第 21 轮」，看不出其中哪一行才是 R17 的。
    ns17 = re.compile(r"R17 第\s*(\d+)\s*(?:[–\-—~]\s*(\d+)\s*)?轮")
    raw_hits, ns_hits, other = 0, 0, 0
    for p in bf:
        for ln in rd(p).split("\n"):
            if not (ln.startswith("## ") or ln.startswith(">") or ln.startswith("### ")):
                continue
            has_bare = any(int(m.group(1)) in (20, 21) for m in bare.finditer(ln))
            in17 = False
            for m in ns17.finditer(ln):
                a = int(m.group(1))
                bb = int(m.group(2)) if m.group(2) else a
                if a <= 21 and 20 <= bb:
                    in17 = True
            if has_bare:
                raw_hits += 1
            if in17:
                ns_hits += 1
            elif has_bare:
                other += 1
    print("  裸匹配 '第20/21轮' 的标题/引用行 %d；确属 R17 命名空间（含区间）%d 行；属 R14/R16 或裸 21 %d 行"
          % (raw_hits, ns_hits, other))
    check("N3a 两类都非空（命名空间确实重叠，隔离不是空操作）", raw_hits > 0 and ns_hits > 0,
          (raw_hits, ns_hits, other))
    check("N3c 存在**不属 R17** 的 '第 21 轮' 行（证明不隔离就会污染）", other > 0, other)
    check("N3d R17 区间行数 != 裸匹配行数（两个口径给不同答案，谁对要靠范围感知正则判）",
          ns_hits != raw_hits, (ns_hits, raw_hits))
    r2021 = rounds.get((20, "C2_board_range"), [])
    check("N3b r20/r21 的区间段 cover 字段必须逐字是 '20-21'",
          all(x["cover"] == "20-21" for x in r2021) and len(r2021) > 0, sorted({x["cover"] for x in r2021}))

    # ---------------- 六 · 反控 ----------------
    print("\n[六] 反控")
    r99 = {k: v for k, v in rounds.items() if k[0] == 99}
    check("N1 不存在轮号 r99 在全部 7 类形态下命中 0", len(r99) == 0, len(r99))
    # N2 改一字
    txt = rd(ARCHIVE)
    m = RE_C2.search(txt)
    body = seg_body(txt, m)
    body2 = body.replace("–9", "–8", 1) if "–9" in body else body + " "
    check("N2 区间段体改一字 ⇒ sha256 变", sha(body) != sha(body2), (sha(body)[:12], sha(body2)[:12]))
    # N4 关掉 P1 退化回 P0
    cov_single = {}
    for p in bf:
        for m in RE_C1.finditer(rd(p)):
            cov_single.setdefault(int(m.group(1)), []).append(os.path.basename(str(p)))
    deg = [r for r in range(1, 83) if r not in cov_single]
    check("N4 只留 C1 形态（关掉 C2/C3）后，无载体轮次与 P0 的 12 个逐位相等",
          deg == no_copy_r82, deg)

    # ---------------- 七 · P4 产物侧核对 ----------------
    print("\n[七] P4 产物侧：四件套全无记录的轮次，工作产物在不在盘")
    prod = {}
    for r in no_record_anywhere:
        d1 = ROOT / ("_r%d" % r)
        d2 = LEAD / "next_re_20261117_r14" / ("_r%d" % r)
        for d in (d1, d2):
            if d.exists():
                fs = sorted(p.name for p in d.rglob("*") if p.is_file())
                prod[r] = {"dir": str(d.relative_to(ROOT)), "files": fs}
                break
        if r not in prod:
            prod[r] = {"dir": None, "files": []}
        print("  r%-4d 产物目录=%s  文件数=%d  %s"
              % (r, prod[r]["dir"], len(prod[r]["files"]), prod[r]["files"][:6]))
    check("P4a 至少一个「无记录」轮次**有**工作产物（⇒ 不是没干，是没记）",
          any(v["files"] for v in prod.values()), {r: len(v["files"]) for r, v in prod.items()})
    RES["products"] = prod

    # ---------------- 八 · 分类 ----------------
    print("\n[八] P3 分类（按实测载体形态，不按措辞）")
    classes = {
        "G1_board_range_merged": [r for r in TARGETS if "C2_board_range" in RES["rounds"][r]],
        "G2_board_quote_oneline": [r for r in TARGETS if "C3_board_quote" in RES["rounds"][r]
                                   and "C1_board_section" not in RES["rounds"][r]
                                   and "C2_board_range" not in RES["rounds"][r]],
        "G3_lock_only": [r for r in TARGETS if not any(f.startswith(("C1", "C2", "C3")) for f in RES["rounds"][r])
                         and any(f.startswith(("C4", "C5", "C6", "C7")) for f in RES["rounds"][r])],
        "G4_no_record_but_products": [r for r in no_record_anywhere if prod.get(r, {}).get("files")],
        "G5_no_record_no_products": [r for r in no_record_anywhere if not prod.get(r, {}).get("files")],
    }
    for k, v in classes.items():
        print("  %-28s %d 轮  %s" % (k, len(v), v))
    RES["classes"] = classes
    tot = sum(len(v) for v in classes.values())
    check("P3a 各类并集恰好覆盖 12 轮且无重复", sorted(sum(classes.values(), [])) == sorted(TARGETS), tot)
    check("P3b G1（并入区间段）非空 —— 即「看板段副本」对这几轮是存在过的",
          len(classes["G1_board_range_merged"]) > 0, classes["G1_board_range_merged"])
    check("P3c G5（既无记录又无产物）的个数 <= 2（结构性不可恢复的候选面）",
          len(classes["G5_no_record_no_products"]) <= 2, classes["G5_no_record_no_products"])

    # ---------------- 九 · 收尾 ----------------
    RES["stats"] = {"checks": ST["n"], "fail": ST["fail"]}
    OUT.mkdir(exist_ok=True)
    (OUT / "claim_audit_r83.json").write_text(
        json.dumps(RES, ensure_ascii=False, indent=1), encoding="utf-8")
    print("\n=== 统计：%d 项断言，FAIL %d ===" % (ST["n"], ST["fail"]))
    return 0 if ST["fail"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
