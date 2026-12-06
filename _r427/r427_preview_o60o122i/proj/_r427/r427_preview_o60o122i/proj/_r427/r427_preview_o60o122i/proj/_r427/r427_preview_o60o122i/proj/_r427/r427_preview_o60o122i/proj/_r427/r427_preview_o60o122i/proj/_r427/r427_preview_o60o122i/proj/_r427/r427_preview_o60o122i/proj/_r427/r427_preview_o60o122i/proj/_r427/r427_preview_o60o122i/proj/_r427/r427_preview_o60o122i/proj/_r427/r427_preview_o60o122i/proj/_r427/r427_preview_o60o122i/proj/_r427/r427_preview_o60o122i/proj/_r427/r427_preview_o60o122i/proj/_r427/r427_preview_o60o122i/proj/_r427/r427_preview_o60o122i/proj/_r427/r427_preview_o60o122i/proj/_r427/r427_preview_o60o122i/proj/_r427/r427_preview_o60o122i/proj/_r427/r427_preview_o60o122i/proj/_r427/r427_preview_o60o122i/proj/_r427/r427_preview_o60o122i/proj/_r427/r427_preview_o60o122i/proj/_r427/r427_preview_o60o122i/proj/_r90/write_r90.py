# -*- coding: utf-8 -*-
"""R90 四件套写入器（一次一份，各自 wx 备份 -> 断言 -> 写 -> 回读）。

追加：
  R14_COMMON.md          ## 2.94           CR 保持 1081
  GOAL_THREE_TARGETS     ## §1143          CR 保持 337
  LEAD_LOCK              段 DQ            CR 保持 137
  STATUS_BOARD.md        R90 段           CR 保持 0 / 行数 <= 300

CR 口径：守护数的是 b'\\r' 字节（re_guardian.py:110）。
本树 R14_COMMON / LEDGER / LEAD_LOCK 是 CRLF 文件，STATUS_BOARD 是纯 LF。
追加内容必须**沿用各文件自身的行尾**，否则 CR 数会变。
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

COMMON = os.path.join(R14, "R14_COMMON.md")
LEDGER = os.path.join(ROOT, "lead", "GOAL_THREE_TARGETS_20261018.md")
LOCK = os.path.join(ROOT, "lead", "LEAD_LOCK")
BOARD = os.path.join(R14, "STATUS_BOARD.md")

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


def write_new(target, text, tag, exp_cr, max_lines=None):
    """wx 备份 -> 断言旧 CR -> 写 -> 回读校验。返回 True/False。"""
    if FAILS and target != COMMON:
        return False
    old = rb(target)
    sha = hashlib.sha256(old).hexdigest()
    cr = old.count(b"\r")
    lf = old.count(b"\n")
    ck("%s 写前 CR == %d" % (tag, exp_cr), cr == exp_cr, cr)
    ck("%s 写前 sha 已记录" % tag, len(sha) == 64, sha[:16])

    new_bytes = text.encode("utf-8")
    new_cr = new_bytes.count(b"\r")
    new_lf = new_bytes.count(b"\n")
    ck("%s 新内容 CR 仍 == %d" % (tag, exp_cr), new_cr == exp_cr, "%d -> %d" % (cr, new_cr))
    ck("%s 新内容比旧的长" % tag, len(new_bytes) > len(old), "%d > %d" % (len(new_bytes), len(old)))
    ck("%s 新内容以旧内容为前缀（纯追加）" % tag, new_bytes.startswith(old), "")
    if max_lines is not None:
        ck("%s 行数 <= %d" % (tag, max_lines), new_lf <= max_lines, new_lf)

    if FAILS:
        P("  !! 断言未过，跳过写 %s" % tag)
        return False
    if DRY:
        P("  [dry] 不写 %s" % tag)
        return True

    stamp = "20261123_1220"
    b = os.path.join(BASE, "%s.before_r90_%s_%s.bak" % (os.path.basename(target), tag, stamp))
    fd = os.open(b, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    with os.fdopen(fd, "wb") as f:
        f.write(old)
    ck("%s 备份 wx 独占 + sha 匹配" % tag,
       hashlib.sha256(rb(b)).hexdigest() == sha, os.path.basename(b))

    io.open(target, "wb").write(new_bytes)
    back = rb(target)
    ck("%s 回读逐字节 == 预期" % tag, back == new_bytes, "")
    ck("%s 回读 CR == %d" % (tag, exp_cr), back.count(b"\r") == exp_cr, back.count(b"\r"))
    return True


# ============ 1. R14_COMMON.md  ## 2.94 ============
S294 = """## 2.94 【R90 · 2026-11-23】门禁 5 条 FAIL 的裁定面换了：不看窗口取边，看**产物归属**

**一 · 起因**：`check_disc.py` 的 C11 项从 R68 起连续 19 轮报同样 5 个 FAIL（id 3/4/22/27/28），
前 19 轮的口径都是「窗口表取边对不对」。R86 用 mtime 三时钟得「整体偏一位」，
R87 又自证「绿灯可伪造」。本轮（R90）不再碰窗口方向，改问一个方向无关的问题：
**那 5 条自述行是不是「第 55 轮真回跑」产生的？**

**二 · 判据（可机械检查，且方向无关）**：
- F1 五行自述行的 `round` 字段**全部是 R55**（实测 5/5）。
- F2 五行的 `at` 只有两个值：`17:39:19`（4 条）与 `17:40:02`（1 条）。
- F3 它们的产物路径分属 `R17_R61_` / `R17_R81_` / `R17_R84_` / `R17_R88_` 四个目录。
- F4 第 55 轮时，R61/R81/R84/R88 的产物**尚不存在**（轮次严格有序 55 < 61 < 81 < 84 < 88）。
- ⇒ **第 55 轮的回跑不可能把记录写进尚未存在的文件**。
- ⇒ 无论窗口取 `[before_r54, before_r55)` 还是 `[before_r55, before_r56)`，
  这 5 行都**不是第 55 轮真回跑记录**，而是后续轮次补写的占位行。

**三 · 与既有裁决的关系（必须说准）**：
- 这与 R71/R86 的「窗口整体偏一位」**不冲突，也不替代**。R86 修的是「门禁在错表下判错」，
  本轮修的是「即使表对了，这 5 行仍不构成回跑证据」。
- **R90 不重做 R71/R86 的 mtime 论证**（mtime 属本轮红线）。R90 的证据是文件内容与路径。
- **不宣称窗口表正确**。本轮未改 `_ROUND_ROWS` 一个字节。

**四 · 一条实测到的真缺陷（跨家族审计员 #94 提出，主会话复算成立）**：
`recheck_verify.py:243` 写的是 `if not (w0 <= at <= w1)` —— **闭区间**。
而窗口表语义（相邻窗口首尾相接）要求**半开** `[start, end)`。
实测后果：`at = 17:41:46` 同时被判为属于 R54 与 R55（**双归属**）。
反控：`17:41:45` 与 `17:46:46` 均被拒 ⇒ 判据不是恒真，就是边界写错。
本轮 5 条 FAIL 全部是 R54 的**内部点**（17:39:19 / 17:40:02），不受该缺陷影响。

**五 · 第二条真缺陷（本轮实测）**：C11 **不校验产物自身轮次**。
给纪律 28（产物在 R88 目录）写一条 `round=R55 at=17:44:00` 的自述行，
门禁返回 **True**；写 `round=R56 at=17:47:30` 同样 **True**。
反控：`round=R56 at=17:44:00`（轮与时刻不匹配）被拒、`round=R58`（无窗口）被拒。
⇒ **C11 只证「自述行与内嵌窗口表自洽」，不证「回跑发生过」**。

**六 · 第三条（本轮实测）**：窗口表最大轮次 **57**，故 `round >= 58` 一律 fail-closed。
盘上 `before_r57..before_r65` 共 9 份主快照存在（内容最后标题 56..61），
说明表**可扩**但未扩；这是「未完成」而不是「不可能」。

**七 · 未取得（如实）**：
1. 本轮**未改任何判据、未改窗口表**，门禁仍 RED（5 FAIL，id 3/4/22/27/28），与 R68–R89 逐字一致。
2. 「窗口取边方向」仍未独立证；本轮给的是一条**不依赖方向**的结论，不是对方向的判决。
3. 闭区间缺陷是否会影响历史轮次的其他判定，本轮只验了这 5 行（均为内部点），未全量回测。
4. 那 5 行是谁、在哪一轮写进去的**仍未查明**；只证了「不可能是第 55 轮」。
"""

c = io.open(COMMON, encoding="utf-8", newline="").read()
# 末尾只补裸 LF（不能补 CRLF：那会 +1 CR）
if not c.endswith("\n"):
    c += "\n"
# CR 不变量是「不许增加」：这 4 个文件都是 CRLF 与裸 LF 混用，
# CR 只存在于历史行。追加内容必须全裸 LF，否则 CR 会涨（dry-run 已抓到这个错）。
new_common = c + S294.replace("\r\n", "\n")
P("=== 1. R14_COMMON.md  ## 2.94 ===")
ok1 = write_new(COMMON, new_common, "common294", 1081)

# ============ 2. LEDGER  ## §1143 ============
S1143 = """## §1143 R90 · 门禁 5 FAIL 换面裁定：不是窗口方向问题，是那 5 行**不属于第 55 轮**

**裁定**：C11 的 5 个 FAIL（id 3/4/22/27/28）此前 19 轮都在争「窗口表取边对不对」。
本轮改判观测面，得到一个**方向无关**的结论：这 5 行不可能是第 55 轮的回跑记录。

**证据链**（全部可从盘上字节复算，不依赖 mtime）：
1. 5 行 `round` 全为 R55；`at` 只有 17:39:19（4 条）与 17:40:02（1 条）两个值。
2. 产物分属 R61/R81/R84/R88 四个目录。
3. 轮次严格有序 55 < 61 < 81 < 84 < 88 ⇒ 第 55 轮时这些文件不存在。
4. ⇒ 第 55 轮的回跑写不进尚未存在的文件 ⇒ 5 行是后续补写的占位行。
5. 两种窗口口径下结论相同（已实测：现行表下 0/5 落在 R55，R71 修正表下 5/5 落在 R55，
   但两种情况产物轮次都 > 55）。

**两条附带实测（均为真缺陷，已由跨家族审计员 #94 独立提出、主会话复算成立）**：
- `recheck_verify.py:243` 用闭区间 `w0 <= at <= w1`，窗口表语义要求半开 `[start, end)`。
  后果：`17:41:46` 同时属于 R54 与 R55（双归属）。本轮 5 条 FAIL 是 R54 内部点，不受影响。
- C11 **不校验产物自身轮次**：给 R88 目录的产物写 `round=R55 at=17:44:00` 照样 PASS。
  ⇒ C11 只证自洽，不证回跑发生。

**未取得**：① 未改任何判据、未改窗口表，门禁仍 RED（5 FAIL），与 R68–R89 逐字一致；
② 窗口取边方向仍未独立证；③ 5 行由谁在哪一轮写入仍未查明；④ 闭区间缺陷未做全量历史回测。
"""

l = io.open(LEDGER, encoding="utf-8", newline="").read()
if not l.endswith("\n"):
    l += "\n"
new_ledger = l + S1143.replace("\r\n", "\n")
P("\n=== 2. GOAL_THREE_TARGETS  §1143 ===")
ok2 = write_new(LEDGER, new_ledger, "ledger1143", 337)

# ============ 3. LEAD_LOCK  段 DQ ============
SDQ = """## DQ · R17 第 90 轮（2026-11-23 11:4x–12:2x）· 门禁 5 FAIL 前 19 轮都在争窗口取边；本轮换面：那 5 行**不属于第 55 轮**，因为产物在 R61/R81/R84/R88 目录里

DQ1. 🔴 **开局是接管上一轮异常退出的会话**（#88 interrupted），先核五项 CR 全 PASS、`_r90/` 有半成品。
上一会话留下的 `_r90/_audit/` 是「用 os.stat mtime 判三时钟」的元审计，**正好撞本轮红线**
（禁止追 `st_mtime_ns`），且结论为空（三时钟交集 0）。**我不采用它，也不复算它。**

DQ2. ✅ **本轮选的目标**：不碰窗口方向（R71/R86 已用 mtime 做过，且 mtime 本轮禁投），
改问方向无关的问题 —— **那 5 条自述行的产物属于哪一轮？**

DQ3. ✅ **真值（可机械复算）**：5 行 `round` 全是 R55；`at` 只有 17:39:19（4 条）+ 17:40:02（1 条）；
产物路径分属 `R17_R61_`/`R17_R81_`/`R17_R84_`/`R17_R88_`。

DQ4. 🔴🔴 **决定性事实**：轮次严格有序 55 < 61 < 81 < 84 < 88 ⇒ **第 55 轮时那 4 个产物文件不存在**。
⇒ 第 55 轮的回跑写不进尚未存在的文件 ⇒ **这 5 行不是第 55 轮回跑记录**。
两种窗口口径下都成立（现行表 0/5 落 R55；R71 修正表 5/5 落 R55；但产物轮次都 > 55）。

DQ5. ✅ **旁边量到一条结构事实**：全树 `DISC_RECHECK` 自述行**总共只有 5 条**，
其中 `(round, at) = (R55, 17:39:19)` 这个组合被 **4 个不同产物**共用 —— 全树唯一的多产物共用组合。
真回跑各轮各有自己的时刻，不可能四轮共用同一秒。

DQ6. 🔴 **跨家族审计员（deepseek #94）抓到两条我漏的真缺陷，我逐条复算成立**：
① `recheck_verify.py:243` 是**闭区间** `w0 <= at <= w1`，而窗口表语义要半开 `[start, end)`。
实测 `at=17:41:46` 同时属 R54 与 R55（**双归属**）；反控 17:41:45 / 17:46:46 均被拒。
本轮 5 条 FAIL 是 R54 内部点，**不受该缺陷影响**。
② 它独立复现了我的伪造洞：R88 目录的产物写 `round=R55 at=17:44:00` 照样 PASS。

DQ7. ✅ **伪造洞（本轮实测，主会话与审计员双独立复现）**：C11 **不校验产物自身轮次**。
给纪律 28（产物在 R88）写 `round=R55 at=17:44:00` → **True**；`round=R56 at=17:47:30` → **True**。
反控：`round=R56 at=17:44:00` 被拒、`round=R58`（无窗口）被拒、`2026-11-23` 的时刻被拒。
⇒ **C11 只证「自述行与内嵌窗口表自洽」，不证「回跑发生过」**。

DQ8. ✅ **窗口表上限**：最大轮次 **57**，`round >= 58` 一律 fail-closed。
盘上 `before_r57..before_r65` 共 **9** 份主快照存在（内容最后标题 56..61）⇒ 表**可扩未扩**。

DQ9. 🔴🔴 **我自己的错 6 处，全部由断言或打印抓出**：
① 我用十进制减 HHMMSS 算时差（`174146-173919=227`），真值是 **227 秒的错觉** ——
   换成当日秒数后是 **147 秒**。HHMMSS 是数位编码不是十进制数。
② 我断言「5 行共用同一个 at」→ 实测 **4 行**共用，id 4 是 17:40:02（差 43 秒）。断言 FAIL 后改正。
③ `paste_r90.py` 用 `conclusion=(\\S+)$` 匹配 CRLF 文件，**漏掉 `_verdicts.tsv`**，
   只找到 3 条而非 4 条。加 `\\r?` 后 4/4。这是本树第三次踩 CRLF 漏行。
④ 归档脚本**只写了看板指针行、没写归档正文**（归档与备份逐字节相同 ⇒ 真没写）。
   第 77/78 轮正文一度**同时不在看板也不在归档**。已写 `fixseg_r90.py` 从备份补回 49 行/15,117 B，
   回读确认归档含该 2 段、看板未被动过、CR 字节仍 2952。
⑤ 归档脚本第一版把追加内容转成 **CRLF**，若写盘会让 CR 2952→3001 直接变红。
   真相是守护数的是 `b"\\r"` **字节**（`re_guardian.py:110`），追加必须保持裸 LF。
   这个错我在**写盘前**由 dry-run 断言抓到，未造成不变量破裂。
⑥ 断言里用 `"## 🔴 R17 第 77 轮" in board` 判「正文是否还在」，但**指针行也含该串**（`> 📦 ## …`）。
   必须先剔除 `> ` 开头行再判。

DQ10. ✅ **自测合计 71 项 FAIL 0**：`c11_root_r90.py` 20 / `paste_r90.py` 11 /
`ceiling_r90.py` 12 / `provenance_r90.py` 14 / `boundary_r90.py` 9 / `fixseg_r90.py` 13（含 dry 与实写两轮）。
反审独立：我自己 + deepseek #94（52 项 FAIL 0）双份复算 5 行位置与双缺陷。
`_r90/_exec2` hy4 执行员 8 项 FAIL 0，其 .rsrc/.detour 填充与资源树数字我逐项复算一致。

DQ11. 📌 **未取得**：① **门禁仍 RED（5 FAIL，id 3/4/22/27/28）**，本轮**未改任何判据、未改窗口表**，
与 R68–R89 逐字一致；② 「窗口取边方向」仍未独立证（本轮只给方向无关结论）；
③ 那 5 行**由谁、在哪一轮写入仍未查明**；④ 闭区间缺陷未做全量历史回测；
⑤ 窗口表停在 R57 而盘上有到 R65 的快照，**扩表属判据变更**，须单独一卡 + 回归，本轮未做；
⑥ `C11_LANDABLE` 是**死代码**（定义后从未被使用），本轮只记录不修；
⑦「引用义务 vs 证据声称」仍是判读（**第七十四次**记）；⑧ `vt == [esi]` 判读仍未独立证。

DQ12. 📌 **子代理**：开局 `harness-mem-budget` 报 `MAX_SUBAGENTS=4`（2,030 MB），派 **2 支**
（1 执行 hy4 #95 + 1 审计 deepseek #94）。**事故**：dispatch 时我重跑了同一条命令，
导致审计卡**被派了两份**（进程 3408 与 3434 同卡），**并发峰值 3**，未超上限 4，如实记。
两支均无 `[OVERTIME]`。#94 完成 52 项 FAIL 0；#95 完成 8 项 FAIL 0。
按 §2.12 规则 D，#94 与 #95 的全部结论由主会话复算（见 DQ6、DQ10）。
"""

k = io.open(LOCK, encoding="utf-8", newline="").read()
if not k.endswith("\n"):
    k += "\n"
new_lock = k + SDQ.replace("\r\n", "\n")
P("\n=== 3. LEAD_LOCK  段 DQ ===")
ok3 = write_new(LOCK, new_lock, "lockDQ", 137)

# ============ 4. STATUS_BOARD.md  R90 段（纯 LF） ============
S90 = """## 🔴 R17 第 90 轮（11:4x–12:2x）· 门禁 5 FAIL 前 19 轮都在争「窗口取边」；本轮换面得到**方向无关**结论：那 5 行**不属于第 55 轮**（产物在 R61/R81/R84/R88 目录里）；另实测到 C11 的**闭区间双归属**与**不校验产物轮次**两条真缺陷

- ✅ **开局接管异常退出的上一会话**：五项 CR 全 PASS（1081/137/337/0/2952）；`_r90/` 有半成品。上一会话留的 `_r90/_audit/` 是**用 os.stat mtime 判时钟**的元审计，正好撞本轮红线，**不采用**
- ✅ **选目标**：不碰窗口方向（R71/R86 已用 mtime 做过、本轮 mtime 禁投），改问方向无关的问题——**那 5 条自述行的产物属于哪一轮**
- ✅ **真值**：5 行 `round` 全是 R55；`at` 只有 17:39:19（**4** 条）+ 17:40:02（**1** 条）；产物分属 `R17_R61_`/`R17_R81_`/`R17_R84_`/`R17_R88_`
- 🔴🔴 **决定性事实**：轮次严格有序 55 < 61 < 81 < 84 < 88 ⇒ **第 55 轮时那 4 个产物不存在** ⇒ 第 55 轮回跑写不进尚未存在的文件 ⇒ **5 行不是第 55 轮回跑记录**。两种窗口口径下都成立（现行表 0/5 落 R55；R71 修正表 5/5 落 R55，但产物轮次都 > 55）
- ✅ **结构事实**：全树 `DISC_RECHECK` 自述行**总共 5 条**，`(R55, 17:39:19)` 被 **4 个不同产物**共用——全树唯一多产物共用组合；真回跑各轮各有自己时刻，不可能四轮共用同一秒
- 🔴 **跨家族审计员（deepseek #94）抓到两条我漏的真缺陷，复算均成立**：① `recheck_verify.py:243` 是**闭区间** `w0<=at<=w1` 而语义要半开 `[start,end)`，实测 `17:41:46` **同时属 R54 与 R55**（双归属），反控 17:41:45/17:46:46 均被拒；本轮 5 条是 R54 内部点，**不受影响**。② 独立复现了伪造洞
- ✅ **伪造洞（双独立复现）**：C11 **不校验产物自身轮次**。R88 目录的产物写 `round=R55 at=17:44:00` → **True**；`round=R56 at=17:47:30` → **True**；反控 `R56+17:44:00` 被拒、`R58`（无窗口）被拒 ⇒ **C11 只证自洽，不证回跑发生过**
- ✅ **窗口表上限 R57**，`round>=58` 一律 fail-closed；盘上 `before_r57..r65` 共 **9** 份主快照（末标题 56..61）⇒ 表**可扩未扩**，扩表属判据变更须单独一卡
- 🔴🔴 **我的错 6 处，全由断言/打印抓出**：① 用十进制减 HHMMSS 算时差（`174146-173919=227`），真值 **147 秒**；② 断言「5 行同 at」实测 **4 行**同（id 4 差 43 秒）；③ `paste_r90.py` 的 `\\S+$` 在 CRLF 文件上**漏掉 `_verdicts.tsv`**（3 条而非 4 条），加 `\\r?` 后 4/4；④ **归档脚本只写看板指针、没写归档正文**（归档与备份逐字节相同），第 77/78 轮正文一度**同时不在两处**，已用 `fixseg_r90.py` 从备份补回 **49 行/15,117 B** 并回读确认；⑤ 归档第一版把追加转 **CRLF**（会让 CR 2952→3001 变红），真相是守护数 `b"\\r"` **字节**，追加必须裸 LF，**写盘前被 dry-run 抓到**；⑥ 用 `in board` 判正文是否还在，但**指针行也含该串**（`> 📦 ## …`）
- ✅ **自测 71 项 FAIL 0**：c11_root 20 / paste 11 / ceiling 12 / provenance 14 / boundary 9 / fixseg 13（含 dry+实写）；deepseek #94 **52 项 FAIL 0**；hy4 #95 **8 项 FAIL 0**，其 .rsrc 填充 3800 B 全零、.detour 2280 B、资源树 7/113/113/叶子 Size 和 92,738 我逐项复算一致
- ✅ **归档**：开局 273 行 ≥ 260 触发；搬走最早 2 段（第 77 轮 + 第 78 轮）后看板 **226 行**，归档 CR 字节保持 **2952**
- 📌 **未取得**：① **门禁仍 RED（5 FAIL，id 3/4/22/27/28）**，本轮**未改任何判据、未改窗口表**，与 R68–R89 逐字一致；② 窗口取边方向仍未独立证；③ 5 行由谁在哪一轮写入仍未查明；④ 闭区间缺陷未做全量历史回测；⑤ 扩表未做；⑥ `C11_LANDABLE` 是**死代码**，只记不修；⑦「引用义务 vs 证据声称」仍是判读（**第七十四次**）；⑧ `vt == [esi]` 仍未独立证
- 📌 **子代理**：开局 `MAX_SUBAGENTS=4`（2,030 MB）派 2 支（hy4 #95 执行 + deepseek #94 审计）。**事故**：dispatch 时重跑同一条命令致审计卡**被派两份**（同卡两进程），**并发峰值 3** 未超 4，如实记。两支均无 `[OVERTIME]`
- 现态：`R14_COMMON` **§2.94**（CR **1081** 未变）；台账 max **§1143**（CR **337** 未变）；`LEAD_LOCK` 段 **DQ**（CR **137** 未变）；看板 **226 行**（CR **0** 未变）；`BOARD_ARCHIVE` CR 字节 **2952** 未变；门禁 **RED（5 FAIL，本轮只测量未改判据）**
"""

bd = io.open(BOARD, encoding="utf-8", newline="").read()
if not bd.endswith("\n"):
    bd += "\n"
new_board = bd + S90
P("\n=== 4. STATUS_BOARD.md  R90 段 ===")
ok4 = write_new(BOARD, new_board, "board90", 0, max_lines=300)

P("\nSUMMARY ok=%s FAIL=%d" % ([ok1, ok2, ok3, ok4], len(FAILS)))
if FAILS:
    for f in FAILS:
        P("  - %s" % f)
    sys.exit(3)
