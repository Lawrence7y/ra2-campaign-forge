# -*- coding: utf-8 -*-
"""R209-s13 落盘 4/4：STATUS_BOARD 追加第十三段（全 LF，CR 保持 0，总行数 <= 300）"""
import hashlib,time
ROOT='/home/t628/projects/ra2-campaign-forge'
F=ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md'
A=ROOT+'/lead/next_re_20261117_r14/BOARD_ARCHIVE.md'
BAK=ROOT+'/R17_LEAD_BASELINE/STATUS_BOARD.md.before_r209s13_%s.bak'%time.strftime('%Y%m%d_%H%M%S')
SEC = """
## 🟢 R17 第 209 轮 · 第十三段（2026-11-29）· .data 四表 16 个消费者函数语义定名（sin/cos/tan/asin/acos/sqrt + 4 个整表重建器）+ 🔴 tan 表 4096→4097 项订正 + 0x812000 段 = 运行期注册表

**取得（新事实 6 条 + 订正 3 条）.** ① **消费者 = 16 个函数 / 23 站点**（上段报「20 站点 / 18 函数」两项皆错）：六种基址（sin `0x84f084`、sin+1 `0x84f088`、asin `0x859094`、tan `0x85d0a4`、tan+4096 `0x8610a4`、sqrt `0x8650bc`）全部落在 `0x4cac40..0x4cb353`（**1811 B**）一簇。② **语义定名（200 样本数值复算全 PASS）**：sqrt `0x4cac40`/`0x4cb060`(ret 4) 误差 **9.24e-04**；sin `0x4cacb0`/`0x4cb150`(奇枝基址+4) **7.40e-04**；cos `0x4cad00`/`0x4cb1a0` **7.28e-04**；tan `0x4cad50`/`0x4cb320`(负支基址+0x4000，数学等价) **2.55e-01**（极点邻域）；asin `0x4cad80`/`0x4cb260`(ret 4)、acos `0x4cadb0`/`0x4cb290`(ret 4) **2.37e-03**。③ **三条共用模板**：sin/cos 用 `ftol(x*2607.5945)` → `sar 1` → `and 0x80001fff` → 两段折叠 → `+0x2000`/`+0x800`/`+0x2800` → `cl&1` 索引 +1；tan 用 `ftol(x*651.89864690440334)` → `and 0x80000fff` → `+0x1000` 或基址 `+0x4000`；asin/acos 用 `(x+1)*(-2048)` → `ftol` → `shl 2` → `[0x859094-eax]`，acos 另 `fsubr pi/2`(`0x7e2820`)。④ **截断源 `0x7c5f00` = MSVC ftol**：38 B / 12 条（`fnstcw` → `cmp` 控制字 → `fistp qword` → `mov eax,[eax]`），16 个消费者中 **13 个**调用它，3 个 sqrt 走位运算。⑤ **4 个整表重建器项数（循环上界硬算）**：sin `0x4cb0e0` **10241** 项、asin `0x4cb200` **4097** 项、tan `0x4cb2c0` **4097** 项、sqrt `0x4caf20` 两半。⑥ **`0x812000` 段 = 运行期注册表**：唯一注册点 `0x7cbdba`（宿主 `0x7cb550`，零 vtable 槽引用、7 处直接 call）给出两**互补**区间 `[0x815da8,0x815dbc)`（4 项+哨兵，签名 0/5）与 `[0x812000,0x815da4)`（**3944 项**+哨兵，签名 **3920/3945 = 99.37%** vs 随机基线 **4.33%**），合并 **15804 B / 3951 dword**；注册例程 `0x7cbed3` 12 条 / 26 B 逐 dword `test eax,eax` 非空才 `call eax`；段内 3944 项 **0 项**有直接 call 者、PE 入口 `0x7cd80f` 4 层调用图内不可达。

**🔴 订正 3 条.** **C1（tan 表参数）**：实测 `tan[i] = tan(i*2*pi/4096)`，`i=0..4096` 共 **4097 项**，第 0 项 = 0、第 4096 项 ≈ -2.45e-16 闭环 ⇒ 上段「首槽留空 / `i>=1` 才是 `tan(2*pi*i/8192)`」「共 4096 项」**三条全部作废**；反控：步长误读成 `2*pi/8192` 时 **0/255** 项匹配；四表空隙订正为 **12/12/16404 B**。**C2（消费者计数）**：上段「20 站点 / 18 函数」→ **23 站点 / 16 函数**（漏 `0x4cb18c`/`0x4cb1e3`/`0x4cb342` 三处偏移基址站点，且 `0x4cb150` 被填充段口径整段漏掉）。**C3（执行员偏差）**：#652 报「tan 重建 4096 项」判 **PARTIAL**（真值 4097）。

**自错 5 条 0 进结论.** E5 `m83` 入口集把 sin/asin/tan 表 6914 项与 sqrt 表 16384 项 dword 当函数入口 ⇒ `0x4cace3`/`0x4caf64`/`0x4cb1e4` 被误判（其「引用位置」`0x86f460/464/468` 全在 sqrt 表内，值逐项等于 sqrt 定点公式）；E6 `m81` 只扫 4 基址，漏 3 站点；E7 填充段（>=2 连续 CC/90）口径漏 `0x4cb150`；E8 分块解码（>=1 B CC/90）块首落指令中途会失步，只找到 15/17 站点；E9–E12 语义建模四次抽错（双分支参数化 / tan 负支判据 / 恒用 +4 基址 / tan 双出口基址等价性）。

**判据与跨家族.** `_r209/m119` **28 断言 / 0 FAIL**（12 语义 + 6 常量正控 + 3 重建项数 + 6 反控 + 1 第二出口）；`m116` 6/0；`m95` 9/0；`m94` 9/1；`m92` 8/2；`m89` 7/2；`m86` 3/3；`m100` 4/2。执行员 **#652**（hy4 / 22 回合 / **5.55 分** / 无 OVERTIME / succeeded）；审计 **#653**（deepseek / 35 回合 / **16.62 分** / **有 OVERTIME**（预算 8.0 分）/ succeeded）**TRUE 6 / PARTIAL 3 / FALSE 1**，其 A2「15 项里只有 9 个非入口」与「漏 3 处偏移基址站点」经主会话 `m113`/`m116` 复算成立并采纳（即 E6/E7），A3「36 应记 12」数字订正亦采纳。

**纪律.** 全程未对整段 `.text` 开 `md.detail=True`；全段扫描走 `disasm_lite` 或分块，仅命中地址 `count=1` 定体；慢速进程按**精确 PID** 终止（`pkill -f` 误伤自身 shell 一次，如实记录后改用 PID + 改文件名重跑）；收口前确认无孤儿进程。`gamemd.exe` sha256 前缀 `73201cc0…3476`。

**落盘.** R14_COMMON **§2.250** CR 保持 **1081**（2158694→2164883 B）；GOAL **§1300** CR 保持 **337**（5596425→5599680 B）；LEAD_LOCK **QZS** CR 保持 **137**（1667471→1672855 B）；本段 STATUS_BOARD CR 保持 **0**（开局 **263 行 >= 260** ⇒ **先归档最早两段**到 BOARD_ARCHIVE，263→228 行，ARCH CR 保持 **2952**，10811→10845 行）。

**下轮优先（业务）.** ① `0x812004` 注册表注册后由谁按序遍历（PE 入口 4 层不可达，需 win-main 动态派单）；② `0x4cb150`/`0x4cb1a0`/`0x4cb320` 三个「半枝/负支基址」消费者的上游调用者与所属类；③ 13 个 `call 0x7c5f00` 的消费者是否存在 `ftol` 之外的第二截断路径；④ 四个重建器的启动时机（`.text` 零引用，只可能由 CRT 或 DllMain 触发）。
"""
d=open(F,'rb').read()
assert d.count(b'\r')==0
lines=d.count(b'\n')
print('board lines before',lines)
sec=SEC.encode('utf-8'); assert b'\r' not in sec
with open(BAK,'xb') as f: f.write(d)
open(F,'ab').write(sec)
rb=open(F,'rb').read()
nl=rb.count(b'\n')
print('board lines after',nl,'CR',rb.count(b'\r'))
assert rb.count(b'\r')==0
assert nl<=300, nl
assert rb.startswith(d) and rb.endswith(sec)
print('READBACK OK sha',hashlib.sha256(rb).hexdigest()[:16])
ra=open(A,'rb').read()
print('ARCH CR',ra.count(b'\r'),'ARCH lines',ra.count(b'\n'))
assert ra.count(b'\r')==2952
