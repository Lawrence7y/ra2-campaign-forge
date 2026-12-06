# -*- coding: utf-8 -*-
"""R209-s13 落盘 3/4：LEAD_LOCK 追加下一字母段 QZS（CR 保持 137）"""
import hashlib,time
ROOT='/home/t628/projects/ra2-campaign-forge'
F=ROOT+'/lead/LEAD_LOCK'
BAK=ROOT+'/R17_LEAD_BASELINE/LEAD_LOCK.before_r209s13_%s.bak'%time.strftime('%Y%m%d_%H%M%S')
SEC = """
═════════════════════════════════════════════════════════════════════════════
QZS · R209 第十三段（2026-11-29）· .data 四表 16 个消费者函数语义定名 + tan 表 4097 项订正 + 0x812000 注册表身份裁决
═════════════════════════════════════════════════════════════════════════════

**QZS1. 消费者函数 = 16 个（上段「18」与中段「15」均作废）.**
六种基址（sin `0x84f084`、sin+1 `0x84f088`、asin `0x859094`、tan `0x85d0a4`、tan+4096 `0x8610a4`、sqrt `0x8650bc`）
在 `.text` 的引用站点共 **23 处**（上段报 20，漏 3：`0x4cb18c`/`0x4cb1e3`/`0x4cb342`），分属 **16 个函数**，
全在 `0x4cac40..0x4cb353`（**1811 B**）：`0x4cac40`/`0x4cacb0`/`0x4cad00`/`0x4cad50`/`0x4cad80`/`0x4cadb0`/
`0x4caf20`/`0x4cb060`/`0x4cb0e0`/`0x4cb150`/`0x4cb1a0`/`0x4cb200`/`0x4cb260`/`0x4cb290`/`0x4cb2c0`/`0x4cb320`。

**QZS2. 语义定名（200 样本数值复算，全 PASS）.**
sqrt：`0x4cac40`（无 `ret 4`）、`0x4cb060`（`ret 4`）—— 拆 IEEE754 尾数 + 指数折半 + `0x8650bc` 定点表；最大绝对误差 **9.24e-04**。
sin：`0x4cacb0`（基址 `0x84f084`）、`0x4cb150`（奇枝基址 `0x84f088`）；最大绝对误差 **7.40e-04**。
cos：`0x4cad00`（正支 `+0x800` / 负支 `+0x2800`）、`0x4cb1a0`（同 + 奇枝基址 `+4`）；最大绝对误差 **7.28e-04**。
tan：`0x4cad50`（负支 `+0x1000`）、`0x4cb320`（负支改基址 `+0x4000`，**数学等价**，已数值验证）；最大绝对误差 **2.55e-01**（极点邻域）。
asin/acos：`0x4cad80`/`0x4cadb0`（无 `ret 4`）、`0x4cb260`/`0x4cb290`（`ret 4`）；`(x+1)*(-2048)` → `ftol` → `shl 2` → `[0x859094-eax]`，acos 再 `fsubr pi/2`（`0x7e2820`）；最大绝对误差 **2.37e-03**。

**QZS3. 4 个整表重建器（循环上界硬算）.** sin `0x4cb0e0` → `[0x84f084,0x859088)` = **10241** 项；asin `0x4cb200` → `[0x859094,0x85d098)` = **4097** 项；tan `0x4cb2c0` → `[0x85d0a4,0x8610a8)` = **4097** 项；sqrt `0x4caf20` → 同表两半。**执行员 #652 报 tan 4096 项，判 PARTIAL**。

**QZS4. 🔴 tan 表参数订正（作废 QZR5 两条）.** `tan[i] = tan(i*2*pi/4096)`，`i=0..4096` 共 **4097 项**；`tan[0]=0`、`tan[4096] ≈ -2.45e-16` 闭环。上段「首槽留空、`i>=1` 才是 `tan(2*pi*i/8192)`」「共 4096 项」均删。反控：步长误读成 `2*pi/8192` 时 **0/255** 项匹配；极点邻域 `i=1024`/`3072` 相对误差 **3.30e-05**，其余 <2e-6。四表空隙 **12/12/16404 B**。

**QZS5. 截断源 `0x7c5f00` = MSVC ftol.** 38 B / 12 条（`fnstcw [esp]` → `cmp` 控制字 → `fistp qword` → `mov eax,[eax]`）；16 个消费者中 **13 个**调用它，3 个 sqrt 走位运算。

**QZS6. 0x812000 段 = 运行期函数注册表.** 唯一注册点 `0x7cbdba..0x7cbddb`，宿主 `0x7cb550`（零 vtable 槽引用，7 处直接 `call`：`0x59605a`/`0x596077`/`0x777e82`/`0x77dc40`/`0x77dc54`/`0x7b4b2b`/`0x7b5847`）。两区间 **互补**：`[0x815da8,0x815dbc)`（4 项 + 1 哨兵，填充签名 0/5）与 `[0x812000,0x815da4)`（**3944 项** + 1 哨兵，签名 **3920/3945 = 99.37%**），合并 `[0x812000,0x815dbc)` = **15804 B / 3951 dword**。注册例程 `0x7cbed3` 12 条 / 26 B：逐 dword `test eax,eax` 非空则 `call eax`。段内 3944 项 **0 项**有直接 `call` 者（随机基线 7/3944 = 0.18%）⇒ 只经注册表间接调用；PE 入口 `0x7cd80f` 4 层调用图内**不可达**。

**QZS7. 自错 5 条（0 进结论）.** E5 m83 入口集把 sin/asin/tan 表 6914 项与 sqrt 表 16384 项 dword 当入口 ⇒ `0x4cace3`/`0x4caf64`/`0x4cb1e4` 误判；E6 m81 只扫 4 基址漏 3 站点；E7 填充段口径漏 `0x4cb150`；E8 分块解码（>=1 B CC/90）块首落指令中途失步；E9-E12 语义建模四次抽错（双分支参数化 / tan 负支判据 / 恒用 `+4` 基址 / tan 双出口基址等价）。

**QZS8. 判据与跨家族.** `_r209/m119` **28 断言 / 0 FAIL**；`m116` 6/0；`m95` 9/0；`m94` 9/1；`m92` 8/2；`m89` 7/2；`m86` 3/3；`m100` 4/2。执行员 **#652**（hy4 / 22 回合 / **5.55 分** / 无 OVERTIME / succeeded）；审计 **#653**（deepseek / 35 回合 / **16.62 分** / **有 OVERTIME**（预算 8.0 分）/ succeeded）**TRUE 6 / PARTIAL 3 / FALSE 1**，A2「15 项里只有 9 个非入口」与「漏 3 处偏移基址站点」经主会话 `m113`/`m116` 复算成立并采纳（即 E6/E7），A3「36 应记 12」数字订正亦采纳。`gamemd.exe` sha256 前缀 `73201cc0…3476`。

**QZS9. 资源纪律.** 全程未对整段 `.text` 开 `md.detail=True`；全段扫描走 `disasm_lite` 或分块，仅命中地址 `count=1` 定体；`m102_clean.py` 慢速进程按**精确 PID** 终止（`pkill -f` 误伤自身 shell 一次，如实记录并改用 PID 与改文件名）；收口前确认无孤儿进程。

**QZS10. 未取得.** ① `0x812004` 注册表注册后由谁按序遍历；② `0x4cb150`/`0x4cb1a0`/`0x4cb320` 上游调用者与所属类；③ 13 个 `call 0x7c5f00` 消费者是否有第二截断路径；④ 四个重建器的启动时机（`.text` 零引用）。
"""
d=open(F,'rb').read()
assert d.count(b'\r')==137, d.count(b'\r')
lf0=d.count(b'\n'); b0=len(d)
sec=SEC.encode('utf-8'); assert b'\r' not in sec
with open(BAK,'xb') as f: f.write(d)
open(F,'ab').write(sec)
rb=open(F,'rb').read()
print('CR',rb.count(b'\r'),'LF',lf0,'->',rb.count(b'\n'),'bytes',b0,'->',len(rb))
assert rb.count(b'\r')==137
assert rb.startswith(d)
print('READBACK OK sha',hashlib.sha256(rb).hexdigest()[:16])
