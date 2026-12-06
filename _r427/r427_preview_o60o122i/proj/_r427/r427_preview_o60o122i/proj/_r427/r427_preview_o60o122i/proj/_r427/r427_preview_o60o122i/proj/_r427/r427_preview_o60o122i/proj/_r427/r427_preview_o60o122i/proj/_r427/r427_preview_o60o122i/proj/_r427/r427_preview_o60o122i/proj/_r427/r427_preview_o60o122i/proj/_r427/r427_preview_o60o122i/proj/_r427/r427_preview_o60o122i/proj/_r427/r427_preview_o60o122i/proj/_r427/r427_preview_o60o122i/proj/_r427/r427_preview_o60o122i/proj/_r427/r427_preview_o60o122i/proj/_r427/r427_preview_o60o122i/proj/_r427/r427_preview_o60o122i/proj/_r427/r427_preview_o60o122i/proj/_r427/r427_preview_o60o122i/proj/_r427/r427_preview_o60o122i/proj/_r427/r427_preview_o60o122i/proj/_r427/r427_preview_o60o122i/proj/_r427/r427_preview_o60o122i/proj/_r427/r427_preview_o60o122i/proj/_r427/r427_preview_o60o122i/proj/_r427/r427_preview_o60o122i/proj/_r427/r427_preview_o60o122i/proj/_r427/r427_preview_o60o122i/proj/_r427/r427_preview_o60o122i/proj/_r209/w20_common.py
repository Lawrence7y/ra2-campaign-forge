# -*- coding: utf-8 -*-
"""R209-s13 落盘 1/4：R14_COMMON 追加 ## 2.250（全 LF，CR 保持 1081）"""
import hashlib,time,os
ROOT='/home/t628/projects/ra2-campaign-forge'
F=ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md'
BAK=ROOT+'/R17_LEAD_BASELINE/R14_COMMON.md.before_r209s13_%s.bak'%time.strftime('%Y%m%d_%H%M%S')
SEC = """
## 2.250 · R209 第十三段：.data 数学表族 16 个消费者函数（sin/cos/tan/asin/acos/sqrt 定名 + 4 个整表重建器）与 0x812000 段身份裁决

**1. 消费者函数 16 个（不是 18，也不是 15）.** 四张数学表（sin `0x84f084` 10241 项 / asin `0x859094` 4097 项 / tan `0x85d0a4` 4097 项 / sqrt `0x8650bc` 16384 项）在 `.text` 共 **23 个引用站点**（不是 20），分属 **16 个函数**，全部落在 `0x4cac40..0x4cb353`（**1811 B**）一簇：

| 地址 | 语义 | 条数 | 跨度 | 站点 |
|---|---|---|---|---|
| `0x4cac40` | sqrt(x) | 32 | 110 B | sqrt@`0x4cac99` |
| `0x4cacb0` | sin(x) | 22 | 66 B | sin@`0x4cacea` |
| `0x4cad00` | cos(x) | 24 | 73 B | sin@`0x4cad41` |
| `0x4cad50` | tan(x) | 12 | 44 B | tan@`0x4cad74` |
| `0x4cad80` | asin(x) | 9 | 34 B | asin@`0x4cad98` |
| `0x4cadb0` | acos(x) | 10 | 40 B | asin@`0x4cadc8` |
| `0x4caf20` | sqrt 表重建器 | 92 | 314 B | sqrt@`0x4caf97` / `0x4cb027` |
| `0x4cb060` | sqrt(x)（`ret 4`） | 33 | 120 B | sqrt@`0x4cb0c1` |
| `0x4cb0e0` | sin 表重建器 | 36 | 112 B | sin@`0x4cb0ea`(imm) / `0x4cb12f` |
| `0x4cb150` | sin(x)（奇枝基址 `0x84f088`） | 21 | 67 B | sin+1@`0x4cb189` / sin@`0x4cb193` |
| `0x4cb1a0` | cos(x)（奇枝基址 `0x84f088`） | 23 | 74 B | sin+1@`0x4cb1e0` / sin@`0x4cb1ea` |
| `0x4cb200` | asin 表重建器 | 24 | 86 B | asin@`0x4cb20a` / `0x4cb233` |
| `0x4cb260` | asin(x)（`ret 4`） | 9 | 36 B | asin@`0x4cb278` |
| `0x4cb290` | acos(x)（`ret 4`） | 10 | 42 B | asin@`0x4cb2a8` |
| `0x4cb2c0` | tan 表重建器 | 26 | 90 B | tan@`0x4cb2ca` / `0x4cb2f9` |
| `0x4cb320` | tan(x)（负支基址 `0x8610a4`） | 11 | 41 B | tan+4096@`0x4cb33f` / tan@`0x4cb349` |

**2. 三条共用算法模板（实测）.** ① sin/cos 模板：`ftol(x*2607.5945)` → `sar 1` → `and 0x80001fff` → 两段 `dec/or 0xffffe000/inc` 折叠 → sin 侧负支 `+0x2000`、cos 侧正支 `+0x800` / 负支 `+0x2800` → `test cl,1` 时索引 `+1`（带 `cmp 0x1fff` 或 `0x27ff` 上界保护）→ `fld [eax*4+TBL]`。② tan 模板：`ftol(x*651.89864690440334)` → `and 0x80000fff` → 折叠 → 负支 `+0x1000`；`0x4cb320` 把 `+0x1000` 换成基址 `+0x4000`（**数学等价**，已数值验证）。③ asin/acos 模板：`(x+1)*(-2048)` → `ftol` → `shl 2` → `fld [0x859094-eax]`；acos 再加 `fsubr pi/2`（`0x7e2820` = 1.5707963267948966）。

**3. 截断源 `0x7c5f00` = MSVC ftol.** 38 B / 12 条：`fnstcw [esp]` → `mov edx,[esp]` → `and edx,0xffff` → `cmp edx,[0x822d80]` → `fistp qword [eax]` → `mov eax,[eax]`。全 16 个函数中 **13 个** `call 0x7c5f00`（唯 3 个 sqrt 实现走位运算不调用）。

**4. 4 个整表重建器项数（硬算循环上界，非模拟）.** sin `0x4cb0e0`：`[0x84f084,0x859088)` = **10241** 项；asin `0x4cb200`：`[0x859094,0x85d098)` = **4097** 项；tan `0x4cb2c0`：`[0x85d0a4,0x8610a8)` = **4097** 项；sqrt `0x4caf20`：同表两半（上段 QZR2 已定 16384/16384 幂等）。

**5. 🔴 tan 表参数订正（作废 R209 第十二段 QZR5 两条表述）.** 实测 `tan[i] = tan(i * 2*(2*pi/8192)) = tan(i*2*pi/4096)`，`i=0..4096` 共 **4097 项**；第 0 项 = `tan(0) = 0`、第 4096 项 = `tan(2*pi) ≈ -2.45e-16` 闭环。故「首槽留空、`i>=1` 才是 `tan(2*pi*i/8192)`」与「共 4096 项」**均错**。分辨力反控：步长误读成 `2*pi/8192` 时 **0/255** 项匹配。4097 项中仅极点邻域 `i=1024`/`i=3072` 相对误差 **3.30e-05**，其余 <2e-6。四表空隙实测 **12 / 12 / 16404 B**。

**6. 0x812000 段身份 = 运行期函数注册表（不是编译期静态可调）.** 唯一注册点 `0x7cbdba..0x7cbddb`（宿主 `0x7cb550`，不在任何 `.rdata/.data` dword 槽，被 7 处直接 `call`：`0x59605a`/`0x596077`/`0x777e82`/`0x77dc40`/`0x77dc54`/`0x7b4b2b`/`0x7b5847`），给出两个**互补**区间 `[0x815da8,0x815dbc)`（4 项 + 1 哨兵）与 `[0x812000,0x815da4)`（3944 项 + 1 哨兵），合并 `[0x812000,0x815dbc)` = **15804 B / 3951 dword**。注册例程 `0x7cbed3` 定体 **12 条 / 26 B**：对 `[lo,hi)` 每 4 B 取 dword，`test eax,eax` 非空才 `call eax`。填充签名：B 区 **3920/3945 = 99.37%**、A 区 **0/5 = 0%**、随机 `.text` 基线 **4.33%**。段内 3944 项中 **0 项**有直接 `call` 者（随机基线 7/3944 = 0.18%）⇒ 全部只经注册表间接调用。

**7. 自错 5 条（全部 0 进结论）.** E5 m83 的入口集把数据表内 dword 也收进来（sin/asin/tan 表 6914 项 + sqrt 表 16384 项），导致 `0x4cace3`/`0x4caf64`/`0x4cb1e4` 被误判为函数入口；E6 m81 只扫 4 个基址，漏掉 `0x84f088` 与 `0x8610a4` 两个偏移基址共 **3 个站点**；E7「>=2 连续 CC/90」边界口径漏掉 `ret` 后无填充直接接的 `0x4cb150`；E8 分块解码（>=1 字节 CC/90 切块）块首落在指令中途会失步，只找到 15/17 站点；E9/E10/E11/E12 语义建模四次抽错（双分支参数化、tan 负支判据、恒用 +4 基址、tan 两个出口的基址等价性）。

**8. 判据.** `_r209/m116` 6 断言（0 FAIL）+ `m117`（口径探路，4 FAIL 已作废）+ `m118`（同，已作废）+ `m119` **28 断言 / 0 FAIL** + `m113` 7/1 + `m95` 9/0 + `m94` 9/1 + `m92` 8/2 + `m89` 7/2 + `m86` 3/3 + `m100` 4/2。执行员 **#652**（hy4 / 22 回合 / **5.55 分** / 无 OVERTIME / succeeded）；审计 **#653**（deepseek / 35 回合 / **16.62 分** / **有 OVERTIME**（预算 8.0 分）/ succeeded）**TRUE 6 / PARTIAL 3 / FALSE 1**，其中 A2「15 项里只有 9 个非入口」与「漏收 3 处偏移基址站点」两条**经主会话复算成立并采纳**（即上面的 E6/E7），A3 的「36 应记 12」数字订正亦采纳。

**9. 未取得.** ① `0x812004` 注册表 3944 项注册后由谁按序遍历（注册自身在 PE 入口 4 层调用图内不可达，需动态取证）；② `0x4cb150`/`0x4cb1a0`/`0x4cb320` 三个「半枝/负支基址」消费者的上游调用者与所属类；③ 13 个 `call 0x7c5f00` 的消费者是否有 `ftol` 之外的第二截断路径；④ `0x4caf20`/`0x4cb0e0`/`0x4cb200`/`0x4cb2c0` 四个重建器的启动时机（`.text` 零引用，只可能由 CRT 或 DllMain 触发）。
"""
d=open(F,'rb').read()
assert d.count(b'\r')==1081,(d.count(b'\r'))
lf0=d.count(b'\n'); b0=len(d)
sec=SEC.encode('utf-8'); assert b'\r' not in sec
with open(BAK,'xb') as f: f.write(d)
open(F,'ab').write(sec)
rb=open(F,'rb').read()
print('CR',rb.count(b'\r'),'LF',lf0,'->',rb.count(b'\n'),'bytes',b0,'->',len(rb))
assert rb.count(b'\r')==1081, rb.count(b'\r')
assert rb.startswith(d)
print('READBACK OK sha',hashlib.sha256(rb).hexdigest()[:16])
