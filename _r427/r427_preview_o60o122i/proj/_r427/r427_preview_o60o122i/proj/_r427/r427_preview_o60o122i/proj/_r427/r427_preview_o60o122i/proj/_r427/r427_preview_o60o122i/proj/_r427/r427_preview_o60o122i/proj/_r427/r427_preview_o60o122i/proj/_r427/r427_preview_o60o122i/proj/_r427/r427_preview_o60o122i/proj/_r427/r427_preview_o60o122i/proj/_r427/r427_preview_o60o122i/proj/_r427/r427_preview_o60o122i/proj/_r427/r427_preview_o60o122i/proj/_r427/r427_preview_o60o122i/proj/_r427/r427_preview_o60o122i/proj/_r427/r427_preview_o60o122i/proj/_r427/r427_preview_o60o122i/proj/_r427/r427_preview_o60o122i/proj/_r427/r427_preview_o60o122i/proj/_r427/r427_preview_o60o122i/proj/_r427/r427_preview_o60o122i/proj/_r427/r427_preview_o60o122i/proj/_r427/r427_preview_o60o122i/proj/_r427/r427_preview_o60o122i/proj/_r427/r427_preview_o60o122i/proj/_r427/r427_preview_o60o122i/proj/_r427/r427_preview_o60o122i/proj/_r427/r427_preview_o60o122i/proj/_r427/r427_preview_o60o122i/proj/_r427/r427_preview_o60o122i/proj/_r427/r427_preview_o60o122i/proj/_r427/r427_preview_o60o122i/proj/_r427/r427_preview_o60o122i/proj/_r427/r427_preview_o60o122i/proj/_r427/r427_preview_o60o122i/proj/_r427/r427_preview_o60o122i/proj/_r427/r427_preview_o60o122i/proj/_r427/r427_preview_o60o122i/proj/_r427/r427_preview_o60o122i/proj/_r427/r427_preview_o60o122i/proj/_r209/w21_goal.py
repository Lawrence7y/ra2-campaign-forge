# -*- coding: utf-8 -*-
"""R209-s13 落盘 2/4：GOAL_THREE_TARGETS 追加 ## §1300（CR 保持 337）"""
import hashlib,time
ROOT='/home/t628/projects/ra2-campaign-forge'
F=ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md'
BAK=ROOT+'/R17_LEAD_BASELINE/GOAL_THREE_TARGETS_20261018.md.before_r209s13_%s.bak'%time.strftime('%Y%m%d_%H%M%S')
SEC = """
## §1300 · R209 第十三段：.data 四表 16 个消费者函数的语义定名 + tan 表参数订正 + 0x812000 注册表身份裁决

**A. 消费者函数集（16 个，重定）.** 上段报「20 站点 / 18 函数」两项均错。实测：sin `0x84f084`(10241) / asin `0x859094`(4097) / tan `0x85d0a4`(4097) / sqrt `0x8650bc`(16384) 四表在 `.text` 的引用站点 **23 个**（基址六种：sin、sin+1=`0x84f088`、asin、tan、tan+4096=`0x8610a4`、sqrt），分属 **16 个函数**，全部落在 `0x4cac40..0x4cb353`（**1811 B**）。

**B. 语义定名（逐函数数值复算，200 样本）.** `0x4cac40` sqrt / `0x4cb060` sqrt(`ret 4`)；`0x4cacb0` sin / `0x4cad00` cos；`0x4cb150` sin（奇枝基址 `0x84f088`）/ `0x4cb1a0` cos（同）；`0x4cad50` tan / `0x4cb320` tan（负支基址 `0x8610a4`）；`0x4cad80` asin / `0x4cadb0` acos；`0x4cb260` asin(`ret 4`) / `0x4cb290` acos(`ret 4`)。误差：sqrt 9.24e-04、sin 7.40e-04、cos 7.28e-04、tan 2.55e-01（极点邻域）、asin/acos 2.37e-03。

**C. 4 个整表重建器.** `0x4cb0e0` 重建 sin **10241** 项、`0x4cb200` 重建 asin **4097** 项、`0x4cb2c0` 重建 tan **4097** 项、`0x4caf20` 重建 sqrt 表两半。项数由循环上界常量硬算：`[0x84f084,0x859088)` / `[0x859094,0x85d098)` / `[0x85d0a4,0x8610a8)`。

**D. 🔴 tan 表参数订正.** `tan[i] = tan(i*2*pi/4096)`，`i=0..4096` 共 **4097 项**，第 0 项 = 0、第 4096 项 ≈ -2.45e-16 闭环。上段「首槽留空 / i>=1 / 共 4096 项」三条均作废。反控：步长误读成 `2*pi/8192` 时 0/255 项匹配。

**E. 截断源.** `0x7c5f00` = MSVC ftol（38 B / 12 条，`fnstcw` + `fistp qword` + `mov eax,[eax]`）；16 个函数中 13 个调用它，3 个 sqrt 走位运算。

**F. 0x812000 段身份.** 唯一注册点 `0x7cbdba`（宿主 `0x7cb550`，7 处直接 call，零 vtable 槽引用），两互补区间 `[0x815da8,0x815dbc)` 与 `[0x812000,0x815da4)` 合并 `[0x812000,0x815dbc)` = 15804 B / 3951 dword；注册例程 `0x7cbed3` 12 条 / 26 B 逐项 `call eax`（非空才调）；B 区填充签名 99.37% vs 随机基线 4.33%；段内 3944 项 **0 项**有直接 call 者。⇒ 运行期注册表，不是编译期可静态追溯的调用图节点（PE 入口 4 层内不可达）。

**G. 判据与跨家族.** `_r209/m119` **28 断言 / 0 FAIL**（12 条语义 + 6 条常量正控 + 3 条重建项数 + 6 条反控 + 1 条第二出口）；`m116` 6/0；`m95` 9/0。执行员 **#652**（hy4 / 22 回合 / 5.55 分 / 无 OVERTIME）succeeded；审计 **#653**（deepseek / 35 回合 / 16.62 分 / 有 OVERTIME，预算 8.0 分）TRUE 6 / PARTIAL 3 / FALSE 1，A2+A3 两条经主会话复算采纳（对应自错 E6/E7）。

**H. 自错 5 条（0 进结论）.** E5 m83 入口集被 sqrt 表 dword 污染；E6 m81 漏收 3 处偏移基址站点；E7 填充段口径漏 `0x4cb150`；E8 分块解码失步；E9-E12 语义建模四次抽错。

**I. 下轮优先.** ① `0x812004` 注册表注册后按序遍历者（需动态）；② `0x4cb150`/`0x4cb1a0`/`0x4cb320` 上游调用者与所属类；③ 四个重建器的启动时机（`.text` 零引用）；④ 23 站点之外，`.rdata` 内是否还有以「基址 + 变址」形式间接访问四表的站点。
"""
d=open(F,'rb').read()
assert d.count(b'\r')==337, d.count(b'\r')
lf0=d.count(b'\n'); b0=len(d)
sec=SEC.encode('utf-8'); assert b'\r' not in sec
with open(BAK,'xb') as f: f.write(d)
open(F,'ab').write(sec)
rb=open(F,'rb').read()
print('CR',rb.count(b'\r'),'LF',lf0,'->',rb.count(b'\n'),'bytes',b0,'->',len(rb))
assert rb.count(b'\r')==337, rb.count(b'\r')
assert rb.startswith(d)
print('READBACK OK sha',hashlib.sha256(rb).hexdigest()[:16])
