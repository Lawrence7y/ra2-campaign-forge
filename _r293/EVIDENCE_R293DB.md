# R293DB 静态本体证据 — 零容量宿主字段重置与 allocator 写回语义

## 0 开局问题与判据

承接 R294：0x5d89f0 六个静态调用站点均传 capacity=0、count=0，但两个代表站点 0x5d5f62 与 0x5d79f0 的宿主语义未定；0x5d86d0 中 allocator 0x7c8e17 返回后字段与派生容量 setter 0x5d8730 的 +0x10 producer 未闭合。

Q1：两个零容量调用站点是构造式重置、rebind-only，还是仅清零？H1 构造式重置要求宿主在调用前后把已知 vptr 值写入全局头 0xabfda0 并写 count/capacity 字段；H2 rebind-only 要求宿主只装 ecx、不写四字段；H3 清零要求只写 count/capacity 零而不写 vptr。区分观察是 0x5d5f3d/0x5d79f5 的 edi 立即值是否流到 [0xabfda0]，以及是否出现 0xabfda4/0xabfdb0/0xabfdb4 写。

Q2：0x5d86d0 在 0x5d8704 call 0x7c8e17 后是 allocator 返回值写回加容量元数据，还是纯 vptr 交换？H1 要求 eax 写回对象字段且有独立容量写；H2 要求除 vptr 外无字段写。+0x10 producer 子问：H1 要求同对象族存在静态直接写，H2 要求只有读或无 producer。区分观察是 0x5d870c 的 eax 写回、0x5d8719/0x5d8720 元数据写，以及 0x5d8730/0x5d8590 对 +0x10 的读写形态。

## 1 子代理交付

- task 1360，hy4flash-free/exec，卡 r293db_a_zero_capacity_hosts.md，申请 80 轮，实跑 12 轮 / 4.45 分，无 OVERTIME。产物 _r293/r293db_cardA/cardA.py（16809 字节，sha 23aff98c1976fdec）与 cardA.txt（361 行，sha 747b89d5b25b8940）。结论：两站点均 H1 构造式重置，精确符号名不可证。脚本第 443 行含一个反引号字符，仅为自检查找源码字面量；输出反引号为 0。
- task 1361，hy4flash-free/exec，卡 r293db_b_alloc_field_semantics.md，申请 80 轮，实跑 14 轮 / 3.03 分，无 OVERTIME。产物 _r293/r293db_cardB/cardB.py（13204 字节，sha 8aacd44b4dfaeb74）与 cardB.txt（260 行，sha 73ad1b5da8071f4e）。结论：allocator 写回加容量元数据 H1；+0x10 producer H1。
- task 1362，deepseek/audit，卡 r293db_c_audit.md，50 轮上限。后台 wait 在 600 秒前台超时后转后台继续运行；截至本证据落盘仍在运行，未取得可采信的审计结论文本，按规则 D 一律不采信未回收结果，只采用主会话复算。审计员在 600 秒前台 wait 超时后转后台，截至收口仍在运行，按规则 D 一律不采信其未回收结论；轮次与是否 OVERTIME 待守护记录，本轮证据不依赖该审计。

## 2 主会话独立复算

脚本 _r293/lead_recalc.py，38/38 PASS，0 FAIL。语料 _r281_lead/insn.tsv sha256 前缀 3677ef4c1fca8792、1392706 行；gamemd.exe sha256 前缀 73201cc021497c95；所有锚点 TSV 与 PE 原始字节一致；未对整段 .text 开 detail=True。

Q1 复算：
- 直接 E8 到 0x5d89f0 六站点：0x5d5f62、0x5d6048、0x5d609b、0x5d617c、0x5d61cf、0x5d79f0；0x5d8a25 直接 E8 为 0；0x5d86d0 直接 E8 仅 0x5d7d08。
- 宿主 A 0x5d5f30..0x5d5ff8：0x5d5f3d bf20ed7e00 装 edi=0x7eed20；0x5d5f5d b9a0fdab00 装 ecx=全局头；call 后 0x5d5f67 893da0fdab00 与 0x5d5fc0 893da0fdab00 两次把 edi 写入 [0xabfda0]。同窗还写 0xabfdb4 两次、0xabfdb0 两次、0xabfda4 一次，且 0x5d604d c705a0fdab0020ed7e00 提供 immediate vptr 对照。
- 宿主 B 0x5d7590..0x5d7cc8：0x5d79e6 b9a0fdab00、0x5d79f0 e8fb0f0000、0x5d79f5 bf20ed7e00；[0xabfda0] 写四处 0x5d7a05、0x5d7a56、0x5d7ac1、0x5d7b7d，均为寄存器源 edi=0x7eed20；另有 0xabfdb4/0xabfdb0/0xabfda4 写。
- 订正卡面措辞：0x5d5f67/0x5d5fc0 与 B 的四处写是 CONSTANT_REGISTER 写，不是 c7 immediate store；H1 判据按“已知常量经寄存器流入 vptr 槽”成立。count/capacity 写入值来自 ebx/esi，静态可知指令但不可断言运行期数值。精确语义名不可由静态字节证明。

Q2 复算：
- 0x5d86d0..0x5d872a 共 27 条。0x5d86d9 c7460400000000、0x5d86eb c70640ed7e00、0x5d8704 e80e071f00、0x5d870c 894604、0x5d870f c6460d01、0x5d8713 c70620ed7e00、0x5d8719 c746140a000000、0x5d8720 c7461000000000、0x5d872a c20800 均 TSV/PE 一致。
- 0x5d8704 返回后 0x5d870c 把 eax 写入 [esi+4]，是 allocator 返回值写回；0x5d870f 写 +0xd=1；0x5d8713 装 derived vptr；0x5d8719 写 +0x14=0xa；0x5d8720 写 +0x10=0。allocator 调用前无 +0x10 写。H1 成立，不是纯 vptr 交换。
- 0x5d8730 内 0x5d87c4 读 [esi+0x10]、0x5d87cb 写 [esi+0x10]；0x5d8590 完整 body 无 +0x10/+0x14 访问。0x5d5000..0x5d9000 内以 esi 基址对 +0x10 的 mov 写共 12 处，+0x14 写仅 0x5d8719 一处；0x5d8720 是 initializer 中的直接 +0x10 producer。跨函数 producer 存在，但其中多数点未证明属于 DynamicVectorClass<MultiplayerGameMode> 同一对象族，禁止扩大归属。

规则 D 审计复算脚本 _r293/audit_recalc.py，43/43 PASS，0 FAIL，逐项复算 P1..P7：六调用站点、两宿主 vptr 写入形态、27 条 initializer body、eax 写回、符号与 PE 槽位、setter +0x10 读写、精确偏移 12+1 统计均独立成立；未采信深审计未回收文本。

## 3 门禁与台账现态

check_disc.py 本次实跑 exit 1、2 FAIL，输出 _r293/check_disc_out.txt：C16 两节 2.348/2.350 低于 floor，C16b unpinned sections 17 > 2（ids 416..423）；C11b 12 个 claims-none 永不 FAIL id 为 3,4,11,12,13,14,15,17,22,26,27,28；C11 col7 ok=0/fail=0/frozen-unverifiable=12/claims-none=19。旧“五 FAIL”描述仍过期，未回填。FACT_INDEX 最新目录 R17_R131_FACTINDEX_V655 中 F23/F35 不裁定、不预估回填，86.19% 原值维持。

## 4 边界与纪律

未启动游戏；全语料仅文本行扫描，PE 仅小窗口字节核验；未对整段 .text 开 detail=True；无后台取证孤儿。审计等待器在后台继续运行，本轮四件套与压缩前不再追等，若其回收则按规则 D 仅由主会话复算采纳。所有数字均先实测再填，运行期 vptr 值、allocator 返回地址、字段运行期值仍留 win-main。
