# R295LEAD 静态本体证据 — MPCooperative 嵌入成员对象布局与通用分配器内核界定

## 0 开局问题与判据

Q1：0x5c1470（MPCooperative 构造体）中四条写 vt 的 [esi] 是否来自 this 相对字段（嵌入成员对象），还是同一对象反复覆盖或栈临时？
判据：vt 写前最近的 esi 赋值是否为 lea esi,[edi+disp]（edi 承接 this=ecx），以及是否存在多元素步进。H1 = this 相对嵌入成员；H2 = 栈临时；H3 = 同一 esi 反复覆盖。

Q2：0x7c8e17/0x7c8b3d 薄壳的下层 0x7c9442/0x7c93e8 是否静态界定为通用堆分配/释放接口？
判据：函数体是否直接调用具名 HeapAlloc/HeapFree IAT 槽，且自身零对象字段写。H1 = 具名 Win32 堆 API；H2 = 仅未知 IAT 间接；H3 = 类专用对象写。

## 1 语料基准

- insn.tsv sha 3677ef4c1fca8792（1392706 行，4 列制表符）
- gamemd.exe sha 73201cc021497c95（ImageBase 0x400000，5 节）
- symbols.json sha 4446f4f6917a33df
- 产物全 LF、CR=0、反引号 0；未对 .text 开 detail=True 全段 disasm；未运行游戏；无孤儿进程。

## 2 Q1 主会话独立复算（全部实测）

0x5c1470 首个 ret 0x5c163c，159 指令。this 承接链：0x5c147c 8bf9 mov edi,ecx。
五条 esi 装载均为 lea esi,[edi+disp]，vt 写紧随子对象初始化调用之后：

| this 偏移 | lea 地址/字节 | vt 写地址/字节 | vt 值 | 初始化调用 | 元素数/步长 |
|---|---|---|---|---|---|
| +0x58 | 0x5c1499 8d7758 | 0x5c14a5 c70670e37e00 | 0x7ee370 | 0x5c5a30 | 单元素 |
| +0xc4 | 0x5c14b5 8db7c4000000 | 0x5c14e1 c706784e7e00 | 0x7e4e78 | 0x53ecb0 | 8 元素，0x5c14c7 add esi,0xc |
| +0x1a4 | 0x5c14cd 8db7a4010000 | 0x5c14e1 c706784e7e00 | 0x7e4e78 | 0x477be0 | 8 元素，0x5c14f1 add esi,0x18 |
| +0x264 | 0x5c14f7 8db764020000 | 0x5c150b c706784e7e00 | 0x7e4e78 | 0x477be0 | 8 元素，0x5c151b add esi,0x18 |
| +0x324 | 0x5c1521 8db724030000 | 0x5c1530 c70650e37e00 | 0x7ee350 | 0x5c5a80 | 单元素 |
| +0x0 | 无（edi 本体） | 0x5c1540 c7077ce27e00 | 0x7ee27c | 无 | MPCooperative 本体 |

循环边界订正（审计发现卡 A 硬写字面量错）：8 元素从 base 起算，末元素 = base + step*(n-1)。
- +0xc4 簇末元素 0x118（非卡 A 所写 0x130），下一成员起点 0x124。
- +0x1a4 簇末元素 0x24c（非 0x230），下一 lea 基址 0x264 严丝合缝。
- +0x264 簇末元素 0x30c（非 0x330），下一 lea 基址 0x324 严丝合缝。
卡 A 的 0x230/0x330 是硬写错误字面量，未被任何断言覆盖；核心 H1 裁决不受影响（lea/写/步进而非硬写叙述均已独立复算）。

0x5c1470 内 esi 赋值共 6 处：五个 lea（上表）+ 0x5c1639 pop esi（尾声）。无栈临时构造 vt 站点。
0x5c1470 直接 E8 调用共 12 处、11 唯一目标（审计发现卡 A T3 只统计到 0x5c15a0 前缀的 8 处，漏 0x49b610/0x49caf0/0x49e4f0/0x7c8e17）；唯一直接调用者 0x5d82e1，位于工厂 0x5d82b0，分配尺寸 0x344 与本体布局一致（0x324+4 后还有本体字段）。

裁决 Q1 = H1 强证：五个嵌入成员对象（+0x58/+0xc4/+0x1a4/+0x264/+0x324）均为 this 相对字段，两组 8 元素数组，本体 vt 在 +0x0；H2/H3 排除。不声称运行期对象身份。

## 3 Q2 主会话独立复算（全部实测）

入口体：
- 0x7c9442：16 指令至 0x7c946d ret；首指令 cmp [esp+4],-0x20 阈值判断，body 零对象字段写；经 0x7c944d call 0x7c946e 重试分配、0x7c9461 call 0x7d06e8 备用回调。
- 0x7c93e8：20 指令至 0x7c9416 ret；esi=[esp+8] 指针，零对象字段写；经 0x7c93f3 call 0x7cd9f5（临界区）、0x7c93f9 call 0x7cf7bd（块范围验证）、0x7c9406 call 0x7cf7e8（释放块整理）。

具名 IAT 实证（pefile 导入表，主会话扫描全 insn.tsv）：
- KERNEL32.dll.HeapAlloc 槽 0x7e1278：5 处 IAT 调用 0x7c94b3 / 0x7cf78c / 0x7cfe78 / 0x7d0ffa / 0x7d33c9。
- KERNEL32.dll.HeapFree 槽 0x7e127c：4 处 IAT 调用 0x7c9428 / 0x7cfaac / 0x7cfea9 / 0x7d034f。
- 0x7c9442 的下层 0x7c946e 在 0x7c94b3 直接 call [0x7e1278]；0x7c93e8 的下层链在 0x7c9428 直接 call [0x7e127c]。
- 反控：IAT 槽 0x7e11f4=InitializeCriticalSection、0x7e11ec=LeaveCriticalSection，非堆 API；两入口体自身零字段写；全扫描 0x7c9400..0x7d3400 无类 vt 常量写命中。

审计发现卡 B 精度缺陷（主会话复算确认）：0x7cf7e8 与 0x7cfb13 两个嵌套 callee 被 max_insns=256 截断（真实 264/275 指令，真实首 ret 0x7cfb12/0x7cfe1b 被误标为 jmp/mov），T4 写计数漏 5 条。不影响 H1/IAT 结论。

裁决 Q2 = H1 强证：0x7c9442/0x7c93e8 是通用 CRT 式分配/释放内核，下层直接调用具名 KERNEL32 HeapAlloc/HeapFree；H3 类专用接口排除。不声称运行期堆内容或对象生命周期。

## 4 子代理交付与跨家族审计

- free 卡 #1388（hy4flash-free/exec，申请 80 轮，实跑 69 轮/787 秒，OVERTIME 13.12' vs 8.0'）：_r295/r295a/cardA.py sha 3d6c94d3、cardA.txt sha 403adf6c，裁决 H1；核心 lea/vt 链与主会话一致，但三处硬写末元素字面量错误、T3 调用扫描截断、add 分支死代码。
- free 卡 #1389（hy4flash-free/exec，申请 80 轮，实跑 33 轮/453 秒，无 OVERTIME）：_r295/r295b/cardB.py 最终 sha 194617d6（已去反引号）、cardB.txt sha 038c07e2，裁决 H1；两嵌套 callee 截断致写计数漏 5。
- deepseek 审计 #1390（申请 50 轮，实跑 21 轮/562 秒，OVERTIME 9.37' vs 8.0'）：输出在 P3 首句截断，交付 P1/P2 完整、P3 部分。所有结论由主会话 audit_recalc.py 19/19 PASS 复算替代；审计发现的精度缺陷逐条实测确认。

## 5 门禁现态

check_disc.py exit 1，2 FAIL：C16 两节 348/350 低于 pin 12/12 字节；C16b unpinned 24（>2）。C11 12 冻结 claims-none、19 claims-none；C19/C20 绿，FACT_INDEX 指针 R17_R131_FACTINDEX_V657 sha 54ba09d8/571709 字节三方一致，V657 未回退。

## 6 未取得与纪律

未取得：MPCooperative 成员字段的具名符号（需 win-main）、运行期对象身份/堆内容、0x5d82b0 上层调用者。静态本体全程只读，无动态取证；无元审计跑偏；已判死线未投。
