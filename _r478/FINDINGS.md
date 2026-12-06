# R478 静态取证结论（主会话规则 D 复算后）

## 主攻问题与判定标准

问题：KERNEL32!WaitForMultipleObjects 与 KERNEL32!GetCurrentThreadId 在 gamemd.exe 中是否存在真实 IAT 调用站点，返回值如何被消费？
区分标准：裸锚字节 + import 表独立推导 + 错锚反控 + 逐站点 detail 解码 + EAX 首消费域互异或有明确配对。

## 已实测闭合

- EXE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；.text VA [0x401000,0x7E1000)，raw [0x1000,0x3E1000)。
- WaitForMultipleObjects：idx=27/hint=0x2CC，IAT VA=0x7E113C；裸锚 ff153c117e00 在 .text 恰 3 处（0x664639/0x787E21/0x787F23），detail 全为真实 call，三处均有 0x102(WAIT_TIMEOUT) 消费分支；判 H2。
- GetCurrentThreadId：idx=64/hint=0xFA，IAT VA=0x7E11D0；裸锚 ff15d0117e00 在 .text 恰 5 处（0x411B3B/0x4C90D0/0x6BB9D2/0x7D13C5/0x7D1450），detail 全为真实 call，EAX 分别用于参数传递、缓存读取比较、缓存写入、对象字段写入（两处）；判 H2。
- 全局 0xB730E8 仅两条直接字面量引用：0x4C90D8（cmp 的 disp32）与 0x6BB9D9（moffs A3 的地址），即单写单读字面量配对成立；静态不能排除间接计算地址改写。
- 反控：两个目标错锚 +1/+2、末字节 01、deadbeef 全 0；HeapFree 正控 4 次。
- 主会话规则 D 独立复算 44/44 PASS，记录 _r478/main_recompute.txt。两张执行卡的线性扫描 resync 发现：单一起点 64KB 网格会在 0x46F5A0（HLT）与 0x4C9000（切在指令中间）漏站点，必须多起点 resync；两卡与裸锚集合均相等。

## 未被字节证实 / 仍缺证据

- 卡 A 调度提示的 bWaitAll=1、dwMilliseconds=0x12 未被字节证实：0x664639 的 bWaitAll=ecx/dwMilliseconds=0/nCount=1；0x787E21/0x787F23 的 bWaitAll=0x14/dwMilliseconds=0/nCount=0x12。以实测为准。
- 0x787E21/0x787F23 的所属函数入口和 E8 入站无法稳定定位（非标准 prologue，push-args-only 代码体），记录 STILL-MISSING；0x664610 有 4 个已验证 E8 调用，本次复算验证其中一例。
- 运行期参数值、跨线程缓存一致性、间接寻址改写可能，均需 win-main 动态验证，本轮不推断。

## 范围声明

未启动 gamemd.exe；未整段 detail=True；未改 EXE、FACT_INDEX、DISC_RECHECK、check_disc.py 判据；未做元审计。
