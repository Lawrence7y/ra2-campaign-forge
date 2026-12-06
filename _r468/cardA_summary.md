# S468-R468-A cardA 摘要（R17 exec / hy4-free / work/cn:hy4flash-free，静态取证终版 v4）

## 取证
单条 python3 一次性完成 PE/导入证明、裸锚扫描、正反控、detail 小窗反汇编、4 参数解码、EAX 追踪、函数边界、E8 交叉引用、判定、sha256、行数；只写本目录两产物，无后台进程。

## 关键事实
EXE=/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
size=4825360 sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
ImageBase=0x00400000；.text VA=0x401000 raw=0x1000；off=VA-0x400000 成立
IAT 0x7E1294 = KERNEL32.dll!VirtualAlloc：FirstThunk(RVA)=0x003E10D0 idx=113 INT=0x0079458C hint=699
裸锚 ff1594127e00 命中 2：VA 0x7CFE92 / 0x7CFF1E，operand 均 0x7E1294 自洽，错锚 -1/+1/+2 均 0
正控 ff1578127e00@0x7C94B3=True（全镜像 5）；反控 IAT+1/op95/deadbeef 均 0

## 结论
VERDICT: H2
REASON: two callsites in two distinct functions separated by ret@0x7CFECC+prologue@0x7CFECD; diverging allocation domains (1MB MEM_RESERVE at reg lpAddress persisted to [esi+0xC] vs 32KB MEM_COMMIT at computed lpAddress used only for null-test/failure sentinel) with disjoint EAX writeback => multiple callsites in different storage domains and uses

## 对照表

| VA | 函数入口 | flProtect | flAllocationType | dwSize | lpAddress | EAX 写回 | ret | E8 |
|---|---|---|---|---|---|---|---|---|
| 0x007CFE92 | 未找到(<=0x300) | push 4 PAGE_READWRITE | push 0x2000 MEM_RESERVE | push 0x100000 (1048576 B) | push edi | 0x7cfe9a mov dword ptr [esi + 0xc], eax | 0x7cfecc | 0 |
| 0x007CFF1E | 0x7cfecd | push 4 PAGE_READWRITE | push 0x1000 MEM_COMMIT | push 0x8000 (32768 B) | push edi | 无持久写回，EAX@0x007CFF28 覆盖 | 窗口外 | 0 |

函数边界：call1@0x7CFE92 所在函数结束于 ret@0x7CFECC；call2@0x7CFF1E 紧接 ret@0x7CFECC + 新 prologue 55 8bec@0x7CFECD（距 call2 0x51），两处分属两个函数。call1 向前 0x300 未找到标准 prologue（最近边界 0x7CFE1C 为 frameless 函数起点，前一条 ret@0x7CFE1B），如实标未找到、不扩窗。
交叉引用：E8 目标 0x7CFE1C=1 / 0x7CFECD=1 / 0x7CFE92=0 / 0x7CFF1E=0，无汇聚单一入口。

## 静态不可判定
lpAddress 寄存器运行期终值（call1 edi 虽在 0x7CFE29 xor 清零，分支路径仍须动态确认；call2 edi 由 shl+add 计算）、运行期 flProtect/type 分支值、运行期返回地址。禁止把数据槽升格为函数指针或调用语义。

## 复算
逐指令反汇编与原始字节、导入逐项、错锚/反控计数见 cardA_evidence.txt；单条 python3 可整段重放。

## 轮次与进程
卡面自报取证轮次: 4（v1 初取、v2 对齐/参数失败、v3 判定谓词错误、v4 终版；预算 80）
re-tool 权威轮次: 主控收口核对；若与自报不同两者均记录
OVERTIME: 否（4/80）
后台进程: 未启动；收口时无孤儿进程
