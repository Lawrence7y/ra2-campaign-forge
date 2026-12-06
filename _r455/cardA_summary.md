# S455-R455-A 结论摘要 — 0x7CF7E8 地址合成链静态检验

目标: `ra2bench/gamemd.exe`, size=4825360, sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase=0x400000。
判定: **H1（同一结构体数组的索引寻址链）在静态层面成立。** 三条指令处于同一基本块、线性相邻且共用 ecx/eax 数据流；`0x204` 步长与 `0x144` 偏移由同一条 `lea` 合成。

## 可复算数字（全部来自 `_r455/cardA_evidence.txt`）

| 项 | 实测值 |
|---|---|
| 0x7CF7E8 起 0x60 字节线性解码 | 36 条指令, 末条末地址 0x7cf848 |
| 锚 8b4110 @0x7CF7F6 | 全镜像命中=61, 期望地址命中=1, 其它地址=60, VA+1 错锚=0, VA+0x10 错锚=0 |
| 锚 69c904020000 @0x7CF80D | 全镜像命中=3, 期望地址命中=1, 其它地址=2 即 ['0x7cf80d', '0x7cfc6a', '0x7cffed'], VA+1 错锚=0, VA+0x10 错锚=0 |
| 锚 8d8c0144010000 @0x7CF817 | 全镜像命中=3, 期望地址命中=1, 其它地址=2 即 ['0x7cf817', '0x7cfc70', '0x7cfff3'], VA+1 错锚=0, VA+0x10 错锚=0 |
| 0x7CF7F9..0x7CF816 对 EAX 写点 | 0 (窗口内 call 数=0); EAX 唯一来源 0x7CF7F6 `mov eax,[ecx+0x10]` |
| 0x7CF7F6..0x7CF817 对 ECX 写点 | 2: 0x7CF808 `mov ecx,esi`; 0x7CF80D `imul ecx,ecx,0x204` |
| 0x7CF821 后 0x180 字节窗口内 ECX 写点 | 37 |
| 0x7CF821 后 [ebp-0x10] 读 | 2 次: ['0x7cf97a', '0x7cf986'] |
| 合成值下游 | 0x7CF97D/0x7CF989 `lea ecx,[ecx+edi*8]`; 0x7CF980/0x7CF98C/0x7CF98F 写 [ecx+4]/[edx+8]/[ecx+4]; 0x7CF97D..0x7CF992 无 call、无全局槽写 |
| 全镜像 `69 ?? 04 02 00 00` | total=4, VAs=['0x7cf80d', '0x7cfc6a', '0x7cfeec', '0x7cffed'], 0x7CF80D 命中=1, 其它=3 |
| 全镜像 `6b ?? 04` | total=8, VAs=['0x43dde1', '0x520ac1', '0x5be1d3', '0x5eceec', '0x6e5451', '0x768fb1', '0x784996', '0x865980']; 前5个仅 0x6E5451 解码为 `imul edx,[ecx],4`, 其余 4 个在 3 字节局部不可解码(疑数据) |
| 错锚 `69 ?? 05 02 00 00` | total=0 |
| 正控 A/B | 0x7CF80D hits=3 PASS; 0x7CF817 hits=3 PASS |
| 反控 A/B | 0xDEADBEEF hits=0 PASS; 0x205 错锚 hits=0 PASS |

## 判据链（H1 而非 H2）

1. 0x7CF805 `shr esi,0xf` → 0x7CF808 `mov ecx,esi` → 0x7CF80D `imul ecx,ecx,0x204`：索引计算链完整。
2. 0x7CF80D 与 0x7CF817 之间仅隔 `dec ebx`(0x7CF813) 和 `mov [ebp-4],edi`(0x7CF814)，均不写 ecx/eax；imul 结果 ecx 被 lea 直接读取。
3. 0x7CF7F6 装入的 eax 在到 0x7CF817 之间零次覆盖、零次 call，lea 的 eax 即该数组基址，单基址成立。
4. `lea ecx,[ecx+eax+0x144]` 把 0x204 步长结果、数组基址、元素内偏移一次性合成为 ecx，并在 0x7CF821 唯一写回 [ebp-0x10]。
5. 全镜像 `69 ?? 04 02 00 00` 仅 4 处，其中 3 处在本函数附近(0x7CFC6A/0x7CFEec/0x7CFEED)，0x204 步长非常见常量，但不足以证明本函数独有。

## 仍缺证据 / 边界（不得升格）

- 静态证据只能证明**地址算术链**，不能证明 0x204 字节是该结构体的真实 sizeof、0x144 是成员偏移，也不能把合成值升格为函数指针或运行期身份。
- 0x7CF821 之后 0x180 字节窗口内未见直接 call/全局槽写；最终落到内存写。窗口外(>0x7CF997)的下游未跟踪。
- 同锚在全镜像另有命中(0x7CFC6A/0x7CFC70, 0x7CFEec/0x7CFEED, 0x7CFEED/0x7CFFF3)，本判定仅针对 0x7CF7E8 函数。
- 未启动 gamemd.exe，未做动态取证，未对整段 .text 做 detail 反汇编，无孤儿进程。
