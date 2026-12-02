# R263-B-GROUPS 实测报告

二进制 sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`; .text=[0x401000,0x7e1000)。
边界=前导 90 填充之后的首条指令至 ret 末尾；指令来自 objdump -d -M intel 文本流。

## 1. 函数台账（13 个宿主片段）
| label | [start,end) | ninsn | data/.rdata imms | call 目标 | startup | e8/e9 直接调用者 |
|---|---|---:|---|---|:---:|---|
| FPU_early | [0x5b2bc0,0x5b2bd3) | 4 | - | - | Y | 0 |
| FPU_early | [0x5b2be0,0x5b2bf3) | 4 | 0x7e1718 | - | Y | 0 |
| FPU_main | [0x5b2c60,0x5b2c91) | 11 | 0x7e1738 | 0x4cad50,0x7c5f00 | Y | 0 |
| FPU_main | [0x5b2ca0,0x5b2cc1) | 8 | 0x7e1740 | 0x4cade0 | Y | 0 |
| FPU_main | [0x5b2cd0,0x5b2cfc) | 12 | - | 0x4cade0 | Y | 0 |
| FPU_main | [0x5b2d00,0x5b2d27) | 10 | 0x7e1738 | 0x7c5f00 | Y | 0 |
| FPU_main | [0x5b2d60,0x5b2d7a) | 5 | - | - | Y | 0 |
| G00C_main | [0x5b40b0,0x5b4263) | 144 | 0x7e1668,0x7e16b0 | 0x431b80,0x43ae50,0x4739f0,0x473c50,0x4a1de0,0x4a3890,0x5b3ff0,0x69e430,0x7c8e17,0x7ca4b0,0x7dcfc4 | N | 116 0x41caf7,0x41cb08,0x4279da |
| G00C_main | [0x5b4270,0x5b430d) | 61 | - | 0x4a1de0,0x7dcfc4 | N | 5 0x730421,0x73045a,0x730493 |
| G00C_main | [0x5b4310,0x5b434a) | 20 | - | 0x5b4080,0x7c8b3d | N | 1 0x6be28f |
| G00C_47a2 | [0x5b47a0,0x5b47b7) | 6 | - | - | Y | 0 |
| G00C_487c | [0x5b4870,0x5b4883) | 4 | 0x7e1730 | - | Y | 0 |
| G00C_487c | [0x5b4890,0x5b48c1) | 11 | 0x7e1738 | 0x4cad50,0x7c5f00 | Y | 0 |

## 2. 结论：两组均为独立全局标量，非 0xabefd8 对象成员

- 13 个片段合计：链表槽立即数(0xabefd8/dc/e0/e4/e8/ec/f0) 命中 **0**；call 0x5b3b10/0x5b3e97/0x5b4357/0x5b44a1 命中 **0**。
- 两组地址(0xabefc0/c4/c8/d0、0xabf00c/10/18)共 17 处访问，全部是 fstp/fdiv/fild/mov 绝对地址操作数。
- 逐条复核 `mov reg,imm` / `lea reg,[imm]`：**0 处**把两组地址装入通用寄存器作基址；`mov eax,ds:0xabf00c` 是取值，不是取地址。
- 故无 `this+offset` 迹象；两组是 .data 中独立全局标量，与 0xabefd8 链表不共享对象基址。
- 反控：随机 .text 入口 0x764760 / 0x76f670 / 0x7c978a 同对象检验各 0 命中，判据非恒真。

## 3. 身份判据

**0xabf00c 组 = 键值二叉树的根指针（容器状态），证据强**：
- 0x5b40b0/0x5b4270 从根按 `cmp [node+8],key` 沿 `[node]`/`[node+4]` 遍历(0x5b4132..0x5b414b、0x5b42dd..0x5b42f6)；新节点 malloc(0x10) 写 `[esi+8]=key`、`[esi+0xc]=value`，由 0x5b3ff0 插入，根 NULL 时写回 0xabf00c。
- 0x5b4310 递归释放左右子树(0x5b4080)、free(0x7c8b3d) 后清零 0xabf00c；0x5b47a0 清 0xabf018/1c/20/24 四个相邻全局。
- 虚表候选 0x7e1668=[0x401950,0x401940,0x47ae10,...]、0x7e16b0=[0x4019a0,0x401940,0x473fc0,...]，首 dword 均在 .text：两类含虚函数的容器/字符串对象。串调用 0x4a1de0/0x4739f0/0x473c50 与 imm 0x81834c 支持「字符串键→对象值」映射。
- 0x5b40b0 有 116 个直接调用者(0x41caf7/0x41cb08/0x4279da)，0x5b4270 有 5 个(0x730421..)，是全局共享注册表而非计时器。
**FPU 组 = 数值/几何换算用独立 double/整数标量，证据中**：
- 0xabefc8 是 fstp/fdiv 的除数(由 0xabef78 ÷ 0x7edc80 生成)；0xabefd0 是整数输入，经 fild/fdiv/fadd 与 .rdata double 系数换算；0xabefc4 存 `count*4+0.5` 取整结果；0xabefc0 由 0x5b2d60 置 0。
- .rdata 常量：0x7e1718={1.0,22.0,30.0,44.0}、0x7e1730={44.0,0.5,...}、0x7e1738={0.5,...}、0x7e1740={2^-12,...}；均为 double 系数，无虚表(first dword=0)。
- 0x7c5f00 在 fld 之后被调用并取 eax，符合浮点转整数(ftol)；0x4cad50/0x4cade0 为数学辅助。更像屏幕/格子尺度换算；未见文件长度或帧循环证据，不能定为性能计时器。
- 这 7 个 FPU 小片段无 e8/e9 直接调用者；它们的入口地址全部命中 CRT 启动表（属于导出/注册入口集合），但调用链需 win-main 节点核实。


## 3b. 虚表候选 8-dword 实测
| imm | dword[0..7] | 首值∈.text |
|---|---|:---:|
| 0x7e1668 | 0x401950 0x401940 0x47ae10 0x65d150 0x65d190 0x431f10 0x431f30 0x47aab0 | Y |
| 0x7e16b0 | 0x4019a0 0x401940 0x473fc0 0x65d150 0x65d190 0x473c50 0x473cd0 0x473d10 | Y |
| 0x7e1718 | 0x0 0x3ff00000 0x0 0x40468000 0x0 0x404e0000 0x0 0x40568000 | N |
| 0x7e1730 | 0x0 0x40568000 0x0 0x3fe00000 0x0 0x3f700000 0x0 0x0 | N |
| 0x7e1738 | 0x0 0x3fe00000 0x0 0x3f700000 0x0 0x0 0x0 0x404e0000 | N |
| 0x7e1740 | 0x0 0x3f700000 0x0 0x0 0x0 0x404e0000 0xa2529d39 0x3f91df46 | N |
## 4. 未取得/证据强度

- 强：边界、指令数、立即数、call、启动表、直接调用者计数、同对象命中均为二进制实测；反控 0/3。
- 中：虚表仅以首 dword∈.text 判定，未做 RTTI 交叉验证；容器身份由树遍历/插入/释放模式支持。
- 未取得：运行期调用链、动态对象归属、0xabefc0/c4 语义命名（需 win-main 动态采样）。
