# S500-R500-A 取证结论

## 映像与锚点

- sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- size: 4825360, ImageBase: 0x400000
- 节表: .text 0x1000/0x1000, .rdata 0x3e1000/0x3e1000, .data 0x412000/0x412000, .rsrc 0x77a000/0x47e000, .detour 0x793000/0x497000
- 0x822cf1 文件偏移 0x422cf1, 原始字节 0x1; 0x822cf2 文件偏移 0x422cf2, 原始字节 0x1; 相邻 0x822cf0=0x1, 0x822cf3=0x0
- 原始 32 字节窗: 6e6b6e6f776e00010101000a000000ffffffff01000000496e73657274314275
- 字面计数: 0x822cf0=0, 0x822cf1=4, 0x822cf2=41, 0x822cf3=0, 0x822cf4=25, 0xdeadbeef=0
- 四处 T1 A0 锚点校验: 0x4d1c05 a0f12c820084c00f, 0x705e15 a0f12c82008b166a, 0x71c309 a0f12c820084c074, 0x71c47c a0f12c820084c074

## 分块扫描与读写分类

- 分块数 73, lite 指令总数 926046
- 0x822cf2 原始字面 41, lite 线性命中 36, 边界验证 41
- 分类计数: A0_mov_al_moffs=6, A2_mov_moffs_al=2, C605_mov_byte_ptr_imm8=26, other=7
- 读站点 8, 写站点 33, 写入常量集合: 0x0, 0x1

### 读站点表

| 地址 | 字节 | 指令 | 分类 |
|---|---|---|---|
| 0x44a123 | a0f22c8200 | mov al, byte ptr [0x822cf2] | A0_mov_al_moffs |
| 0x4d7eb5 | a0f22c8200 | mov al, byte ptr [0x822cf2] | A0_mov_al_moffs |
| 0x4dc96f | 8a15f22c8200 | mov dl, byte ptr [0x822cf2] | other |
| 0x6fc00b | a0f22c8200 | mov al, byte ptr [0x822cf2] | A0_mov_al_moffs |
| 0x6ffcbd | a0f22c8200 | mov al, byte ptr [0x822cf2] | A0_mov_al_moffs |
| 0x708d90 | a0f22c8200 | mov al, byte ptr [0x822cf2] | A0_mov_al_moffs |
| 0x7327d9 | 8a1df22c8200 | mov bl, byte ptr [0x822cf2] | other |
| 0x7399b8 | a0f22c8200 | mov al, byte ptr [0x822cf2] | A0_mov_al_moffs |

### 写站点表

| 地址 | 字节 | 指令 | 分类 | 写入常量 |
|---|---|---|---|---|
| 0x44a128 | c605f22c820000 | mov byte ptr [0x822cf2], 0 | C605_mov_byte_ptr_imm8 | 0x0 |
| 0x44a141 | a2f22c8200 | mov byte ptr [0x822cf2], al | A2_mov_moffs_al | 寄存器或未知 |
| 0x4ac2fb | c605f22c820000 | mov byte ptr [0x822cf2], 0 | C605_mov_byte_ptr_imm8 | 0x0 |
| 0x4ae852 | 881df22c8200 | mov byte ptr [0x822cf2], bl | other | 寄存器或未知 |
| 0x4ae85f | c605f22c820001 | mov byte ptr [0x822cf2], 1 | C605_mov_byte_ptr_imm8 | 0x1 |
| 0x4ae8cf | 881df22c8200 | mov byte ptr [0x822cf2], bl | other | 寄存器或未知 |
| 0x4ae8da | c605f22c820001 | mov byte ptr [0x822cf2], 1 | C605_mov_byte_ptr_imm8 | 0x1 |
| 0x4ae935 | 881df22c8200 | mov byte ptr [0x822cf2], bl | other | 寄存器或未知 |
| 0x4ae940 | c605f22c820001 | mov byte ptr [0x822cf2], 1 | C605_mov_byte_ptr_imm8 | 0x1 |
| 0x4ae98a | 881df22c8200 | mov byte ptr [0x822cf2], bl | other | 寄存器或未知 |
| 0x4ae993 | c605f22c820001 | mov byte ptr [0x822cf2], 1 | C605_mov_byte_ptr_imm8 | 0x1 |
| 0x4dc984 | c605f22c820000 | mov byte ptr [0x822cf2], 0 | C605_mov_byte_ptr_imm8 | 0x0 |
| 0x4dce25 | c605f22c820001 | mov byte ptr [0x822cf2], 1 | C605_mov_byte_ptr_imm8 | 0x1 |
| 0x55db1b | c605f22c820001 | mov byte ptr [0x822cf2], 1 | C605_mov_byte_ptr_imm8 | 0x1 |
| 0x55db75 | c605f22c820000 | mov byte ptr [0x822cf2], 0 | C605_mov_byte_ptr_imm8 | 0x0 |
| 0x55db85 | c605f22c820001 | mov byte ptr [0x822cf2], 1 | C605_mov_byte_ptr_imm8 | 0x1 |
| 0x6da5c6 | c605f22c820001 | mov byte ptr [0x822cf2], 1 | C605_mov_byte_ptr_imm8 | 0x1 |
| 0x6da6f5 | c605f22c820000 | mov byte ptr [0x822cf2], 0 | C605_mov_byte_ptr_imm8 | 0x0 |
| 0x6da71d | c605f22c820001 | mov byte ptr [0x822cf2], 1 | C605_mov_byte_ptr_imm8 | 0x1 |
| 0x6da730 | c605f22c820001 | mov byte ptr [0x822cf2], 1 | C605_mov_byte_ptr_imm8 | 0x1 |
| 0x7312d9 | c605f22c820001 | mov byte ptr [0x822cf2], 1 | C605_mov_byte_ptr_imm8 | 0x1 |
| 0x731369 | c605f22c820000 | mov byte ptr [0x822cf2], 0 | C605_mov_byte_ptr_imm8 | 0x0 |
| 0x73137e | c605f22c820001 | mov byte ptr [0x822cf2], 1 | C605_mov_byte_ptr_imm8 | 0x1 |
| 0x731487 | c605f22c820000 | mov byte ptr [0x822cf2], 0 | C605_mov_byte_ptr_imm8 | 0x0 |
| 0x7314af | c605f22c820001 | mov byte ptr [0x822cf2], 1 | C605_mov_byte_ptr_imm8 | 0x1 |
| 0x73150b | c605f22c820001 | mov byte ptr [0x822cf2], 1 | C605_mov_byte_ptr_imm8 | 0x1 |
| 0x731572 | c605f22c820000 | mov byte ptr [0x822cf2], 0 | C605_mov_byte_ptr_imm8 | 0x0 |
| 0x731585 | c605f22c820001 | mov byte ptr [0x822cf2], 1 | C605_mov_byte_ptr_imm8 | 0x1 |
| 0x73158f | c605f22c820001 | mov byte ptr [0x822cf2], 1 | C605_mov_byte_ptr_imm8 | 0x1 |
| 0x7327ec | c605f22c820000 | mov byte ptr [0x822cf2], 0 | C605_mov_byte_ptr_imm8 | 0x0 |
| 0x732937 | 881df22c8200 | mov byte ptr [0x822cf2], bl | other | 寄存器或未知 |
| 0x7399bd | c605f22c820000 | mov byte ptr [0x822cf2], 0 | C605_mov_byte_ptr_imm8 | 0x0 |
| 0x7399e0 | a2f22c8200 | mov byte ptr [0x822cf2], al | A2_mov_moffs_al | 寄存器或未知 |

## 成对写入宿主函数

- 站点 0x4ae852 / 0x4ae85f; 入口 0x4ae750, 首 ret 0x4ae86a, 解码 97 条
- 宿主函数对 T1/T2 的访问: 0x4ae852 0x822cf2 mov byte ptr [0x822cf2], bl, 0x4ae85f 0x822cf2 mov byte ptr [0x822cf2], 1
- 宿主函数 call 目标数 3, E8 直接入站 1, 前 8 来源: 0x4abfa9

## 与 0x822cf1 的静态关系

- T1 四处 A0 站点宿主入口: 0x4d1c05 -> 0x4d1b76, 0x705e15 -> 0x705e0c, 0x71c309 -> 0x71c1da, 0x71c47c -> 0x71c454
- T2 写站点宿主数: 33, 入口样例: 0x449ef3, 0x449ef3, 0x4ac2b0, 0x4ae750, 0x4ae750, 0x4ae86b, 0x4ae86b, 0x4ae8e6
- 两组宿主之间的直接 E8/Jcc/Jmp 边数: 0

## 正反控与判定

- 正控: t2_write_sites=33, t2_read_sites=8, pair_host_e8_inbound=1, t2_literal_validated=41
- 负控: literal_t2_plus1=0, literal_t2_plus2=25, literal_t2_plus1_expected_zero=0, literal_t2_plus2_expected_zero=0, literal_deadbeef=0, e8_inbound_deadbeef=0, literal_t1=4
- 负控说明: 0x822cf4 has 25 literal hits; distinct adjacent byte, not a mis-anchored 0x822cf2 site
- 正控判定: 写站点数 33、读站点数 8、宿主 E8 入站 1、边界验证 41
- 判定: H2
- 依据: T2 有明确读写站点, 与 T1 宿主之间无直接 E8/Jcc/Jmp 边; T2 的成对清零置一只作用于它自己的字节, 与 T1 的静态装入初值 0x01 和四处 A0 读站点不构成同一全局状态机的直接控制流证据。
- 实质结论: 0x822cf2 是独立字节标志, 33 写 8 读, 写入常量仅 0 和 1; 成对写入宿主 0x4ae750 至 0x4ae86a 先清零后置一, 与 0x822cf1 的四处 A0 读站点无直接静态控制流边。
- 仍缺证据: 静态字面与边界验证不能证明运行期别名或间接调用路径, 不含动态注入与跨模块写入采样; 0x822cf4 的 25 次字面命中属独立相邻字节, 不能作为 0x822cf2 的错锚正控。
