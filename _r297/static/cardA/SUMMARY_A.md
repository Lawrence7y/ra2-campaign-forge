# R297S-A SUMMARY

## 判定

**H1。**

理由（全部取自 `_r297/static/cardA/result.txt` 的 emitted output）：直接 e8 调用检测器通过正向标定，12 个 body entry 的直接 e8 caller 与 call operand 命中均为 0；但按调度卡方法行的严格判据（首个 vptr store 偏移 `<= 11` 且前 12 行有 `push esi/edi` 且目标为 `[esi]/[eax]`），`init_shape` 计数为 0，`embedded_or_temporary` 计数为 12。因此 H2 要求的“至少一个初始化形态 + 至少一个嵌入/临时形态”不成立，H1 的非“零调用且双形态”条件成立。按调度卡文字句口径（不附加偏移 `<= 11` 条件），`init_shape` 计数为 7，但其中 7 个同时满足嵌入/临时判据，纯初始化计数仍为 0，该口径亦判定 H1；两种口径均在 result.txt 中留痕。

这是解码静态语法层面的结论，不推断运行时对象身份、堆状态、分配成功或动态分派目标。

## 精确计数

- TSV：sha256 `3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e`（与期望一致），41996367 bytes，LF 1392706，CR 0，字段数直方图 `[(4, 1392706)]`，畸形行 0，行数与期望 1392706 一致。
- PE：sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`（与期望一致），4825360 bytes，LF 11054，CR 29491，ImageBase `0x400000`（匹配）。
- vptr 头 `0x7e5bc4` 的 store 行：13；anchor 地址集合与 13 个期望地址完全一致。
- ret/retf 界定出的 body：12，entry 集合与 12 个期望 entry 完全一致；无 store 落在 ret/retf 行上。
- e8 字节长度直方图 `[(1, 6), (5, 68245)]`；call mnemonic 行 94776，其中非 e8 字节的 call 行 26531；五字节 e8 行中非 call mnemonic 的行 0。
- 12 个真实 body entry 的 computed-target 直调命中总和 0；12 个 plus-one 伪 entry 的 computed-target 命中总和 0；真实 operand-text call 命中总和 0；伪 entry operand-text 命中总和 0。每一项逐条计数均为 0，见 result.txt 第 4 节。

## 正向控制

TSV 第 6 行：`40100a e8f1600000 call 0x407100`。脚本计算 `0x40100a + 5 + 0x60f1 = 0x407100`，computed_target 与 operand_target_text 均为 `0x407100`，positive_control_ok=True。负向单字节控制：把 `e8f1600000` 第二字节异或 1 得 `e8f0600000`，位移 24816，computed_target `0x4070ff`，既不等于 `0x407100`，也不命中任何真实或伪 body entry，negative_one_byte_displacement_control_ok=True。

## 逐 body 分类（静态语法指示）

| entry | strict 标签 | 卡句标签 | push esi/edi (前12行) | 首 store 偏移 | 首 store 目标类 | 有序 store 目标类 |
|---|---|---|---:|---:|---|---|
| 0x49db6a | embedded/temporary | mixed | 0 / 1 | 288 | dword_ptr_esi | esi, esi |
| 0x5a6502 | embedded/temporary | embedded/temporary | 0 / 0 | 68 | dword_ptr_esp_offset | esp_offset |
| 0x5a82d2 | embedded/temporary | embedded/temporary | 0 / 0 | 52 | dword_ptr_esp_offset | esp_offset |
| 0x6263cd | embedded/temporary | mixed | 1 / 1 | 30 | dword_ptr_esi | esi |
| 0x626791 | embedded/temporary | embedded/temporary | 0 / 0 | 44 | dword_ptr_esi | esi |
| 0x626998 | embedded/temporary | mixed | 1 / 1 | 30 | dword_ptr_esi | esi |
| 0x626aac | embedded/temporary | mixed | 1 / 1 | 31 | dword_ptr_esi | esi |
| 0x626c5e | embedded/temporary | mixed | 1 / 0 | 26 | dword_ptr_esi | esi |
| 0x626d97 | embedded/temporary | mixed | 1 / 0 | 35 | dword_ptr_esi | esi |
| 0x627017 | embedded/temporary | embedded/temporary | 0 / 0 | 33 | dword_ptr_eax | eax |
| 0x62716a | embedded/temporary | mixed | 1 / 1 | 23 | dword_ptr_eax | eax |
| 0x697097 | embedded/temporary | embedded/temporary | 1 / 0 | 142 | dword_ptr_ebp_offset | ebp_offset |

计数：strict init_shape 0；卡句 init_shape 7；embedded/temporary 12；纯 init（无 embedded 重叠）strict 0、卡句 0。逐 body 的 `mov esi/edi, ecx` 与 `sub esp` 计数见 result.txt 第 5 节。

## 控制项

- 伪操作数 `0x7e5bc5` 与 `0x7e5bc3` 命中均为 0，fake_operand_controls_zero=True。
- 12 个 plus-one body entry 的 computed-target 与 operand-text 命中均为 0。
- 13 个 PE anchor 的字节前缀与 TSV bytes 全部相等，plus-one 字节与 anchor 字节全部不同；`c706` store 的 immediate little-endian 等于 `0x7e5bc4`。逐条见 result.txt 第 6 节。
- result.txt：32214 bytes，LF 373，CR 0，反引号 0；最终 sha256 `b9ec6d5baffc7177c9fe5bef38546923e9b47992fe2109ac5189ad979b7d6735`。
- 可复算的 body 自统计（result.txt 第 8 节标题行之前）：sha256 `1b8311dc8045d8dc4725b1ecfa49a0df574930e221d11635f9cda12a16dc5596`，LF 367，CR 0，反引号 0；已由外部脚本复算一致。

## 预算

请求轮次 80；实际使用约 11 个工程轮次（基础取证 1、脚本编写 1、执行与修订 9）。最后一次完整运行耗时约 31.5 秒；单遍 TSV 流式扫描耗时见 result.txt 第 1 节。
