# S463-R463-A / cardA_summary.md — 0x7D0FCF & 0x7D1013 双调用实证摘要

## 身份与校验
- EXE: `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- length_bytes: **4825360** (0x49A110)
- sha256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- sha256_match_expected(73201cc0...476): **YES**
- ImageBase: 0x400000 ; .text VA=0x401000 raw=0x1000 RawSize=0x3E0000 ; .rdata VA=0x7E1000 raw=0x3E1000 RawSize=0x31000

## 关键实测数字（全部来自本轮一次取证）
| 项 | 实测值 |
|---|---|
| E8@0x7D0FCF 字节 | `e84cfaffff` |
| E8@0x7D1013 字节 | `e808faffff` |
| 两 E8 的 rel32 目标 | 0x7D0A20 / 0x7D0A20（均为 0x7D0A20: True） |
| E8 前 8 字节 A1 / A2 | `c672028bc6505357` / `c672028bc6505357`（相同: True） |
| A1 三 push 源 | eax, ebx, edi |
| A2 三 push 源 | eax, ebx, edi |
| A1 sub[esi+4],edi / add[esi],edi | ABSENT / ABSENT |
| A2 sub[esi+4],edi / add[esi],edi | ABSENT / ABSENT |
| A1 / A2 add esp | ('0x7d0fdd', 'esp, 0x14') / ('0x7d1021', 'esp, 0x14') |
| .text 直接 E8->0x7D0A20 调用点(raw扫描) | 11 处: 0x7c9549, 0x7c9660, 0x7cc8da, 0x7cdddb, 0x7cde0c, 0x7ce014, 0x7ce02c, 0x7d0fcf, 0x7d1013, 0x7d48b1, 0x7d5edc |
| disasm_lite 线性扫描命中 | 0 处 |
| 0x7D0FCF / 0x7D1013 在 xref 集合内 | True / True |
| 错锚 0x7D0A21 命中(lite/raw) | 0 / 0 |
| 随机锚 0x7D0A22 命中(lite/raw) | 0 / 0 |
| 裸字节 e84cfaffff 全镜像 | 1 |
| 裸字节 e808faffff 全镜像 | 1 |
| deadbeef 全镜像 | 0 |
| 函数入口 558bec...8bc1 全镜像 | 2 |

## 判定: **H2**
- 反对 H1: 未同时满足 R461 游标三要素（两处均 sub[esi+4],edi + add[esi],edi）。
  - A1(0x7D0FCF) 写回组合缺失: sub=ABSENT add=ABSENT
  - A2(0x7D1013) 写回组合缺失: sub=ABSENT add=ABSENT
- 定性(H2): 两 E8 均落 0x7D0A20 且自身前缀字节相同；但实参来源/写回方向不构成 R461 式单一缓冲区游标。按 R461/R462 先例归 H2 异构，具体差异见证据全文 S3/S5/S7。
- 支持 H2（写回缺失）: 两处 call 后均无 sub[esi+4],edi / add[esi],edi，而是 `push ebx / push [ebp+0xC] / call 0x7cf7e8 / add esp,0x14` 合并清栈，不构成 [esi]/[esi+4] 游标推进。
- 支持 H2（第二个 call 指向另一函数）: 每处 0x7D0A20 调用后紧跟的第二个 call 实测目标 = 0x7cf7e8（A1@0x7D0FD8 字节 `e80be8ffff`、A2@0x7D101C 字节 `e8c7e7ffff`），并非同一游标的第二次推进。
- 两处彼此同构: A1/A2 前缀字节一致（`c672028bc6505357`）、三 push 源一致（eax,ebx,edi）、第二 call 目标一致（0x7cf7e8）、清栈一致（add esp,0x14）；仅首个 E8 的 rel32 不同（`e84cfaffff` vs `e808faffff`），依调度卡"两处彼此字节相同仅 rel32 不同则可归为同一形态"归为同一形态（均为 H2 型）。
- 已排除: 两个 0x7D0A20 调用落点分歧（实测两者 rel32 自洽、均落 0x7D0A20，错锚 0x7D0A21=0、随机锚 0x7D0A22=0 命中）=> 排除"两个 E8 落点不同"的臆测。
- 已排除: 错锚/随机锚误报（0x7D0A21=0, 0x7D0A22=0 命中），rel32 复算自洽。
- 仍缺(H3 静态边界): 运行期 esi/ebx/edi 所指向对象身份、[ebp+0xC] 实参真实值不可由静态字节判定；窗口外第三参来源不外推。禁止把数据等价升格为函数指针语义。

## 复算方法
- 局部窗口 [0x7D0F6F,0x7D1073) 开 capstone detail=True；全 .text 用 disasm_lite + 裸 E8 rel32 扫描流式统计（未整段 detail）。
- 全部数字由 cardA_evidence.txt S1–S9 实测输出；证据全文见同目录 cardA_evidence.txt。

## 轮次记录
- 实际使用轮次: 4（读卡1 + 一次取证1 + 结论表述修正2）
- 申请轮次: 80；是否 OVERTIME: **NO**
- 产物: cardA_evidence.txt（证据全文 S1–S9 + 更正段）、cardA_summary.md（可复算摘要）
- 收口: 单同步 python3 进程，无 fork/后台子进程，无孤儿进程；EXIT_CODE=0
