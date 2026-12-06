# R284 证据索引

镜像：ra2bench/gamemd.exe  sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476  size 4825360  ImageBase 0x400000
段表 raw：.text 0x1000/0x3e0000 | .rdata 0x3e1000/0x31000 | .data 0x412000/0x6c000（VA 后备止 0x87e000）| .rsrc 0x47e000/0x19000 | .detour 0x497000/0x3000
注意：.rsrc 在 VA 0xb7a000、.detour 在 VA 0xb93000 仍有文件字节，故「文件后备止 0x87e000」只对 .data 成立。

## 主会话脚本（按运行顺序）
| 文件 | 结论 | 控制 |
|---|---|---|
| m01_recon.py | 0x7eb84c 9 槽；五注册站点 0x533147/1bb/22f/2a3/317 | 侦察，无断言 |
| m02_blocks.py | 42 个内联 vtable 写入 → 38 个 vtable / 38 个 RTTI 名 / 1 个重复 | 侦察 |
| m03_blocksize.py | 89 分配（4×41 / 8×48）；42 个命令对象 | 侦察 |
| m04_ctors.py | 14 个候选地址全镜像 e8 调用者普查（0x538780 有 47 个，0x535c00 有 5 个） | 侦察 |
| m05_slots.py | 38 张命令 vtable 各 9 槽全 dump；14 候选无一是 vtable 槽 | 侦察 |
| m06_xref_bytes.py | 字节级 rel32 交叉引用；9 个兄弟 vtable RTTI 名 | 侦察 |
| m07_wave2.py | 0x533360..0x533c60 全反汇编 715 条 | 侦察 |
| m08/m09/m10/m11/m12/m13 | 89 注册表逐步迭代（m12 只读 operands[0]、m13 块边界串扰，均被 m14 取代） | 见各自 txt |
| **m14_final.py** | 89/89 分块状态机表（42 inline + 47 ctor） | 9 PASS / 1 FAIL（P8 判据错，m20 修正） |
| m15_recalc.py | 复核 #1044/#1045 数字 | 14 PASS / 2 FAIL（FAIL 均为判据写法） |
| **m16/m24_slots.py** | 0x7e182c / 0x7e184c **7 槽**（R283 写 5）；槽 1 = 相等判定、槽 2 = 扩容 | 7 PASS / 0 FAIL |
| **m18_final.py** | RTTI 改判 .data 后 46/46 类命中；容器与入口 | 22 PASS / 2 FAIL（体长判据） |
| **m19/m21_bounds.py** | 四成员分支可达 walk：35/81/90/71 条，2/2/2/3 出口 | 10 PASS / 0 FAIL |
| **m20_final.py** | 89 注册 + 46 类 + CreateTeam 两段式 | 17 PASS / 0 FAIL |
| **m22_audit_recalc.py** | 审计 #1046 三条订正复算（0x538780=35、4 个无参 ctor、.data 界措辞） | 7 PASS / 0 FAIL |
| **m25_final.py** | 本轮全部数字一次性复算 | **36 PASS / 0 FAIL** |

## 子代理产物
- _r284/A_wave2.py + A_wave2.txt（#1044 hy4flash-free/exec，13 轮 131 s，715 条 / 47 分配 / 47 插入 / 9 ctor；8 控制项 7 PASS 1 FAIL，FAIL 系卡面写错「分配数必为偶数」）
- _r284/B_container.py + B_container.txt（#1045 hy4flash-free/exec，13 轮 131 s；字段读写普查正确，四成员体长全部截断在第一个 ret）
- _r284r/audit*.py + audit*.txt（#1046 deepseek-v4.1-flash/audit，16 轮 267 s；12 CONFIRMED / 2 PARTIAL / 0 REFUTED）

## 写入脚本
- _r284b/w1_append.py 43 PASS / 0 FAIL（R14 2.352 CR 1081 / 台账 1405 CR 337 / LEAD_LOCK SI CR 137 / 看板 R284 CR 0，四个文件均 wx 备份 + 回读）
- _r284b/w3_pin.py 9 PASS / 0 FAIL（C16 新钉 1ea35b15bd4ec78c，340 节全钉 unpinned 0，2.352 = 7850 B）

## 门禁
lead/next_re_20261117_r14/check_disc.py（GATE_VER R166）exit 0：C10 ok R166 / C19 6de76442 / C20 三路一致 / C15 340 节 / C16 340 节 pinned 340 unpinned 0。
反控：lead/next_re_20261117_r14_real/check_disc.py 是 R102 旧副本，跑它必报 C10/C11 两 FAIL，不构成门禁结论。
