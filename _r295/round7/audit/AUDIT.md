# R295F-AUD — 0x5d7655 栈槽身份与两 callee 实参消费跨家族复核（audit, deepseek）

结论：P1..P7 全部 12 个子判定 PASS，0 REFUTED，0 UNDETERMINED。
卡片主张的每一个数字都被独立重算命中，无一处偏差。唯一需要补充的是 P6 的数据流路径措辞（见下）。

- 脚本：_r295/round7/audit/audit.py（sha256 fcb4505d5df614b6cd764aa4cd73dd8aa188bff16f8beec5e4b0ac7cba983aa6）
- 输出：_r295/round7/audit/audit.txt（363 行，sha256 e4c0af1341bf740365f070178c5d816c7e062f378d66fa9b52853e3ea05e1ad4）
- 复算命令：cd /home/t628/projects/ra2-campaign-forge && python3 _r295/round7/audit/audit.py > _r295/round7/audit/audit.txt
- 只读：全程未写入任何托管文件，未触碰门禁脚本，未做动态取证。

## 逐条判定

| 项 | 判定 | 实测 |
| --- | --- | --- |
| P1 PE sha256 | PASS | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，4825360 字节 |
| P2 depth 与槽位 | PASS | depth 0x11c / 0x120 / 0x124；绝对槽 -176 / -184 / -184 |
| P3 eb04 与唯一入边 | PASS | 0x5d7653 eb04 落到 0x5d7659；全语料进入 0x5d7655 的边只有 0x5d7c7a jl |
| P4 两 callee 体统计 | PASS | 84 条 / 6 E8 / ret 0xc；146 条 / 11 E8 / ret 0x10；FF 间接调用均为 0 |
| P5 E8 调用者枚举 | PASS | 0x526d90 三个（0x5cf479、0x5d766b、0x76caab）；0x528c00 六十七个且含 0x5d76a9 |
| P6 0x7b5440 薄壳与实参 | PASS | 5 条指令；0x526da0、0x528c13、0x528c23 均 call 它；共享 esi 经 arg2 进入 ecx |
| P7 类型名不可定 | PASS | 仅约束布局（dword0 为 char*，NULL 回落全局 0x889f64），无类型名 |

## P2 关键复算

约定 depth = entry_esp - current_esp（正向下），每个直接 E8 callee 的首 ret 立即数作为调用方 ESP 补偿。
depth 用 BFS 在 0x5d7590..0x5d7d40 上传播（覆盖 0x5d7c7a jl 回边），320 条指令被到达，0 处 depth 冲突。

- 0x5d759a mov [esp+0x6c], edx：depth 0x11c，0x6c - 0x11c = -176（card 的 -0xb0）
- 0x5d75aa mov [esp+0x68], esi：depth 0x120，0x68 - 0x120 = -184（card 的 -0xb8）
- 0x5d7655 mov esi, [esp+0x6c]：depth 0x124，0x6c - 0x124 = -184（card 的 -0xb8）

saved-edx 槽 -176 与 read 槽 -184 不同；read 槽等于 0x5d75aa 的写槽 -184。
正向别名控制 4 项全部合并成功（-108/-108、-172/-172、-260/-260、-160/-160）；
反向控制 2 项全部正确分离；把 0x525a10 的首 ret 立即数强改为 0x0 或 0x4 时别名分组立即分裂，
说明模型对实测立即数敏感，不是恒真。

## P3 关键复算

0x5d7653 字节 eb04 → 0x5d7659，恰好跳过 0x5d7655 这条 4 字节指令（card 写作 3 字节，实际指令长度 4，跳动结果一致）。
0x5d7c7a 字节 0f8cd5f9ffff → 0x5d7655。全语料分支目标操作数为 0x5d7655 的指令只有这一条。
区域内 0x5d7655 的前驱只有 0x5d7653，且 0x5d7653 是无条件 jmp，不存在落空进入。

## P6 需要补充的一处措辞

卡片写"shared esi 作为 ecx 对象指针传入"。数值上成立，但不是直连：
0x5d7655 从共享槽把值装入 esi，0x5d7662 push esi 落到 callee entry esp 的 +8（arg2），
0x526d9b mov ecx, [esp+0x20] 此时的 depth 为 0x18，故 [esp+0x20] 就是 entry esp +8，即 arg2，
随后 0x526da0 call 0x7b5440。也就是说对象指针经 esi → arg2 → ecx 一跳栈。
另有两点实测补充：
- 0x528c00 内除 card 点名的 0x528c13、0x528c23 外还有第三处 0x528c35 call 0x7b5440，三个 ecx 分别来自三个不同栈参数。
- 全镜像 call 0x7b5440 的调用点共 123 处，0x889f64 全语料被引用 695 次，因此无法由调用点反推类名。

以上不构成 REFUTED，仅作为 P6 正文的精确化建议。

## P7 关键复算

0x889f64 落在 .data 的虚拟尾部（.data va 0x812000，raw 到 0x87e000，虚拟到 0xb79be4），
即 BSS 段，文件里无字节，加载时零填充，所以"空则回落全局"返回的是空 C 串，这由段布局静态确定。
symbols.json（531890 字节）对 0x7b5440 / 0x526d90 / 0x528c00 / 0x5d7590 / 0x889f64 五个地址零命中。
故 INIClass、section、key 语义不得晋升 FACT_INDEX。

## 脚本自测与正反控（audit.txt 内 S1..S11）

- S1 E8 rel32、S2 EB rel8、S3 0F8C rel32 三处跳转算术自测全部 OK
- S4 sha256 可重复
- S5 指令起点判别：0x5d7655 不在 E8 集合、0x5d766b 在，判别器有效
- S6 反向控制：指向 0x401001（指令中段，永不为调用目标）的 E8 调用点 0 个
- S6b 说明：0x401000 有 18 个真实调用者，是首函数，故不能用它当空对照
- S7 depth 算术判别力：0x6c-0x124 与 0x6c-0x11c 相差 8，模型可区分
- S8 所有 callee 都能在 4096 字节窗口内到达首个 ret，补偿表无空缺
- S9 BFS 公理自检：0x114 + push ebx + push esi 复现出 0x11c
- S10 区域内 849 条指令，BFS 到达 320 条，其余为 ret 之后的填充与未达代码
- S11 P2 反证控制：若 0x5d7655 读的是 -0xb0 槽就会与 saved-edx 槽相撞，实测 -184 不相撞

## 内存与流式纪律

insn.tsv 单次流式读取（1392706 行），只在内存保留 849 条区域指令。
capstone 全程 detail=False，仅对函数入口开 4096 字节窗口取首个 ret，未做整段 .text 反汇编。
