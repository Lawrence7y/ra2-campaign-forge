# R460-B 独立复核摘要

- 目标文件 SHA256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (match=True)
- .text: VA 0x00401000, size 0x003E0000
- 对齐 E8 调用点（UNION）: 11 处 -> ['0x7c9549', '0x7c9660', '0x7cc8da', '0x7cdddb', '0x7cde0c', '0x7ce014', '0x7ce02c', '0x7d0fcf', '0x7d1013', '0x7d48b1', '0x7d5edc']
- 目标裸字节 rel32 命中: 11 处（含误锚字节；线性 0，强局部 11）
- 错锚 0x7D0A21: raw=0 linear=0 union=0
- 随机锚 0x7D0A22: raw=0 linear=0 union=0
- push 数分布: {3: 3, 4: 2, 5: 1, 7: 3, 8: 1, 9: 1}
- add esp,imm 分布: {'12': 7, '32': 2, '20': 2}
- 3 push + add esp,0xC: 2/11
- lea/mov->push 形态: 9/11
- 反例: ['0x7cc8da', '0x7cdddb', '0x7cde0c', '0x7ce014', '0x7ce02c', '0x7d0fcf', '0x7d1013', '0x7d48b1', '0x7d5edc']
- 结论: NOT SUPPORTED AS A UNIVERSAL RULE: aligned sites are not uniformly 3push+add esp,0xC; see counterexample list and static boundary below.
- 静态边界: push 窗口可能含无关 prologue；leaf 可用 ret N；寄存器传参/内联变体静态不可排除；未启动 EXE
- 实际轮次: 5/80
- OVERTIME: 否
- 输出文件: /home/t628/projects/ra2-campaign-forge/_r460/cardB_evidence.txt, /home/t628/projects/ra2-campaign-forge/_r460/cardB_summary.md
