# R75-CENSUS-EXEC — 文本层控制字节独立普查

## 步骤 1 — 判别算子与计数

判别算子（与 census_exec_r75.py 中 classify 一致）：文件扩展名小写后属于 BIN_EXT 集合即判二进制；否则原始字节能被严格 UTF-8 解码则判文本，不能则试严格 GB18030，能解码判文本，两者皆失败判二进制。C0 扫描只对判为文本的文件执行。

理由：UTF-8 是本库正文与源码主编码；GB18030 是 GBK/GB2312 超集，使 lead 下遗留中文文本转储计入文本而不被误当二进制；扩展名清单使 .yrm/.map/.mix 等容器或导出物即使字节碰巧可解码也永不进入扫描。

BIN_EXT = .7z .bin .bmp .dll .exe .gif .gz .ico .jpeg .jpg .map .mix .obj .pdb .png .sav .shp .tar .tlb .zip

实测：文本 4658 个，二进制 82 个，合计 4740 个。

分类原因分布：UTF-8 文本 4582，GB18030 文本 76，扩展名二进制 67，解码失败二进制 15。

扫描范围：根 /home/t628/projects/ra2-campaign-forge；跳过 .git、__pycache__、lead/next_re_20261117_r14/R17_LEAD_BASELINE/。

## 步骤 2 — C0 控制字节站点清单

扫描定义：字节值 0x00-0x1f 中排除 0x09/0x0a/0x0d。实测总命中 61 个，分布在 9 个文件。

| 文件相对路径 | 字节偏移 | 字节值 | 行号 |
|---|---:|---:|---:|
| lead/ROUND_SUBAGENT_LOG_TRIGOAL_20261017.md | 374893 | 0x01 | 3465 |
| lead/LEAD_LOCK | 4722 | 0x07 | 18 |
| lead/qc161_u0400_trip/d09a_c2_candidate/_verify_c2_candidate.py | 4169 | 0x06 | 87 |
| lead/re_d13_ruling_20261112/e3_stack_sampler_candidate.py | 28660 | 0x1b | 583 |
| lead/re_d13_ruling_20261112/WOW64_RECEIPT.md | 6511 | 0x0c | 141 |
| lead/re_d13_ruling_20261112/WOW64_RECEIPT.md | 6579 | 0x0c | 142 |
| lead/re_d13_ruling_20261112/WOW64_RECEIPT.md | 6717 | 0x0c | 143 |
| lead/re_d13_ruling_20261112/WOW64_RECEIPT.md | 6802 | 0x0c | 144 |
| lead/re_d13_ruling_20261112/WOW64_RECEIPT.md | 6828 | 0x1b | 144 |
| lead/next_re_20261117_r14/R14_COMMON.md | 31239 | 0x00 | 186 |
| lead/next_re_20261117_r14/R14_COMMON.md | 31268 | 0x00 | 186 |
| lead/next_re_20261117_r14/R14_COMMON.md | 31298 | 0x00 | 186 |
| lead/next_re_20261117_r14/R14_COMMON.md | 31486 | 0x00 | 187 |
| lead/next_re_20261117_r14/R14_COMMON.md | 31516 | 0x00 | 187 |
| lead/next_re_20261117_r14/R14_COMMON.md | 31545 | 0x00 | 188 |
| lead/next_re_20261117_r14/R14_COMMON.md | 31673 | 0x00 | 188 |
| lead/next_re_20261117_r14/R14_COMMON.md | 31937 | 0x00 | 194 |
| lead/next_re_20261117_r14/R14_COMMON.md | 31958 | 0x00 | 194 |
| lead/next_re_20261117_r14/R14_COMMON.md | 32050 | 0x00 | 195 |
| lead/next_re_20261117_r14/R14_COMMON.md | 32212 | 0x00 | 196 |
| lead/next_re_20261117_r14/R14_COMMON.md | 32242 | 0x00 | 196 |
| lead/next_re_20261117_r14/R14_COMMON.md | 32268 | 0x00 | 196 |
| lead/next_re_20261117_r14/R14_COMMON.md | 32307 | 0x00 | 196 |
| lead/next_re_20261117_r14/R14_COMMON.md | 32320 | 0x00 | 196 |
| lead/next_re_20261117_r14/R14_COMMON.md | 32433 | 0x00 | 197 |
| lead/next_re_20261117_r14/R14_COMMON.md | 32454 | 0x00 | 197 |
| lead/next_re_20261117_r14/R14_COMMON.md | 32724 | 0x00 | 199 |
| lead/next_re_20261117_r14/R14_COMMON.md | 33268 | 0x00 | 207 |
| lead/next_re_20261117_r14/R14_COMMON.md | 33281 | 0x00 | 207 |
| lead/next_re_20261117_r14/R14_COMMON.md | 33513 | 0x00 | 209 |
| lead/next_re_20261117_r14/R14_COMMON.md | 34020 | 0x00 | 215 |
| lead/next_re_20261117_r14/R14_COMMON.md | 34109 | 0x00 | 215 |
| lead/next_re_20261117_r14/R14_COMMON.md | 34154 | 0x00 | 215 |
| lead/next_re_20261117_r14/R14_COMMON.md | 34816 | 0x00 | 220 |
| lead/next_re_20261117_r14/R14_COMMON.md | 113923 | 0x0c | 704 |
| lead/next_re_20261117_r14/R14_COMMON.md | 114607 | 0x0b | 711 |
| lead/next_re_20261117_r14/R14_COMMON.md | 115196 | 0x00 | 715 |
| lead/next_re_20261117_r14/R14_COMMON.md | 115205 | 0x00 | 715 |
| lead/next_re_20261117_r14/R14_COMMON.md | 115214 | 0x00 | 715 |
| lead/next_re_20261117_r14/R14_COMMON.md | 115223 | 0x00 | 715 |
| lead/next_re_20261117_r14/R14_COMMON.md | 115232 | 0x00 | 715 |
| lead/next_re_20261117_r14/R14_COMMON.md | 116173 | 0x00 | 722 |
| lead/next_re_20261117_r14/R14_COMMON.md | 116235 | 0x00 | 722 |
| lead/next_re_20261117_r14/R14_COMMON.md | 116303 | 0x00 | 722 |
| lead/next_re_20261117_r14/R14_COMMON.md | 116314 | 0x00 | 722 |
| lead/next_re_20261117_r14/R14_COMMON.md | 116502 | 0x07 | 725 |
| lead/next_re_20261117_r14/R14_COMMON.md | 116591 | 0x00 | 725 |
| lead/next_re_20261117_r14/R14_COMMON.md | 117357 | 0x00 | 733 |
| lead/next_re_20261117_r14/R14_COMMON.md | 117368 | 0x00 | 733 |
| lead/next_re_20261117_r14/R14_COMMON.md | 117379 | 0x00 | 733 |
| lead/next_re_20261117_r14/R14_COMMON.md | 117705 | 0x00 | 737 |
| lead/next_re_20261117_r14/R14_COMMON.md | 117752 | 0x00 | 737 |
| lead/next_re_20261117_r14/R14_COMMON.md | 117775 | 0x00 | 737 |
| lead/next_re_20261117_r14/R14_COMMON.md | 117996 | 0x0b | 741 |
| lead/next_re_20261117_r14/R14_COMMON.md | 118820 | 0x00 | 747 |
| lead/next_re_20261117_r14/R14_COMMON.md | 118929 | 0x08 | 749 |
| lead/next_re_20261117_r14/R14_COMMON.md | 118954 | 0x00 | 749 |
| extracted/all_inis/expandmd01_mix_7A742519.ini | 99385 | 0x00 | 5733 |
| extracted/all_inis/expandmd01_mix_7A742519.ini | 99388 | 0x00 | 5733 |
| extracted/all_inis/expandmd01_mix_440C4640.ini | 191417 | 0x00 | 3190 |
| docs/re/re_sprint_S12_report.md | 4700 | 0x0c | 56 |

按文件计数：docs/re/re_sprint_S12_report.md=1；extracted/all_inis/expandmd01_mix_440C4640.ini=1；extracted/all_inis/expandmd01_mix_7A742519.ini=2；lead/LEAD_LOCK=1；lead/ROUND_SUBAGENT_LOG_TRIGOAL_20261017.md=1；lead/next_re_20261117_r14/R14_COMMON.md=48；lead/qc161_u0400_trip/d09a_c2_candidate/_verify_c2_candidate.py=1；lead/re_d13_ruling_20261112/WOW64_RECEIPT.md=5；lead/re_d13_ruling_20261112/e3_stack_sampler_candidate.py=1。

按字节值计数：0x00=46；0x01=1；0x06=1；0x07=2；0x08=1；0x0b=2；0x0c=6；0x1b=2。

## 步骤 3 — 还原字符候选与站点上下文

Python 转义映射：0x00 对应字符 0，0x07 对应 a，0x08 对应 b，0x0b 对应 v，0x0c 对应 f，0x1b 对应 e。表外字节值另列于步骤 3 末尾。

- lead/ROUND_SUBAGENT_LOG_TRIGOAL_20261017.md offset=374893 line=3465 value=0x01 candidate=表外 context=b'ndowed=false` \xe5\xae\x9e\xe9\x99\x85\xe6\x98\xaf\xe9\x9d\xa0\xe8\xa7\xa3\xe6\x9e\x90\xe5\x99\xa8\xe6\x8a\x8a `\x01false` \xe5\xbd\x93\xe5\x81\x87\xe6\x89\x8d\xe7\x94\x9f\xe6\x95\x88\xef\xbc\x8c\xe7\xac\xac 1 \xe8\xa1\x8c\xe5\x9c\xa8\xe8\x8a\x82'
- lead/LEAD_LOCK offset=4722 line=18 value=0x07 candidate=a context=b'T0, not WhatAmI. Site 0x47C427/0x47C42A \x07nd al,1 / 0x47C430 je. There is exactly '
- lead/qc161_u0400_trip/d09a_c2_candidate/_verify_c2_candidate.py offset=4169 line=87 value=0x06 candidate=表外 context=b'orig\xe7\xaa\x97 9B \xe8\xbf\x9e\xe6\x8e\x92\n    struct_needle = b"\x06" + orig_win\n    cn, mn = cand.count(str'
- lead/re_d13_ruling_20261112/e3_stack_sampler_candidate.py offset=28660 line=583 value=0x1b candidate=e context=b'\x9b\x9e (ok, err)\xe3\x80\x82\n\n    \xe9\x9c\x80\xe8\xa6\x81\xe5\x90\x8c\xe7\x9b\xae\xe5\xbd\x95\xe7\x9a\x84 \x1b3_stackwalker.py\xef\xbc\x88\xe7\x8b\xac\xe7\xab\x8b\xe6\xa8\xa1\xe5\x9d\x97\xef\xbc\x8c\xe5\x90\xab\xe7\xbb\x93'
- lead/re_d13_ruling_20261112/WOW64_RECEIPT.md offset=6511 line=141 value=0x0c candidate=f context=b'\xa7\xe5\x8f\xb7\xe6\x8c\x81\xe7\xbb\xad\xe9\x80\x92\xe5\xa2\x9e 1.2s | \xe4\xb8\x8d\xe8\xa7\xa6\xe5\x8f\x91 | \xe2\x9c\x85 \x0cired=0 |\n| B | \xe5\xb8\xa7\xe5\x8f\xb7\xe5\x86\xbb\xe7\xbb\x93 2.4s | ~1.0s'
- lead/re_d13_ruling_20261112/WOW64_RECEIPT.md offset=6579 line=142 value=0x0c candidate=f context=b' 2.4s | ~1.0s \xe5\x90\x8e\xe8\xa7\xa6\xe5\x8f\x91 **1 \xe6\xac\xa1** | \xe2\x9c\x85 \x0cired=1\xef\xbc\x8c**\xe9\x87\x87\xe5\x88\xb0 7 \xe4\xb8\xaa\xe7\xba\xbf\xe7\xa8\x8b\xe7\x9a\x84\xe6\xa0\x88**\xef\xbc\x88'
- lead/re_d13_ruling_20261112/WOW64_RECEIPT.md offset=6717 line=143 value=0x0c candidate=f context=b' | \xe4\xb8\x8d\xe5\x86\x8d\xe6\x96\xb0\xe8\xa7\xa6\xe5\x8f\x91\xef\xbc\x88\xe6\xae\xb5\xe9\x87\x8d\xe7\xbd\xae\xef\xbc\x89 | \xe2\x9c\x85 \x0cired=1\xef\xbc\x88\xe6\x9c\xaa\xe5\xa2\x9e\xef\xbc\x89 |\n| D | \xe5\x86\x8d\xe6\xac\xa1\xe5\x86\xbb\xe7\xbb\x93 '
- lead/re_d13_ruling_20261112/WOW64_RECEIPT.md offset=6802 line=144 value=0x0c candidate=f context=b' | \xe5\x86\x8d\xe8\xa7\xa6\xe5\x8f\x91\xe4\xb8\x80\xe6\xac\xa1\xef\xbc\x88\xe5\x85\xb1 2 \xe6\xac\xa1\xef\xbc\x89 | \xe2\x9c\x85 \x0cired=2\xef\xbc\x8c\xe7\xac\xac\xe4\xba\x8c\xe6\xac\xa1\xe9\x87\x87\xe6\xa0\xb7 \x1brrors=[] |\n| S'
- lead/re_d13_ruling_20261112/WOW64_RECEIPT.md offset=6828 line=144 value=0x1b candidate=e context=b' \xe6\xac\xa1\xef\xbc\x89 | \xe2\x9c\x85 \x0cired=2\xef\xbc\x8c\xe7\xac\xac\xe4\xba\x8c\xe6\xac\xa1\xe9\x87\x87\xe6\xa0\xb7 \x1brrors=[] |\n| S | \xe5\xae\x89\xe5\x85\xa8 | \xe7\x9b\xae\xe6\xa0\x87\xe8\xbf\x9b\xe7\xa8\x8b\xe5\xad'
- lead/next_re_20261117_r14/R14_COMMON.md offset=31239 line=186 value=0x00 candidate=0 context=b'it0**\xef\xbc\x8c**\xe4\xb8\x8d\xe6\x98\xaf WhatAmI** | [\xe5\xb7\xb2\xe8\xaf\x81] | \x00x47C427 mov al,[esi+0x14] / \x00x47C42A and'
- lead/next_re_20261117_r14/R14_COMMON.md offset=31268 line=186 value=0x00 candidate=0 context=b'[\xe5\xb7\xb2\xe8\xaf\x81] | \x00x47C427 mov al,[esi+0x14] / \x00x47C42A and al,1\xef\xbc\x8824 01\xef\xbc\x89/ \x00x47C430 je'
- lead/next_re_20261117_r14/R14_COMMON.md offset=31298 line=186 value=0x00 candidate=0 context=b'i+0x14] / \x00x47C42A and al,1\xef\xbc\x8824 01\xef\xbc\x89/ \x00x47C430 je 0x47C4A7\xef\xbc\x88bit0=0 \xe8\xb7\xb3\xe8\xbf\x87\xef\xbc\x89 |'
- lead/next_re_20261117_r14/R14_COMMON.md offset=31486 line=187 value=0x00 candidate=0 context=b'\xe7\x95\x99\xe6\x9c\x80\xe8\xbf\x91\xe8\x80\x85\xe4\xba\x8e [esp+0x14] | [\xe5\xb7\xb2\xe8\xaf\x81] | \x00x47C432 cmp esi,[ebp+0x10]\xef\xbc\x9b\x00x47C440 ca'
- lead/next_re_20261117_r14/R14_COMMON.md offset=31516 line=187 value=0x00 candidate=0 context=b'\xe5\xb7\xb2\xe8\xaf\x81] | \x00x47C432 cmp esi,[ebp+0x10]\xef\xbc\x9b\x00x47C440 call [vt+0x48] |\r\n| \x00x47C620 \xe7\x9a\x84'
- lead/next_re_20261117_r14/R14_COMMON.md offset=31545 line=188 value=0x00 candidate=0 context=b'bp+0x10]\xef\xbc\x9b\x00x47C440 call [vt+0x48] |\r\n| \x00x47C620 \xe7\x9a\x84 WhatAmI \xe6\xaf\x94\xe8\xbe\x83\xe9\x9b\x86 = **{6 Bui'
- lead/next_re_20261117_r14/R14_COMMON.md offset=31673 line=188 value=0x00 candidate=0 context=b'it\xe3\x80\x81\xe6\x97\xa0 15/Infantry** | [\xe5\xb7\xb2\xe8\xaf\x81] | \xe9\x97\xb8 \x00x47C3D0 \xe6\xa0\xb8\xe5\x86\x85**\xe9\x9b\xb6** WhatAmI \xe6\xaf\x94\xe8\xbe\x83 |\r\n'
- lead/next_re_20261117_r14/R14_COMMON.md offset=31937 line=194 value=0x00 candidate=0 context=b'v [reg+0x14],reg8 \xe5\xbd\xa2\xe6\x80\x81**\xe4\xbb\x85 1 \xe5\xa4\x84**\xef\xbc\x9a\x00x6F322F or al,1 \xe2\x86\x92 \x00x6F3237 mov [esi+0x'
- lead/next_re_20261117_r14/R14_COMMON.md offset=31958 line=194 value=0x00 candidate=0 context=b'\xe6\x80\x81**\xe4\xbb\x85 1 \xe5\xa4\x84**\xef\xbc\x9a\x00x6F322F or al,1 \xe2\x86\x92 \x00x6F3237 mov [esi+0x14],al | [\xe5\xb7\xb2\xe8\xaf\x81] | \xe7'
- lead/next_re_20261117_r14/R14_COMMON.md offset=32050 line=195 value=0x00 candidate=0 context=b' + \xe9\x80\x90\xe7\x82\xb9\xe6\xa0\xb8 |\r\n| \xe8\xaf\xa5\xe5\x86\x99\xe7\x82\xb9\xe5\xae\xbf\xe4\xb8\xbb\xe5\x87\xbd\xe6\x95\xb0 \x00x6F2B40 = **TechnoClass \xe6\x9e\x84\xe9\x80\xa0\xe4\xbd\x93**\xef\xbc\x88\xe4\xbd'
- lead/next_re_20261117_r14/R14_COMMON.md offset=32212 line=196 value=0x00 candidate=0 context=b' \xe5\x86\x85\xe8\x81\x94\xe5\x90\x8d\xe4\xb8\xb2\xef\xbc\x89 |\r\n| **InfantryClass**(\x00x517A50) / **AircraftClass**(\x00x413D20) /'
- lead/next_re_20261117_r14/R14_COMMON.md offset=32242 line=196 value=0x00 candidate=0 context=b'ryClass**(\x00x517A50) / **AircraftClass**(\x00x413D20) / **UnitClass**(\x00x7353C0) \xe4\xb8\x89\xe6\x9e'
- lead/next_re_20261117_r14/R14_COMMON.md offset=32268 line=196 value=0x00 candidate=0 context=b'rcraftClass**(\x00x413D20) / **UnitClass**(\x00x7353C0) \xe4\xb8\x89\xe6\x9e\x84\xe9\x80\xa0\xe4\xbd\x93\xe5\x9d\x87\xe7\xbb\x8f FootClass \x00x'
- lead/next_re_20261117_r14/R14_COMMON.md offset=32307 line=196 value=0x00 candidate=0 context=b'(\x00x7353C0) \xe4\xb8\x89\xe6\x9e\x84\xe9\x80\xa0\xe4\xbd\x93\xe5\x9d\x87\xe7\xbb\x8f FootClass \x00x4D31E0 \xe2\x86\x92 \x00x6F2B40 **\xe5\x85\xb1\xe7\x94\xa8**\xe8\xaf\xa5\xe5\x86\x99\xe7\x82\xb9'
- lead/next_re_20261117_r14/R14_COMMON.md offset=32320 line=196 value=0x00 candidate=0 context=b'\x89\xe6\x9e\x84\xe9\x80\xa0\xe4\xbd\x93\xe5\x9d\x87\xe7\xbb\x8f FootClass \x00x4D31E0 \xe2\x86\x92 \x00x6F2B40 **\xe5\x85\xb1\xe7\x94\xa8**\xe8\xaf\xa5\xe5\x86\x99\xe7\x82\xb9 | [\xe5\xb7\xb2\xe8\xaf\x81] |'
- lead/next_re_20261117_r14/R14_COMMON.md offset=32433 line=197 value=0x00 candidate=0 context=b'0 \xe5\x90\x84\xe8\x87\xaa\xe5\x9c\xb0\xe5\x9d\x80\xe5\xb7\xb2\xe6\xa0\xb8 |\r\n| BuildingClass(\x00x43B740) **\xe7\x9b\xb4\xe8\xb0\x83** \x00x6F2B40 | [\xe5\xb7\xb2\xe8\xaf\x81] '
- lead/next_re_20261117_r14/R14_COMMON.md offset=32454 line=197 value=0x00 candidate=0 context=b'|\r\n| BuildingClass(\x00x43B740) **\xe7\x9b\xb4\xe8\xb0\x83** \x00x6F2B40 | [\xe5\xb7\xb2\xe8\xaf\x81] | \xe8\xb0\x83\xe7\x94\xa8\xe7\x82\xb9\xe5\xb7\xb2\xe6\xa0\xb8 |\r\n'
- lead/next_re_20261117_r14/R14_COMMON.md offset=32724 line=199 value=0x00 candidate=0 context=b'uilding\xef\xbc\x89\xe7\x9a\x84 bit0 \xe6\x81\x92 1\xef\xbc\x8c\xe5\x94\xaf\xe4\xb8\x80\xe5\x86\x99\xe7\x82\xb9 \x00x6F322F**\xe3\x80\x82\r\n\r\n\xe2\x87\x92 **\xe8\xbf\x99\xe8\xa7\xa3\xe9\x87\x8a\xe4\xba\x86 LIVE-'
- lead/next_re_20261117_r14/R14_COMMON.md offset=33268 line=207 value=0x00 candidate=0 context=b'\x8c\xe7\x9b\xae\xe6\xa0\x87\xe6\xa0\xbc\xe5\x8d\xa0\xe7\x94\xa8\xe8\xa1\xa8\xe3\x80\x8d\xe7\xbc\xba\xe7\x9b\xb4\xe6\x8e\xa5\xe8\xaf\x81\xe6\x8d\xae | \x00x47C738 \xe8\xb0\x83 \x00x47C3D0\xef\xbc\x88\xe9\x80\x89\xe6\x8b\xa9\xe5\xad\x90 0 / \xe6\xa0\xbc'
- lead/next_re_20261117_r14/R14_COMMON.md offset=33281 line=207 value=0x00 candidate=0 context=b'\xe7\x94\xa8\xe8\xa1\xa8\xe3\x80\x8d\xe7\xbc\xba\xe7\x9b\xb4\xe6\x8e\xa5\xe8\xaf\x81\xe6\x8d\xae | \x00x47C738 \xe8\xb0\x83 \x00x47C3D0\xef\xbc\x88\xe9\x80\x89\xe6\x8b\xa9\xe5\xad\x90 0 / \xe6\xa0\xbc\xe5\xaf\xb9\xe8\xb1\xa1\xe9\x93\xbe hea'
- lead/next_re_20261117_r14/R14_COMMON.md offset=33513 line=209 value=0x00 candidate=0 context=b'\xa8\xe6\x96\xb9 GetCellAt \xe5\xbe\x97\xe5\x87\xba** | [\xe5\xb7\xb2\xe8\xaf\x81] |\r\n| \x00x47C72F \xe4\xbc\xa0\xe5\x9d\x90\xe6\xa0\x87 {0,0} \xe6\x98\xaf\xe5\x90\xa6\xe6\x84\x8f\xe5\x91\xb3\xe7\x9d\x80\xe4'
- lead/next_re_20261117_r14/R14_COMMON.md offset=34020 line=215 value=0x00 candidate=0 context=b'\xbc\x9a\xe8\xb0\x83\xe7\x94\xa8\xe6\x96\xb9 can-place \xe6\xa7\xbd [esi+0x1AC] = \x00x449440\xef\xbc\x8c\xe5\x85\xb6\xe4\xbd\x93\xe5\x86\x85 **call 0x47C620 @ 44'
- lead/next_re_20261117_r14/R14_COMMON.md offset=34109 line=215 value=0x00 candidate=0 context=b'\x87\x92 **\xe3\x80\x8ccan-place \xe6\x8b\x92\xe7\xbb\x9d\xe3\x80\x8d\xe4\xb8\x8e\xe3\x80\x8c\xe9\x80\x90\xe6\xa0\xbc \x00x47C738 \xe6\x8b\x92\xe7\xbb\x9d\xe3\x80\x8d\xe5\x9c\xa8\xe9\x97\xb8\xe5\xb1\x82\xe4\xb8\x8d\xe5\x8f\xaf\xe5\x88\x86**\xef\xbc\x9b'
- lead/next_re_20261117_r14/R14_COMMON.md offset=34154 line=215 value=0x00 candidate=0 context=b'738 \xe6\x8b\x92\xe7\xbb\x9d\xe3\x80\x8d\xe5\x9c\xa8\xe9\x97\xb8\xe5\xb1\x82\xe4\xb8\x8d\xe5\x8f\xaf\xe5\x88\x86**\xef\xbc\x9b\xe4\xb8\x94 \x00x449440 \xe5\x9c\xa8 [BType+0x408]=0 \xe6\x88\x96 [build+0'
- lead/next_re_20261117_r14/R14_COMMON.md offset=34816 line=220 value=0x00 candidate=0 context=b'\x89\xef\xbc\x8c\xe7\x94\xa8\xe4\xba\x8e\xe5\x9c\xa8 #DB \xe4\xb9\x8b\xe5\x89\x8d\xe4\xbb\x8b\xe5\x85\xa5\xe3\x80\x81\xe6\x8d\x95\xe8\x8e\xb7 \x00x47C738 \xe7\x9a\x84\xe5\x91\xbd\xe4\xb8\xad\xe7\x8e\xb0\xe5\x9c\xba\xef\xbc\x9f**\xe4\xb8\x8d\xe6\x8e\x88\xe6\x9d\x83\xe5\x88\x99'
- lead/next_re_20261117_r14/R14_COMMON.md offset=113923 line=704 value=0x0c candidate=f context=b'\xe4\xbb\xa3\xe7\xa0\x81\xef\xbc\x8c\xe4\xb8\x94\xe8\x87\xb3\xe5\xb0\x91\xe4\xb8\x80\xe6\x9d\xa1\xe9\x80\x9a\xe9\x81\x93\xe4\xb8\x8d\xe4\xbe\x9d\xe8\xb5\x96 \x0cunction_atlas.tsv \xe7\x9a\x84 entry+size\xef\xbc\x9b\r\n- ('
- lead/next_re_20261117_r14/R14_COMMON.md offset=114607 line=711 value=0x0b candidate=v context=b'\xbb\xe8\xa1\xa8 + \xe6\xb4\xbe\xe7\x94\x9f\xe6\xb4\xbb\xe8\xa1\xa8\xe3\x80\x8d\xe4\xbc\x9a\xe6\x88\x90\xe5\xaf\xb9\xe5\x87\xba\xe7\x8e\xb0\xef\xbc\x8c\x0bt[slot]==entry \xe5\x9c\xa8**\xe6\xad\xbb\xe8\xa1\xa8**\xe4\xb8\x8a\xe4\xb9\x9f\xe8\x83\xbd\xe5\x87\x91'
- lead/next_re_20261117_r14/R14_COMMON.md offset=115196 line=715 value=0x00 candidate=0 context=b'*\xef\xbc\x9a\xe5\xb7\xb2\xe6\x8e\xa5\xe5\x8f\x97\xe7\x9a\x84 5 \xe6\x9d\xa1\xe5\x90\x8c\xe5\x8f\xa3\xe5\xbe\x84\xe5\x85\x88\xe4\xbe\x8b\xef\xbc\x88\x0004393F0 \x00046B5C0 \x00046C890 \x00062AF70 \x000773'
- lead/next_re_20261117_r14/R14_COMMON.md offset=115205 line=715 value=0x00 candidate=0 context=b'\xa5\xe5\x8f\x97\xe7\x9a\x84 5 \xe6\x9d\xa1\xe5\x90\x8c\xe5\x8f\xa3\xe5\xbe\x84\xe5\x85\x88\xe4\xbe\x8b\xef\xbc\x88\x0004393F0 \x00046B5C0 \x00046C890 \x00062AF70 \x0007730F0\xef\xbc\x89\xe5\xbf\x85'
- lead/next_re_20261117_r14/R14_COMMON.md offset=115214 line=715 value=0x00 candidate=0 context=b' \xe6\x9d\xa1\xe5\x90\x8c\xe5\x8f\xa3\xe5\xbe\x84\xe5\x85\x88\xe4\xbe\x8b\xef\xbc\x88\x0004393F0 \x00046B5C0 \x00046C890 \x00062AF70 \x0007730F0\xef\xbc\x89\xe5\xbf\x85\xe9\xa1\xbb**\xe8\xa1\xa5\xe5'
- lead/next_re_20261117_r14/R14_COMMON.md offset=115223 line=715 value=0x00 candidate=0 context=b'\xa3\xe5\xbe\x84\xe5\x85\x88\xe4\xbe\x8b\xef\xbc\x88\x0004393F0 \x00046B5C0 \x00046C890 \x00062AF70 \x0007730F0\xef\xbc\x89\xe5\xbf\x85\xe9\xa1\xbb**\xe8\xa1\xa5\xe5\x90\x8c\xe4\xb8\x80\xe6\xb3\xa8*'
- lead/next_re_20261117_r14/R14_COMMON.md offset=115232 line=715 value=0x00 candidate=0 context=b'\x8b\xef\xbc\x88\x0004393F0 \x00046B5C0 \x00046C890 \x00062AF70 \x0007730F0\xef\xbc\x89\xe5\xbf\x85\xe9\xa1\xbb**\xe8\xa1\xa5\xe5\x90\x8c\xe4\xb8\x80\xe6\xb3\xa8**\xef\xbc\x88\xe6\xb3\xa8\xe6\x98'
- lead/next_re_20261117_r14/R14_COMMON.md offset=116173 line=722 value=0x00 candidate=0 context=b'\xe2\x89\xa52 \xe9\xa1\xb9**\xef\xbc\x89\xe3\x80\x82\xe5\x8f\x82\xe8\x80\x83\xe5\xb7\xb2\xe5\x85\xa5\xe8\xb4\xa6\xe5\xae\x9e\xe4\xbe\x8b\xef\xbc\x9a\x00053AF40\xef\xbc\x88PsyDom\xef\xbc\x8c\xe4\xb8\x89\xe4\xb8\xaa\xe7\xb1\xbb\xe9\x9d\x99\xe6\x80\x81\xe6\x88\x90\xe5\x91\x98'
- lead/next_re_20261117_r14/R14_COMMON.md offset=116235 line=722 value=0x00 candidate=0 context=b'\x89\xe4\xb8\xaa\xe7\xb1\xbb\xe9\x9d\x99\xe6\x80\x81\xe6\x88\x90\xe5\x91\x98\xe5\xae\x9e\xe6\xb5\x8b\xe5\x85\xa8\xe7\x94\xa8\xe4\xb8\x8a\xef\xbc\x89\xe3\x80\x81\x000595740\xef\xbc\x88MapSeedClass\xef\xbc\x8cInstance 0xABDF'
- lead/next_re_20261117_r14/R14_COMMON.md offset=116303 line=722 value=0x00 candidate=0 context=b'stance 0xABDFD8\xe3\x80\x8111\xc3\x97TypeList \xe5\x81\x8f\xe7\xa7\xbb\xe3\x80\x81\x00x2BC=2500/\x00x2C0=5500 \xe9\x80\x90\xe9\xa1\xb9\xe5\x90\xbb\xe5\x90\x88\xef\xbc\x89\xe3\x80\x82\r'
- lead/next_re_20261117_r14/R14_COMMON.md offset=116314 line=722 value=0x00 candidate=0 context=b'DFD8\xe3\x80\x8111\xc3\x97TypeList \xe5\x81\x8f\xe7\xa7\xbb\xe3\x80\x81\x00x2BC=2500/\x00x2C0=5500 \xe9\x80\x90\xe9\xa1\xb9\xe5\x90\xbb\xe5\x90\x88\xef\xbc\x89\xe3\x80\x82\r\n2. **\xe8\xb0\x83\xe7\x94'
- lead/next_re_20261117_r14/R14_COMMON.md offset=116502 line=725 value=0x07 candidate=a context=b'\x9a\xe6\x8b\xbf\xe3\x80\x8c\xe5\x90\x8d\xe5\xad\x97\xe7\x9c\x8b\xe8\xb5\xb7\xe6\x9d\xa5\xe5\xaf\xb9\xe3\x80\x8d\xe5\xbd\x93\xe7\xb1\xbb\xe5\xb1\x9e\xef\xbc\x88\x07-S21-C3 \xe6\x8a\x93\xe5\x88\xb0\xe8\xbf\x87 4 \xe8\xa1\x8c\xe8\xbf\x99\xe4\xb9\x88\xe5\x81\x9a\xef\xbc\x89\xef\xbc\x9bJM'
- lead/next_re_20261117_r14/R14_COMMON.md offset=116591 line=725 value=0x00 candidate=0 context=b'\x8d\xe7\xad\x89\xe4\xba\x8e CALL/JMP_THIS\xef\xbc\x88S01-KPROVED \xe7\x9a\x84 \x00069AE90 \xe5\x8d\xb3\xe5\x9b\xa0\xe6\xad\xa4\xe8\xa2\xab\xe6\x8b\x92\xef\xbc\x89\xef\xbc\x9b\xe5\x8d\x95\xe7\x82\xb9\xe6\x8e\xa8\xe6\x96'
- lead/next_re_20261117_r14/R14_COMMON.md offset=117357 line=733 value=0x00 candidate=0 context=b'**\xe3\x80\x82\r\n\r\n**\xe5\xb7\xb2\xe7\x9f\xa5\xe9\xa1\xbb\xe6\xa0\x87\xe6\xb3\xa8\xe7\x9a\x84 3 \xe8\xa1\x8c**\xef\xbc\x9a\x0006C9890\xe3\x80\x81\x000631CC0\xe3\x80\x81\x0004AB9B0\xe3\x80\x82\r\n\r\n**\xe8\xbf'
- lead/next_re_20261117_r14/R14_COMMON.md offset=117368 line=733 value=0x00 candidate=0 context=b'\xe5\xb7\xb2\xe7\x9f\xa5\xe9\xa1\xbb\xe6\xa0\x87\xe6\xb3\xa8\xe7\x9a\x84 3 \xe8\xa1\x8c**\xef\xbc\x9a\x0006C9890\xe3\x80\x81\x000631CC0\xe3\x80\x81\x0004AB9B0\xe3\x80\x82\r\n\r\n**\xe8\xbf\x9e\xe5\xb8\xa6\xe5\x90\x8e\xe6\x9e\x9c\xef'
- lead/next_re_20261117_r14/R14_COMMON.md offset=117379 line=733 value=0x00 candidate=0 context=b'\x87\xe6\xb3\xa8\xe7\x9a\x84 3 \xe8\xa1\x8c**\xef\xbc\x9a\x0006C9890\xe3\x80\x81\x000631CC0\xe3\x80\x81\x0004AB9B0\xe3\x80\x82\r\n\r\n**\xe8\xbf\x9e\xe5\xb8\xa6\xe5\x90\x8e\xe6\x9e\x9c\xef\xbc\x88\xe7\x85\xa7\xe8\xae\xb0\xef\xbc\x8c'
- lead/next_re_20261117_r14/R14_COMMON.md offset=117705 line=737 value=0x00 candidate=0 context=b'\xbd\x9c\xe4\xb8\x8d\xe5\x90\x8c\xe3\x80\x8d**\xe3\x80\x82\xe5\xb7\xb2\xe5\x9b\xa0\xe6\xad\xa4\xe8\xa2\xab\xe5\x90\xa6\xe7\x9a\x84\xe8\xa1\x8c\xef\xbc\x9a\x00069DEB0\xef\xbc\x88\xe4\xba\x94\xe6\xa8\xa1\xe5\xbc\x8f\xe5\x85\xa8\xe6\xb1\x87\xe5\x85\xa5 call 4AED70'
- lead/next_re_20261117_r14/R14_COMMON.md offset=117752 line=737 value=0x00 candidate=0 context=b'0\xef\xbc\x88\xe4\xba\x94\xe6\xa8\xa1\xe5\xbc\x8f\xe5\x85\xa8\xe6\xb1\x87\xe5\x85\xa5 call 4AED70\xef\xbc\x89\xe3\x80\x81\x0004DDDE0\xef\xbc\x88\xe5\x90\x8c\xe5\x9e\x8b\xef\xbc\x89\xe3\x80\x81\x000704350\xef\xbc\x88\xe4\xb8\x89\xe9\x97\xb8\xe5'
- lead/next_re_20261117_r14/R14_COMMON.md offset=117775 line=737 value=0x00 candidate=0 context=b'call 4AED70\xef\xbc\x89\xe3\x80\x81\x0004DDDE0\xef\xbc\x88\xe5\x90\x8c\xe5\x9e\x8b\xef\xbc\x89\xe3\x80\x81\x000704350\xef\xbc\x88\xe4\xb8\x89\xe9\x97\xb8\xe5\x90\x8c\xe5\x9e\x8b\xe4\xbb\x85\xe6\xba\x90\xe5\xaf\x84\xe5\xad\x98\xe5\x99\xa8\xe4\xb8\x8d'
- lead/next_re_20261117_r14/R14_COMMON.md offset=117996 line=741 value=0x0b candidate=v context=b'\xbd\xe4\xbd\x8d\xe3\x80\x8d\xe5\xbd\xa2\xe6\x80\x81 = \xe6\x9e\x84\xe9\x80\xa0\xe5\x99\xa8\xe8\xa3\x85\xe7\x9a\x84\xe6\xb4\xbb\xe8\xa1\xa8 + \x0bt[slot]==entry + \xe5\x86\x99\xe7\x82\xb9\xe5\x9c\xa8\xe8\xa1\x8c\xe5\xa4\x96 + site '
- lead/next_re_20261117_r14/R14_COMMON.md offset=118820 line=747 value=0x00 candidate=0 context=b'\x88\xe6\x9c\x89\xe5\xa4\x96\xe9\x83\xa8\xe5\x8f\x96\xe5\x9d\x80\xe8\xaf\x81\xe6\x8d\xae\xef\xbc\x89\xe4\xbf\x9d\xe6\x8c\x81\xe4\xb8\x8d\xe5\x8a\xa8\xef\xbc\x9b\x00042FF70 \xe5\x89\x94\xe9\x99\xa4\xe3\x80\x82\r\n\r\n**D-46 (A)**\xef\xbc\x9a\xe2\x91\xa2b'
- lead/next_re_20261117_r14/R14_COMMON.md offset=118929 line=749 value=0x08 candidate=b context=b'\xe7\xba\xa6\xe5\xae\x9a\xef\xbc\x88\xe5\xa6\x82 GetLastError \xe2\x86\x92 -1\xef\xbc\x89\xef\xbc\x9b**\x08ool \xe4\xb8\xbb\xe8\xbe\x93\xe5\x87\xba\xe4\xb8\x8d\xe7\xae\x97**\xe3\x80\x82\x00045A640 \xe7\xbb\xb4\xe6\x8c\x81 '
- lead/next_re_20261117_r14/R14_COMMON.md offset=118954 line=749 value=0x00 candidate=0 context=b' \xe2\x86\x92 -1\xef\xbc\x89\xef\xbc\x9b**\x08ool \xe4\xb8\xbb\xe8\xbe\x93\xe5\x87\xba\xe4\xb8\x8d\xe7\xae\x97**\xe3\x80\x82\x00045A640 \xe7\xbb\xb4\xe6\x8c\x81 [\xe9\x9d\x99\xe6\x80\x81\xe6\x8e\xa8\xe6\x96\xad]\xef\xbc\x88S08 \xe4\xbf\x9d\xe6'
- extracted/all_inis/expandmd01_mix_7A742519.ini offset=99385 line=5733 value=0x00 candidate=0 context=b'Again]\r\nSounds=gtimesh2\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n?\x00??\x00?=5'
- extracted/all_inis/expandmd01_mix_7A742519.ini offset=99388 line=5733 value=0x00 candidate=0 context=b'in]\r\nSounds=gtimesh2\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n?\x00??\x00?=5'
- extracted/all_inis/expandmd01_mix_440C4640.ini offset=191417 line=3190 value=0x00 candidate=0 context=b'gest]\r\n1=1g1aKVyj0rhEs5qmlgDUW+J5bOw=\r\n?\x00???(?>'
- docs/re/re_sprint_S12_report.md offset=4700 line=56 value=0x0c candidate=f context=b'\x80\x82\n  $$\text{Max Cells per Foundation} = \x0crac{120 \text{ bytes}}{4 \text{ bytes/cell'

转义表覆盖不到的字节值：0x01；0x06。

## 步骤 4 — 反控与正控

自测项总数 5，FAIL 数 0。

| 自测项 | 结果 | 实测明细 |
|---|---|---|
| N1_clean_large_text | PASS | file=REVERSE_ENGINEERING_AND_PATCHES.md bytes=406585 kind=text(utf-8) hits=0 |
| N2_gamemd_exe_binary | PASS | file=ra2bench/gamemd.exe bytes=4825360 kind=binary(ext) in_census=False |
| N3_one_byte_replacement_minus_one | PASS | file=lead/LEAD_LOCK offset=4722 old=0x07 new=X before=1 after=0 |
| P1_R14_COMMON_48 | PASS | file=lead/next_re_20261117_r14/R14_COMMON.md hits=48 |
| Q_files_partition | PASS | text=4658 binary=82 reason_sum=4740 |

## 步骤 5 — 产物与复跑

脚本：_r75/exec/census_exec_r75.py；报告：_r75/exec/CENSUS_EXEC.md。脚本退出码 0 表示自测全过，非 0 表示存在 FAIL。

