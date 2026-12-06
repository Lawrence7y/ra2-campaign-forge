# S457-R457-AUDIT HY4-free 跨卡只读反证结果

轮次: 本审计共 9 次工具调用（含读卡、定位、3 次取证修正、2 次复算、SHA 口径追查、产物写入）。OVERTIME: 否（申请 65 轮，未超）。

产物: /home/t628/projects/ra2-campaign-forge/_r457/audit_recheck.md（本文件）。全程只读，未修改 R14_COMMON/LEAD_LOCK/LEDGER/STATUS_BOARD/BOARD_ARCHIVE 或任何受保护文件；tempfile 副本在 /tmp 下创建后已删除。

取证方法: 用 pefile 读段表（注意 s.VirtualAddress 是 RVA，段 VA 需加 ImageBase 0x400000），capstone 从已知函数入口 0x7CF7E8 局部 detail 解码到 0x7CFA10，只取 0x7CF980..0x7CFA10 窗口，未做全段 detail。

## 0 镜像基线（实测）

EXE_SIZE 4825360；EXE_SHA-256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；ImageBase 0x400000。

段表（VA/VSIZE/RAWSIZE）：.text 0x401000/0x3df38d/0x3e0000；.rdata 0x7e1000/0x30074/0x31000；.data 0x812000/0x367be4/0x6c000；.rsrc 0xb7a000/0x18128/0x19000；.detour 0xb93000/0x2718/0x3000。

.text SHA-256 两种口径：按 VirtualSize bf9d56aea20a9e52432bbc152e8ff08d334712955e2689455770b8333779908e；按 SizeOfRawData c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738。两者是口径差异，非文件变化。

## 1 局部反汇编与门控反证（卡A）

从入口 0x7CF7E8 解码，0x7CF980..0x7CFA10 内 47 条指令，全部逐条含地址、字节、助记符、操作数。关键序列实测：

007CF980 8b4904 mov ecx,[ecx+4]；007CF983 894a04 mov [edx+4],ecx；007CF986 8b4df0 mov ecx,[ebp-0x10]；007CF989 8d0cf9 lea ecx,[ecx+edi*8]；007CF98C 894a08 mov [edx+8],ecx；007CF98F 895104 mov [ecx+4],edx；007CF992 8b4a04 mov ecx,[edx+4]；007CF995 895108 mov [ecx+8],edx；007CF998 8b4a04 mov ecx,[edx+4]；007CF99B 3b4a08 cmp ecx,[edx+8]；007CF99E 7563 jne 0x7CFA03。

计数与 OR 序列：007CF9A0 8a4c0704 mov cl,[edi+eax+4]；007CF9A4 83ff20 cmp edi,0x20；007CF9A7 884d0f mov [ebp+0xf],cl；007CF9AA fec1 inc cl；007CF9AC 884c0704 mov [edi+eax+4],cl。四个 dword OR：007CF9C4 0919 or [ecx],ebx；007CF9D3 0918 or [eax],ebx；007CF9EA 095904 or [ecx+4],ebx；007CF9FE 0938 or [eax],edi。汇合点 007CFA00 8b5df4 mov ebx,[ebp-0xc]；007CFA03 8b45f0 mov eax,[ebp-0x10]；007CFA06 891a mov [edx],ebx；007CFA08 895c13fc mov [ebx+edx-4],ebx；007CFA0C ff08 dec [eax]。

窗口内 5 条跳转实测：0x7CF99E jne 0x7CFA03；0x7CF9B0 jae 0x7CF9D7；0x7CF9B6 jne 0x7CF9C6；0x7CF9D5 jmp 0x7CFA00；0x7CF9DB jne 0x7CF9ED。

不等路径反证：扫描 0x7CFA03 起窗口内全部跳转，落回 0x7CF99E..0x7CFA00 区间的为 0 条；四个 OR 全在开区间 (0x7CF99E, 0x7CFA00)。结论：不等分支 0x7CF99E 直接跳 0x7CFA03，跳过全部四个 OR；不存在不等路径仍执行 OR 的路径。相等路径上四个 OR 全可达，但受旧计数字节二级条件门控：0x7CF9B6 jne 0x7CF9C6 控制 0x7CF9C4（旧计数非零则跳过该 OR），0x7CF9DB jne 0x7CF9ED 控制 0x7CF9EA（旧计数非零则跳过该 OR）；0x7CF9D3 与 0x7CF9FE 在各自低/高组内必执行。不存在相等路径跳过全部四个 OR 的路径。

卡A门控事实成立，未被反证。但相等原因仍只能写为结构对称性假设，不能升格为运行时双向链自洽或函数指针——0x7CF998 比较的 [edx+4]/[edx+8] 在比较前已被 0x7CF980..0x7CF995 连续互写构造，静态无法证明其是原始前后指针。H3 判定保留。

## 2 锚点统计（实测，格式 label: .text / 全镜像）

8b4904 575/575；894a04 196/196；8b4df0 31/31；8d0cf9 4/4；895104 269/269；895108 247/247；8b4a04 348/348；3b4a08 3/3；8a4c0704 2/2；884c0704 2/2；0919 6/8；0918 2/2；095904 2/2；0938 9/9；891a 35/37；ff08 151/173。

目标地址探针 16/16 全 True。反控 deadbeef 0/0；894f05 0/0，符合预期。

错锚 VA+1 探针：0x7CF981 起 490489 命中 46/46（非唯一）；0x7CF99C 起 4a0875 命中 3/3；0x7CF9C5 起 19bb00 命中 1/1。错锚与真锚字节不同，探针设计有效。

## 3 E8 rel32 调用点（实测）

原始 rel32 扫描（.text 全段逐字节查 E8 且 next+rel==0x7CF7E8）得 3 处：0x7C9406、0x7D0FD8、0x7D101C。逐候选局部对齐解码全部确认为 call 0x7CF7E8：0x7C9406 字节 e8dd630000；0x7D0FD8 字节 e80be8ffff；0x7D101C 字节 e8c7e7ffff。

口径差异复算：用 disasm_lite（detail=False）从 0x7C0000 起 64K 任意起点扫描，命中 0 条——因为 0x7D0FD8/0x7D101C 落在 0x7C0000+0x10000=0x7D0000 之外，且起点非指令边界会漏报。这解释了卡A为何强调必须以候选局部对齐为准，不能用 64K 任意起点扫描。卡A的 3 处调用点结论成立，未被反证。

## 4 C11 独立复算（卡B）

DISC_RECHECK.tsv 共 31 行（30 条纪律）。C11_FROZEN（claims-有 集合，冻结档）实测为 12 个 id：1/2/5/6/7/8/9/10/18/20/24/25。gap（claims-无）12 个 id：3/4/11/12/13/14/15/17/22/26/27/28。gap 与 C11_FROZEN 交集为空，实测确认。

最小合法窗口（w0 严格晚于立条落盘上界，round 大于立条轮次 17，at 取窗口末 w1）：3/4 为 R038 at 12:01:13；11/12 为 R039 at 12:26:22；13/14/15 为 R040 at 12:36:52；17/22 为 R043 at 13:24:25；26/27/28 为 R047 at 15:25:10。12/12 全部可落地；产物 12/12 存在。窗口表自检 detect_widening 返回 (True, W1..W5 ok, 28 windows, 30 snapshots, 5 dup)；SNAPSHOT_MANIFEST_SHA256 实测 418bf81e19c3faaf902c9b043eeac3db264a1676cbb67b991bb8ce9cfc3d95ce，与登记值一致。最紧窗口 R040 = 630 秒，实测确认。

验证器复算：tempfile 构造的 12 条最小合法自述行 12/12 通过 verify_recheck_line；每条 3 个反控（at 早于立条、round 窗口错配、anchors 全零）共 36/36 被拒；真产物 12/12 返回 False，理由统一为 R1 本纪律自描述行数为 0。全部与卡B一致。

## 5 C17a 集合与 SHA（实测）

C17a 六条：3/4 在 R038、22 在 R043、26/27/28 在 R047。SHA 口径为按整数 round 的 discipline|round|at 逐行排序、换行拼接取 UTF-8 sha256。body 实测为：
3|38|2026-11-22T12:01:13+08:00
4|38|2026-11-22T12:01:13+08:00
22|43|2026-11-22T13:24:25+08:00
26|47|2026-11-22T15:25:10+08:00
27|47|2026-11-22T15:25:10+08:00
28|47|2026-11-22T15:25:10+08:00

SHA-256 实测 d89488c62756629e51a81290550044922f04ef885ecad23b43af4b470b3f6781，与调度卡预期完全一致。注意：若用 R 前缀三位（R038）或 tab/空格分隔会得不同 SHA，卡B的口径是整数 round 加竖线，此点需在重钉时原样保留以免 SHA 失配。

C17b 复用 at 实测：按 at 计数，12:01:13→2、12:26:22→2、12:36:52→3、13:24:25→2、15:25:10→3。卡B只把 13:24:25→2 与 15:25:10→3 列为新增复用，其余同 at 因产物轮次元组相同不构成复用（卡B证据 C17B_NOTE 已声明）。按卡B口径的 2 个 at 实测一致。

## 6 卡B关键论断的反证尝试

是否存在某 id 可用更晚窗口避开 C17a：3/4 的产物路径含 R61（R17_R61_FACTINDEX_V58），R061 窗口 18:23:34 至 18:26:40，严格晚于立条上界 11:48:35，可用 R061 避开 C17a（卡B已指出这一点）。11/12/13/14/15/17 的最小轮次本身即可避开。22/26/27/28 的产物路径分别含 R84/R78/R81/R88（R17_R84_T1_NARRATIVE、R17_R78_T1_RECLASS、R17_R81_T2_EVID、R17_R88_T1_SEMDEF），窗口表上限 R065，任何合法 round 都小于产物轮次，结构性无法避开 C17a，实测确认。因此不存在对全部 12 行都不触发 C17a 的自然写法（3/4 需推到 R061 才可以，但这仍属合法窗口内）。

C18 结构断言 claims-有集合等于冻结档集合是否必须解除：冻结档是原 claims-有 12 个 id。补写并翻转 gap 12 行后，claims-有由 12 变 24，冻结档仍 12，两者不再相等，该断言在补写场景下必然失效，必须解除或改写为补写后口径。实测联动量：c11b_gap 12 变 0；c11_ok 0 变 12；c11_unver 12 变 0；claims_you_rows 12 变 24；claims_none_rows 19 变 7；frozen_rows 仍 12；c17_checked 0 变 12。全部与卡B一致。

## 7 结论与风险注记

卡A（H3）未被反证：门控位图写入的控制流事实成立，E8 三调用点成立，锚点计数成立。风险注记：相等原因不可升格为双向链自洽；[edi+eax+4] 字节数组运行时身份未知；三个调用点中哪个是唯一逻辑入口未静态确认；调用点 add esp,0x14 清 5 个 dword 与局部 2 入参不一致，需结合前文或调用约定再证。

卡B（H2 结构阻塞）未被反证：gap 与 C11_FROZEN 交集为空、12/12 最小行可验证、真产物 R1 缺行、补写后 C11 良性翻转、C17/C18/C11b 钉漂移，全部实测一致。风险注记：C17a SHA 强依赖整数 round 加竖线的序列化口径，重钉时必须原样采用，否则 SHA 失配；C17b 复用 at 的判别需同时要求产物轮次元组不同，不能只按 at 计数；22/26/27/28 的结构阻塞源于产物路径目录名，属窗口表上限的结构性事实，除非改判据否则无法绕开。

两卡结论均成立，无需推翻；上述风险注记应在最终合并时保留。

轮末：实际轮次 9；OVERTIME 否。
