# R508 主会话独立复算与裁定（2026-12-07）

## 基线
EXE ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，size 4825360，ImageBase 0x400000。五节 .text/.rdata/.data/.rsrc/.detour。

## 交付卡
- 任务 2668（S508-R508-A，HY4-free，请80/实40轮6.52分 succeeded，_r508/cardA/）：forensic.py/evidence.json/raw_results.json/forensic_stdout.json；self_test pass=True（正控 0x7c9430 E8=15、E8 入站 36/21、global_reads=2；负控错锚+1/+2 与 deadbeef=0）。卡内首版 raw E8 rel32 口径给出 0/0，卡内末版修正后为 54/55，与主会话纯字节扫描一致。
- 任务 2669（S508-R508-B，HY4-free，请80/实17轮3.40分 succeeded，_r508/cardB/）：forensic.py/evidence.json/raw_results.json/summary.md；正控首槽写=2、三站点=3、0x4aef71 前序=4、call 0x69e580=5、call 0x004f4480=26；负控全 0。结论 H1 断链、H2 确认、H3 三族分离、H4 静态不可判。

## 主会话复算（_r508/main_recompute.json 6/6 PASS、_r508/main_disasm_check.json 8/8 PASS）
1. 纯字节 E8 rel32 入站：0x7c9430=54、0x7cd9f5=55、0x7c8e17=2832、0x69e580=5、0x004f4480=26、0x6d3d10=3。
2. 模式槽字节模式：fc728800=31、2c738800=16（与 R507 一致）。
3. 有界 detail 反汇编复核所有关键小窗口；无整段 detail；无 OOM；无孤儿进程。

## A 线裁定：临界区数组（重大订正 R507）
- 0x7c8e17 六指令：`6a01 push 1; ff742408 push [esp+8]; e820060000 call 0x7c9442; 59 pop ecx; 59 pop ecx; c3 ret`（cdecl 薄 thunk）。
- 0x7c9430 六指令：`ff35c482b700 push [0xb782c4]; ff742408 push [esp+8]; e803000000 call 0x7c9442; pop ecx; pop ecx; ret`。并非 operator new，而是把全局 [0xb782c4] 与参数压栈后转 0x7c9442。
- 0x7c9442 调度核：`cmp [esp+4],-0x20; ja 0x7c946b; push [esp+4]; call 0x7c946e; test eax,eax; ... call 0x7d06e8; 循环; xor eax,eax; ret`。0x7c946e：`cmp esi,[0x87c584]` 上界比较，随后 push 9 → call 0x7cd9f5、call 0x7cfb13、push 9 → call 0x7cda56。A 卡末版另解出 0x7c94b3 经 IAT 0x7e1278 调用 KERNEL32!HeapAlloc（缓存缺失或越界失败路径，参数来自 esi 并向上对齐 16）；成功路径返回 eax 来自 0x7cfb13 的 edi。0x7c9430 thunk 本身无分配 E8，分配在调度核的 IAT 回退路径。
- 0x7cd9f5 完整窗口（主会话有界 detail）：`cmp [eax*4+0x87c2a8],0; lea esi,[eax*4+0x87c2a8]; jne 0x7cda4b; push 0x18; call 0x7c9430; mov edi,eax; ... push 0x11; call 0x7cd917; ... push 0x11; call 0x7cd9f5（自递归）; cmp [esi],0; push edi; call [0x7e11f4]; mov [esi],edi; ... call 0x7c93e8; push 0x11; call 0x7cda56; ... push [esi]; call [0x7e11e8]; ret`。
- pefile IAT 独立解析：0x7e11e8=KERNEL32!EnterCriticalSection、0x7e11ec=KERNEL32!LeaveCriticalSection、0x7e11f4=KERNEL32!InitializeCriticalSection。A 卡扩展窗口另解出 0x7e134c=KERNEL32!FatalAppExitA、0x7e1214=KERNEL32!ExitProcess，但主会话有界复核确认 0x7cda56 在 0x7cda6a ret，0x7cda71/0x7cda7c 两个 IAT 调用属于下一函数，不归入 0x7cda56。
- 裁定：0x7c9430/0x7c9442 是带 HeapAlloc 回退的缓存分配器（16 字节对齐）；0x7cd9f5 是**临界区数组的懒初始化+Enter**例程。全局表基 0x87c2a8，索引 4 字节步进，0x18 字节对象是 CRITICAL_SECTION，经 0x7c9430→0x7c9442 分配路径取得；0x7cda38 `mov [esi],edi` 把 CS 指针写入表项（A 卡 global_write_sites=0 为假阴性，主会话复算推翻）。0x7cda56 是 **LeaveCriticalSection** 包装（7 指令：mov eax,[ebp+8]; push [eax*4+0x87c2a8]; call [0x7e11ec]; pop ebp; ret），实参是数组索引，经 4 字节步进换算为表项。R507 把三调用定性为“堆分配加缓存/全局指针/间接透传”在字节层部分成立（确有 0x18 分配与全局表写），但对象语义应为 Win32 临界区而非游戏对象；0x7cda56 由“间接透传”收敛为确定的 LeaveCriticalSection。
- 0x7cfb13 两处全局读：0x7cfb19 mov eax,[0xb78b94]、0x7cfb63 mov eax,[0xb78b8c]；两辅助 E8：0x7cfe1c、0x7cfecd。语义仍为叶查询函数，留后续。

## B 线裁定：断链与三族分离
- 0x69e580 有 4 个 ret，eax 最后定义 0x69e6f8 mov eax,esi；0x69e6ca mov esi,eax 保存 [0xb077bc] 全局对象指针。
- 0x69e7e0 链：`call 0x69e580; test eax,eax; movsx edx,[eax+6]; mov ecx,[esp+8]（索引非 eax）; cmp ecx,edx; jae; lea ecx,[ecx+ecx*2]; lea eax,[eax+ecx*8+8]（24 字节步进）; movsx ecx,[eax]; movsx edx,[eax+2]; movsx esi,[eax+4]; movsx edi,[eax+6]; mov eax,[esp+0x10]; mov ebx,eax; mov [ebx],ecx; mov [ebx+4],edx; mov [ebx+8],esi`。这是一张 16 位字段表到 32 字节输出结构的拷贝，字段宽 16 位（word），目标 dword 写。
- 0x4aef71 调 0x69e740（字节 e8 caf71e00），非 0x69e580。0x4aef7c..0x4af277 区间 eax 首槽写=0；0x7e2104/0x7e2070 两处写基址为入参 esi（0x4aef92/0x4aefb6）。H1 单链可达拒绝、H2 断链确认。
- 全 .text C7 立即写口径：0x7e2104=41、0x7e2070=40、相隔 0x30 内成对 40 组，分布多函数；0x4af2a0..0x4af800 段内未见该成对写（该段为 0x7e7f7c 写）。R507“十次成对写”应理解为全段多族集合，非单段。
- 0x004f4480 三 call 0x6d3d10 位于 0x4f44df/0x4f44f4/0x4f4515，push 0/1/2，全局 [0x88731c]/[0x887324]；函数体内 0x8872fc/0x88732c 引用=0；0x4f44c9 jne 0x4f451b 门控三站点。模式槽二选一静态不可判（H4）。三族（esi 对象/0x88730c 全局/ebx 全局 0x88731c324）静态分离成立（H3）。

## 仍缺（交 win-main）
运行期确认 0x69e740 返回对象与 0x69e580 返回对象身份；0x6d3d10 间接落点与虚表运行期解析；0x8872fc/0x88732c 全局互斥；0x7cfb13 两全局读的语义。

## 边界
未改 EXE/FACT_INDEX/check_disc.py/判据；未启动 gamemd.exe；无整段 detail；无孤儿进程；未写 FACT_INDEX（本轮只固化取证，升版走版本目录+指针+门禁流程）。
