# R274-B 执行卡：gamemd.exe 对 .detour 的引用普查 + XYR.dll 是否改写宿主内存

## 背景（主会话已实测，勿重复）
- gamemd.exe ImageBase 0x400000，节表：.text VA 0x401000 vsz 0x3df38d rsz 0x3e0000、.rdata VA 0x7e1000 rsz 0x31000、.data VA 0x812000 vsz 0x367be4、.rsrc VA 0xb7a000、.detour VA 0xb93000 vsz 0x2718 rsz 0x3000 ch 0xc0000040（可读写、无执行位）。
- .detour 首 12 个 dword 清单：0x40, 0x727444(Dtr 字符串 0x497004), 0x25c0, 0x25c0, 0x40f0e0, 0x140, 0, 0, 0x3e1000, 0x608, 0x793000, 0x108。DD[1] = RVA 0x7955c0 = .detour + 0x25c0。
- 注入表 16 个 descriptor + 全零终止，顺序：xyr.dll, KERNEL32, USER32, GDI32, ADVAPI32, SHELL32, ole32, OLEAUT32, WINMM, WSOCK32, DDRAW, DSOUND, VERSION, COMCTL32, IMM32, binkw32。
- 第 0 项 xyr.dll：OFT 0x793148、FT 0x793758（在 .detour 内），FT 只有 1 格 = 0x80000001（按序号导入 1 号）。
- 其余 15 项的 FT 值与原表（0x80f0e0 处，按 RVA 解析）完全相同的 .rdata IAT 地址（如 KERNEL32 = 0x3e10d0），OFT 全部落在 .detour 内。
- XYR.dll 的 11 处 VirtualProtect 站点：0x10024c57 0x10024e0e 0x100251dc 0x100252a9 0x100256ef 0x10026063 0x10026085 0x100260ea 0x1002612a 0x10026156 0x10026172；2 处 VirtualAlloc 站点：0x10024319 0x100243e4（均为 ff 15 绝对 IAT 形式）。

## 本轮要回答的问题
gamemd.exe 自己的代码里有没有任何地方读 .detour 内的东西（字符串 xyr.dll、IAT 槽 0x793758、清单 0xb93000、新 OFT 区）？XYR.dll 里那 13 处内存权限/分配调用是否指向宿主 gamemd 的地址空间，还是只操作自己模块内的内存？哪条观察能区分「xyr 只是被加载、无任何宿主交互」与「xyr 通过 GetProcAddress 得到宿主 API 后改写宿主」。

## 必须产出的可复算证据（一次命令输出全部）
1. 对 gamemd.exe 全镜像（按节逐个读，逐节报区间）做 4 字节对齐 dword 扫描，统计下列目标值出现次数与全部命中偏移（RVA + 所在节）：
   - 0xb93000（清单 VA/RVA）
   - 0x793758（xyr 的 FT 槽 RVA）、0x40b93758（若按 VA 形式存在的对应值）
   - 0x793d68（xyr.dll 名字串 RVA）、0x40b93d68
   - 0x793148（xyr 的 OFT RVA）、0x40b93148
   - 0x7955c0（DD[1]）
   对照：同法统计 0x80f0e0（原表影子）与 0x3e10d0（KERNEL32 IAT）的出现次数。
2. 对 .text 段（0x401000..0x7e038d）做 4 字节对齐扫描，找形如 XX XX 00 00 且值落在 0xb93000..0xb95718 的全部 imm32（即 0x00b9xxxx），报告命中数量与偏移；并同样统计 0x00c0xxxx、0x00a0xxxx 两个不可能存在的区间作为负控（期望 0）。
3. 逐条反汇编 XYR.dll 的 13 个站点前后 48 字节（先判是否 call [0x1003f098]/[0x1003f0b4] 形式），报告每次调用前压栈的地址参数来自哪里（立即数 / 全局变量 / 寄存器由谁赋值），并给出该地址是否落在 0x10000000..0x10056000（本模块映像）内。
4. 对 XYR.dll 的 GetProcAddress 10 个站点（0x1002a6bf 0x1002a794 0x1002baed 0x10030060 0x100365db 0x1003879e 0x100387ba 0x100387ce 等）逐个报告它从哪个模块句柄取函数、请求的函数名（从 .rdata 字符串读），并判定是否属于 C 运行库 API-set 解析（RoInitialize/RoUninitialize/CorExitProcess/FlsAlloc/FlsFree/FlsGetValue/FlsSetValue/InitializeCriticalSectionEx/CreateEventExW/CreateSemaphoreExW/SetThreadStackGuarantee/CreateFile2/MessageBoxW 之类）。
5. 结论回答两个问题，每条必须挂实测数字：gamemd 代码是否静态引用 .detour；XYR 是否静态可证改写宿主内存。数字先实测再填，禁止预估。

## 纪律
- 只在 /home/t628/projects/ra2-campaign-forge 下读写，产物写 _r274/B_*。
- 脚本必须带 timeout，收口前 ps 确认无孤儿进程。
- 严禁对整段 .text 开 md.detail=True 一次性 md.disasm()；用 disasm_lite 或 64KB 分块流式迭代，仅命中点单独 detail。
- 报告用纯文本/表格，不要 Markdown 反引号。
