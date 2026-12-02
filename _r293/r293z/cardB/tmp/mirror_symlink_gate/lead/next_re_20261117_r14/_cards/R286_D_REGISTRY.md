# R286-D-REGISTRY · 命令对象注册表 42 个填充块的类归属表

## 目标
只做一件事：把 0x532150..0x533380 之间的 42 个填充块的「槽位下标 -> 命令类 vtable -> 槽 1 INI 键串」三列对应表打出来。禁止动态。

## 已确认前提（主会话实测，直接使用）
1. 镜像 ra2bench/gamemd.exe，ImageBase 0x400000，sha256 前 16 位 73201cc021497c95。
2. 归段必须按 RVA：VA = 0x400000 + RVA。.text RVA 0x1000 VS 0x3df38d RS 0x3e0000；.data RVA 0x412000 VS 0x367be4 RS 0x6c000。若用 VA 直接比段会误命中 .data（0x55f6e0 这类地址会落到 .data 的 VA 区间），本轮已踩过这个坑。
3. 0x87f658 是容器对象 this（不是数组指针）：ctor 0x40bdd0 写 vtable 0x7e182c 与默认步长 0xa 到 0x87f66c；dtor 0x40be10 改 vtable 0x7e184c；扩容经 call dword ptr [vtable+8]。
4. 0x87f65c 是容器内的元素指针数组，0x87f668 是 count，0x87f66c 是扩容步长 0xa。
5. 42 个填充块的 count 写入点（mov dword ptr [0x87f668], ecx）地址已实测为：0x5321c1、0x53222e、0x53229b、0x532308、0x532375、0x5323e2、0x53244f、0x5324bc、0x532529、0x532596、0x532603、0x532678、0x5326e4、0x532751、0x5327c6、0x532832、0x53289f、0x53290c、0x532979、0x5329e6、0x532a53、0x532ac0、0x532b2d、0x532b9a、0x532c07、0x532c74、0x532ce1、0x532d4e、0x532dbb、0x532e28、0x532e95、0x532f02、0x532f6f、0x532fdc、0x533049、0x5330b6、0x533123、0x533190、0x5331ce、0x533242、0x5332b6、0x53332a（共 42 个，步长 0x6c/0x6d/0x74/0x75 混合）。
6. 每块结构：先按 count 与 cap 比较走扩容，再 inc count，再 mov [0x87f65c] 取数组基址，再 mov [ecx+eax*4], esi 或 edx 写元素，再 push 4 / call 0x7c8e17 分配 4 字节对象，再 mov dword ptr [eax], <vtable> 写 vtable，再 mov esi,eax。
7. 42 块写出的 vtable 共 38 个不同地址：0x7eb84c、0x7eb874、0x7eb89c、...、0x7ebe14（步长 0x28）。

## 具体任务
1. 对 42 个 count 写入点，各自取「写元素时 eax 的值来源」判定槽位下标。做法：count 写入前有 mov eax, ecx（ecx = 旧 count），所以数组下标就是旧 count 值；若某块不是这个形态，如实报告。
2. 对每块取出其 vtable 常量地址（mov dword ptr [eax], 0x7eXXXX）。
3. 对每个 vtable 地址，读 vtable+4 的槽 1 函数指针，再判定该函数返回哪个 INI 键串（形态有两种：mov eax,<静态串> ; ret；或 sprintf 到 0xa8f5b4 后用寄存器返回）。给出键串内容或 "sprintf:<格式串>"。
4. 输出三列表：块序号 / 槽位下标 / vtable / 槽 1 函数地址 / 键串。
5. 判定 42 与 46 的差：哪 4 个类没有出现在这 42 块里（对照已知 46 类集合，46 类里包含 InfantryTab、UnitTab、DefenseTab、StructureTab、TeamCreate_%d、TeamSelect_%d、TeamAddSelect_%d、TeamCenter_%d、Taunt_%d、SidebarDown、SidebarUp 等）。若无法确定 46 全集，只报告本表 42 条与键串去重结果。
6. 反控：
   - 正控：0x5321c1 与 0x53222e 两块必须被列出。
   - 正控：0x7ebdec 这块必须对应到本表某一行。
   - 反控：若某块的元素写入寄存器是 edx 而非 esi，必须如实标注（本轮已实测 0x532684 与 0x5327d2 两处是 edx）。
   - 反控：段归必须按 RVA，若出现取到全 0 字节或明显非指令字节，必须报告并修正。

## 输出与交付
- 脚本写 /home/t628/projects/ra2-campaign-forge/_r286/D_registry.py，输出 _r286/D_registry.txt
- 一条命令完成：cd /home/t628/projects/ra2-campaign-forge && timeout 480 python3 _r286/D_registry.py > _r286/D_registry.txt 2>&1
- 脚本末尾打印 PASS/FAIL 汇总行。
- 只用 disasm_lite，命中地址再单点 detail。带 timeout。不得修改 _r286/ 以外任何文件，绝对不要写 _r285。

## 交付格式
最终回答给出：脚本与 txt 路径、三列表全文（42 行）、42 与 46 的差、两项反控结果、PASS/FAIL 汇总。时间紧就先出表，再补反控。
