# R219 跨家族只读审计卡（deepseek）

角色：audit。只读取证，禁止修改任何文件（只能在 _r219_r17/audit_a/ 下写你自己的输出），禁止运行 gamemd.exe。
工作目录 /home/t628/projects/ra2-campaign-forge。目标二进制 ra2bench/gamemd.exe
（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476）。

## 方法约束
- python3 + capstone + pefile；可 import _r219_r17/lib_r219.py 使用 cfg / stats / find_e8_calls_all_text / refs_dword / cstr / dword / u8 / u16 / bytes_at / SECS / IB。
- 严禁对整段 .text 开 md.detail=True 一次性 disasm（会 OOM）；用 disasm_lite 或 <=64KB 分块，命中地址再开 detail。
- 命令全部带 timeout，禁止留孤儿进程。一次命令输出全部结论，不要逐条试探。

## 审计目标：26 条断言，逐条判 TRUE / FALSE / DIFF / SKIP
C1  函数 0x7d4d24 的有界 CFG 恰 207 条指令、647 字节跨度、1 个 ret 在 0x7d4faa。
C2  0x7d4ce0 恰 13 条 / 46 字节 / 1 ret@0x7d4d0d，其首条指令为 cmp dword ptr [0xb783a8], 0。
C3  dword 槽 0xb783a8 在全 .text 中按小端 4 字节出现恰 3 次，地址集合 {0x7d4ce2, 0x7d4cf2, 0x7d4d01}；其中 0x7d4ce2 为 cmp 读、0x7d4cf2 为 inc 写、0x7d4d01 为 inc 写。
C4  0x7d4d24 体内不存在任何写 dword [0x87caec] 或 dword [0x87caf0] 的指令，两槽在体内只被读。
C5  dword 槽 0x87caec 在全 .text 中按小端出现恰 6 次，地址集合 {0x7cce65, 0x7d4df6, 0x7d4e14, 0x7d4e1f, 0x7d4ebf, 0x7d4ec9}。
C6  dword 槽 0x87caf0 在全 .text 中按小端出现恰 5 次，地址集合 {0x7d4e2f, 0x7d4e55, 0x7d4f7e, 0x7d4f88, 0x7d4f96}。
C7  cstr(dword[0x87caec]) == "PST" 且 cstr(dword[0x87caf0]) == "PDT"；两串地址差 0x40（64 字节）。
C8  0x7d4d24 内唯一的 KERNEL32!GetTimeZoneInformation 间接调用在 0x7d4d72，形式为 call dword ptr [0x7e1274]。
C9  IAT 槽 0x7e124c 指向的导入名不是 GetTimeZoneInformation（请实测给出它指向的 DLL!函数名），且 0x7d4de5 的 mov esi, dword ptr [0x7e124c] 之后 0x7d4e08 与 0x7d4e41 两处 call esi 都调同一导入。
C10 0x7d4d24 体内对绝对槽的写入包含 0x87ca60（4 处以上：0x7d4d99 / 0x7d4dad / 0x7d4ef5 / 0x7d4f24 / 0x7d4f4c / 0x7d4f67 中的全部实测集合），且 0x87ca60 与 0x87caec 的地址差为 0x8c。
C11 0x7d4d24 的基本块数为 38（以 jcc 目标为界切分）。
C12 0x7d4d24 体内 0x7d4e6b 与 0x7d4e85 访问槽 0xb783a4，且 0x7d4ea2 写 dword [0xb783a4]；该槽在体内共 3 次访问（2 读 1 写）。
C13 %U 分派落点 0x7cccb4 的第一条指令是 mov eax, dword ptr [0xb78bac]，紧随 0x7cccb9 为 mov dword ptr [0xb78bb0], eax。
C14 %W 分派落点 0x7ccc96 的第一条指令同样是 mov eax, dword ptr [0xb78bac]；0x7ccc96 严格小于 0x7cccb4。
C15 0x7ccca3 处 mov ecx, dword ptr [eax + 0x18] 读取 tm_wday；随后 0x7ccca6 test ecx,ecx / 0x7ccca8 jne 0x7cccaf；0x7cccaf 为 lea esi,[ecx-1]；0x7cccaa 为 push 6 / 0x7cccac pop esi。即 W 分支的阈值 esi = (tm_wday==0 ? 6 : tm_wday-1)。
C16 U 分支不经过 0x7ccca6 的 test，而是 0x7cccc1 mov esi, dword ptr [eax + 0x18] 直接取 tm_wday 作阈值。
C17 两条分支共用尾部 0x7cccc4 mov ecx, dword ptr [eax + 0x1c] 取 tm_yday，且 0x7cccc7 cmp ecx,esi / 0x7cccc9 jge 0x7ccccf 为守卫（yday < 阈值时直接 xor edi,edi）。
C18 0x7cccd5 与 0x7cccdf 两处 idiv 的除数都是 7（分别由 0x7cccd1 push 7 / 0x7cccd4 pop edi 与 0x7cccd7 push 7 / 0x7cccde pop ecx 提供），即模基数为 7，无 6 或 8。
C19 0x7cccd9 mov edi,eax 使 edi = tm_yday/7；0x7ccce1 cmp edx,esi 中 edx = tm_yday%7；0x7ccce3 jl 跳过、0x7ccce5 inc edi 在 edx >= esi 时执行。即 week = yday/7 + (yday%7 >= 阈值 ? 1 : 0)。
C20 %S 落点 0x7cccf4 的第一条指令是 push dword ptr [ebp + 0x14]，且其序列为 0x7cccf7 mov eax,[0xb78bac] / 0x7cccfc mov [0xb78bb0],eax / 0x7ccd01 mov eax,[ebp+0xc] / 0x7ccd04 push [ebp+0x10] / 0x7ccd07 push 2 / 0x7ccd09 push dword ptr [eax] / 0x7ccd0b jmp 0x7ccc6a。
C21 %Y 落点 0x7ccc37 起至 0x7ccc69 的链为：ecx=tm_year([eax+0x14])；esi=tm_year/100；esi+=0x13；esi*=0x64；esi+=tm_year%100；push esi。即 (year/100+19)*100 + year%100，等价于 year+1900（截断除法下恒等）。
C22 %Y 链内不存在 cmp 0x64 / cmp 0 / 负数分支；tm_year 在内存上只被读 1 次（0x7ccc4a）。
C23 数字引擎 0x7ccf44 恰 51 条 / 111 字节 / 1 ret@0x7ccfb2。
C24 全 .text 中 E8 直接调用 0x7ccf44 的站点恰 1 个：0x7ccc6a（即 S/U/W/Y 四条分支共用同一数字引擎调用点）。
C25 全 .text 中 E8 直接调用 0x7d4ce0 的站点恰 3 个：0x7cce4c、0x7cd2de、0x7d29f1。
C26 反控：0x7d4d24 体内不存在 E8 直接调用 0x7d4d24 自身（无自递归）；且 IAT 槽 0x7e1274 的导入名必须可由 pefile 的 DIRECTORY_ENTRY_IMPORT 取出，与 C8 一致。

## 附加要求（必做）
A1  请在审计末尾独立回答：按 C15..C19 的字节语义，%U 与 %W 哪个落在 0x7cccb4？给出你的推导（阈值定义 -> 哪个是周日为首日）。这是本轮的定性核心，不要跳过。
A2  请指出本卡 26 条中凡是你的实测与之不符的，写清你的实测值（地址/指令/数值），不要只写 FALSE。

## 输出
写 _r219_r17/audit_a/a1.txt：逐条 C1..C26 给 TRUE / FALSE / DIFF / SKIP 与实测值 + 依据（地址+指令文本），再写 A1/A2 两节。末尾给汇总行 TOTAL / TRUE / FALSE / DIFF / SKIP。
