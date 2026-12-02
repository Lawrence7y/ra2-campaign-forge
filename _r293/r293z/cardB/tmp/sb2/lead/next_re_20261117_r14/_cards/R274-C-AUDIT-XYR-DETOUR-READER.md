# R274-C 跨家族只读审计卡：核验 XYR.dll 内置 .detour 读取链（规则 D，禁止执行类工作）

## 只读纪律
只允许读文件与运行只读 python3 脚本。禁止修改任何 .md/.tsv/.py 原始产物，禁止写四件套，
禁止派发子代理，禁止 compact_context。产物只写 _r274/C_*。

## 待核验断言（逐条给成立/不成立 + 实测数字；不成立必须写出实测值）
文件：ra2bench/XYR.dll（ImageBase 0x10000000，.text raw 0x400 size 0x3d800，VA 基 0x10001000）
宿主：ra2bench/gamemd.exe（ImageBase 0x400000，.detour RVA 0x793000 raw 0x497000 vsz 0x2718）

A1. 导出入口 0x1002aca5 是转发器：cmp dword [ebp+0xc],1 → jne 跳过；等于 1 时 call 0x10031b76，
    之后 call 0x1002acc8 并把三参数原样转交。要求给出这三条指令的地址与字节。
A2. 0x1002acc8 在 0x1002ad2d..0x1002ad35 依次 push [ebp+0x10]、push [ebp+0xc]（已在 0x1002acd7 载入 esi，决定是否与 reason 同源）、push [ebp+8]，
    然后 call 0x1000bb90。要求判定该调用是否在有条件跳转的控制流之外（即所有路径都会执行）。
A3. 0x1000bb90 体为 cmp dword [ebp+0xc],1 / jne / call 0x10025fc0 / call 0x1000ba80 / mov al,1 / ret 0xc。
    要求给出 0x1000bb90 处完整反汇编（不超过 12 条）与 call 目标。
A4. 0x10025fc0 体为 lea eax,[ebp-4] / push eax / push 0x1003f3c8 / call 0x10025f70 / 判返回值与 [ebp-4]，
    两者都非零才 call 0x10026000(rec, size)。要求核对 push 的立即数确为 0x1003f3c8。
A5. 0x10025f70 体为循环：先 push 0 / call 0x10025b30 得 rec；rec 非零则 push [ebp+0xc]、push [ebp+8]、push rec、
    call 0x10025c80 得下一个 rec，直到返回 0。要求给出循环入口/出口地址。
A6. 0x10025c80 第一件事是 push [ebp+8] / call 0x10025910，用其返回值当 .detour 节基址；
    随后 cmp dword [eax],0x40（小于则 SetLastError(0xbf) 后返回 0）、cmp dword [eax+4],0x727444（不等则同样失败）。
    要求给出这两条 cmp 的地址与字节。
A7. 0x10025910 体为：参数为 0 时 call dword [0x1003f0c0]（GetModuleHandleW）取模块基址；
    校验 MZ(0x5a4d)、PE(0x4550)、NumberOfSections([pe+6])、节表起点 = pe + NumberOfSections? 否，应为 pe + SizeOfOptionalHeader + 0x18；
    以 0x28 为步长逐节用 0x1002b680(strcmp) 与 0x1003f3e8 比较节名；命中后再要求节项 +0xc 与 +0x10 都非零。
    要求核对 0x1003f3e8 处字节确为 2e 64 65 74 6f 75 72 00（.detour）。
A8. 0x1003f3c8 处 16 字节为 ff a3 d7 2e 39 33 8d 4a 80 5c d4 98 15 3f c2 8f；
    该 16 字节在 XYR.dll 中出现 1 次、在 xwis.dll 中出现 1 次、在 gamemd.exe 中出现 0 次。
A9. 记录遍历：cursor = 节基址 + [8]，end = 节基址 + [0xc]，stride = 每条记录首 dword；
    用 16 字节 key 与 cursor+8..cursor+0x17 比较；命中时 *out = 首 dword - 0x18，返回 cursor+0x18。
    gamemd 的 [8]=[0xc]=0x25c0 ⇒ cursor==end ⇒ 循环体一次都不进，走 SetLastError(6) 分支返回 0。
    要求核对 0x25d42..0x25d48 的比较与 0x25f03 处 push 6。
A10. 结论口径：.detour 的格式（magic 0x727444 = 44 74 72 00 = "Dtr\0"、清单 0x40 字节、节名 .detour、16 字节 key）
     被 XYR.dll 与 xwis.dll 的代码完整实现；而 gamemd/game 的 .detour 记录区间为空。
     请判定：这是否支持「.detour 由该 DLL 同源项目定义/生成」这一结论，并指出还缺什么证据才能升为完全定案。

## 反控要求
- 对 A8 做负控：统计 0x1003f3c8 的 16 字节在另外 3 个二进制（game.exe、ddraw.dll、Blowfish.dll）中的出现次数。
- 对 A2 做反控：确认 0x1002ad35 之前是否存在会跳过它的跳转（例如 0x1002ad27 的 je 目标是否越过该调用）。
- 对 A9 做反控：算出若 [8] 与 [0xc] 不等时循环上界，并说明 stride 为 0 时的行为（0x10025efe 处 add ecx,[eax] 后是否死循环）。

## 输出
纯文本表格，无反引号。每条以 A1..A10 编号开头，先写 成立/不成立，再写实测字节或指令。最后写一行 SUCCESS 或 FAILED 并给出你认为最薄弱的一条。
