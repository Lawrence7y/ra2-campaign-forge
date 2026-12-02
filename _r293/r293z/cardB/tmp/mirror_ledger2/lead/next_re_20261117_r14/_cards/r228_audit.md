# R228 audit · 主会话 12 条结论的只读复算（deepseek，跨家族审计）

工作目录：/home/t628/projects/ra2-campaign-forge
目标二进制：ra2bench/gamemd.exe（PE32，ImageBase 0x400000，.text VA 0x401000 raw 0x1000 rawsz 0x3e0000，4825360 B，sha256 73201cc0...7476）。
参考库：_r228_r17/lib_r228.py（off_of/bytes_at/dword/u16/u8/cstr/dis/body/one/fmt/e8_targets/build_endmap/cfg/extent/rets/calls/jccs/global_refs）。
纪律：只读静态，禁止运行 gamemd.exe；禁止对整段 .text 开 detail=True；全段扫描用 disasm_lite 或 lib 的 build_endmap；每条命令带 timeout；不要改动任何现有文件（只写 _r228_r17/audit_ds/ 下自己的产物）。

## 待复算结论（逐条判 TRUE / PARTIAL / FALSE，FALSE/PARTIAL 必须给反证字节）

C1. 0x7d7020 是幻影地址（不是指令起点）。真函数入口 0x7d6f86，CFG 165 条，区间 [0x7d6f86,0x7d718a)，唯一 ret 0x7d7187（ret 4）。
    判据建议：build_endmap 后看 0x7d7020/0x7d7021 是否在指令起点集合；并核 0x7d701d 起的 9 字节 66810d5c85b7000403 = or word [0xb7855c],0x304 恰结束于 0x7d7026。
C2. 0x7d6f86 是 EnumSystemLocalesA 的回调：0x7d6f60 push 0x7d6f86 + 0x7d6f65 call [0x7e1310]；0x7e1310 静态 dword 按 RVA 口径解析为 EnumSystemLocalesA（hint 119）。全文件 0x7d6f86 作为 4 字节立即数只出现 1 次。
C3. 0x7d6f86 体内 0x7d6fa9 662505f005 02100000 = and ax,0xf005 + add eax,0x1002，即把 0/0xffffffff 极性映射成 LCType 7；0x7d7201 6625 02f0 + add 0x1001 映射成 LCType 3。请独立验算这两条映射（eax=0 与 eax=0xffffffff 两种输入）。
C4. 0x7d6d2a 的四路分派（按 0x7d6da9..0x7d6de2）：
    language=0xb78554、territory=0xb78558；两者都非空 -> call 0x7d6eff；仅 language 非空 -> call 0x7d718a；仅 territory 非空 -> call 0x7d729d；两者都空 -> call 0x7d735a。请复核分支条件与目标。
C5. 0x7d735a（5 条）写 0x66810d5c85b7000401 = or word [0xb7855c],0x104，然后 call [0x7e1314]（GetUserDefaultLCID，hint 369），把 eax 写进 0xb78560 与 0xb78544。
C6. 0x7d7491 = 静态 locale 表 0x87cc40 的二分查表 + GetLocaleInfoA 回退：CFG 87 条，唯一 ret 0x7d74dc 且为 ret 0x10（4 参）。
    二分初值 lo=esi=0 / hi=edi=0x1a（0x7d7497 6a1a33f6），表记录 stride 0x2c（0x7d74a9 6bc92c），表基 0x87cc40（0x7d74ac 8b8940cc8700），记录数 27（0x87cc40 + 27*0x2c = 0x87d0e4）。
    LCType 分派偏移：1->+4，3->+0x10，7->+0x18，0xb->+0x1c，0x1001->+0xc，0x1002->[+0x14]，0x1004->+0x24，其余 -> 0x7d74c8 直接转调 GetLocaleInfoA。
C7. 表 0x87cc40 的 27 条记录 LCID（+0 dword）严格递增：40a 40b 40c 40f 41d 42d 80a 80c c07 c09 c0a c0c 100a 100c 140a 140c 180a 1c09 1c0a 200a 240a 280a 2c0a 300a 340a 380a 3c0a。
    记录内布局：+4 内联 4 字节 "040a" 形态十六进制串、+8 = 0、+0xc -> 语言全名串、+0x10 内联 "ESP"、+0x14 -> 国家全名串、+0x18 内联国家 3 字母码、+0x1c 内联 OEM 代码页串（"850"/"437"）、+0x24 内联 ANSI 代码页串（"1252"）。
C8. 0x7d745b = GetVersionExA 平台探针：18 条，两个 ret 0x7d748c（eax=1）/0x7d7490（eax=0）；0x7d746a 写入 dwOSVersionInfoSize=0x94；0x7d7475 call [0x7e1184]（GetVersionExA，hint 373）；0x7d747f 83bd7cffffff02 = cmp dword [ebp-0x84],2（即 wPlatformId==VER_PLATFORM_WIN32_NT）；0x7d7488 6a0158 = push 1/pop eax。
    由此 0xb78564 的懒初始化语义是「NT 家族 -> GetLocaleInfoA，否则 -> 静态表实现 0x7d7491」：0x7d6d37 call 0x7d745b；成功 0x7d6d40 a10c137e00 + 0x7d6d45 a36485b700 装 GetLocaleInfoA；失败 0x7d6d4c c7056485b70091747d00 装 0x7d7491。
C9. 0x7d7577（23 条，唯一 ret 0x7d75af）是十六进制宽松 atoi：0x7d75a0 05fdffff0f = add eax,0x0ffffffd（即 -3）、0x7d75a8 c1e004 = shl eax,4、0x7d75ab 03c1 = add eax,ecx；小写 a-f 走 0x7d758e 80c1d9（+0xd9）、大写 A-F 走 0x7d759d 80c1f9（+0xf9）。请用脚本模拟并核 "040a"->0x040a、"1252"->0x1252、"3c0a"->0x3c0a。
C10. 0x7d6cf0（32 条，ret 0x7d6d29）是 strpbrk 式 256 位位图扫描器：8 次 push eax 建位图、0x7d6d0b 0fab0424 bts [esp],eax 置位字符集（[ebp+0xc]）、0x7d6d1b 0fa30424 bt [esp],eax 测待扫串（[ebp+8]）、命中 0x7d6d21 8d46ff lea eax,[esi-1] 返回指针、未命中返回 0。它不切分、不返回数组/链表/计数 => R227 把它当 list 分隔器是错的。
C11. 0x7cd790（35 条，ret 0x7cd7cd）与 C10 同构但返回下标：0x7cd7b4 83c9ff or ecx,-1 起计数、命中后 0x7cd7c6 8bc1 mov eax,ecx；未命中返回 -1。两者体内都没有任何绝对全局引用（global_refs 为空）。
C12. 0x7d73da（13 条，两个 ret 0x7d73f5 返 1 / 0x7d73f8 返 0）在 [0x87d0e4,0x87d0f8) 这 20 字节 = 10 个 word 上做线性"是否命中"判定（0x7d73e4 663b08 cmp cx,[eax]、0x7d73e9/0x7d73ea 两次 inc eax、0x7d73eb 3df8d08700 上界 0x87d0f8、0x7d73f0 7ced jl）。
    10 个 word 实测 = c0c c1a 1007 436 80c 42d 403 100c 810 81d（非升序）；命中返 0、未命中返 1。
C13. 0x7d7374（44 条，唯一 ret 0x7d73d9）把代码页串转成整数：先与 .rdata 0x7fa2d8 "ACP" (0x7d7386 push 0x7fa2d8) / 0x7fa2d4 "OCP" (0x7d7397) 做 0x7cda90 strcmp；命中 ACP 走 LCType 0x1004（0x7d73b8 6804100000）、命中 OCP 走 LCType 0xb（0x7d73ae 6a0b）、两者都未命中走 0x7d73d1 call 0x7c9b72（数值解析）。
    0x7c9b72（59 条，唯一 ret 0x7c9bfc）= 带 ctype 的十进制 atoi：两处 [0x87c79c] 门（0x7c9b7a/0x7c9bbe，>1 时走 0x7d1311），0x7c9b9e 83e008 空白位、0x7c9bdb 83e004 数字位、0x7c9bc1/0x7c9bb3 判 '-'/'+'、0x7c9be5 8d5c46d0 lea ebx,[esi+eax*2-0x30] 累加、0x7c9bf6 f7d8 neg eax。

## 输出要求
- 每条给 VERDICT 行：C1 TRUE/PARTIAL/FALSE + 一句话依据 + 关键实测字节。
- 至少 8 条负控（例如：断言 0x7d7020 在指令起点集合中为假、0x7e1184 不是 GetLocaleInfoA、0x87c590 的静态值不是堆地址、0x7d6cf0 体内引用全局为 0 等）。
- 另写一份自己的脚本 _r228_r17/audit_ds/a1.py，跑通打印 PASS/FAIL（要求自己对每条结论写断言）。
- 全部产物落 _r228_r17/audit_ds/（a1.py + a1_out.txt + VERDICT.md）。
- 卡面与产物中不要出现反引号字符。
