# R229 跨家族只读审计卡（禁止修改任何文件，禁止运行 re-tool；只允许新增 _r229/a1_audit.txt）

工作目录 /home/t628/projects/ra2-campaign-forge
二进制 ra2bench/gamemd.exe，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
PE 助手 _r227/lib_pe.py：DATA(mmap) / f2o(va) / sec_of(va) / SECS / TEXT_VA0 / TEXT_VA1 / IMAGEBASE
capstone 32 位。全 .text 线性扫描 md.disasm_lite() 得 1392592 条指令；严禁对整段 .text 开 detail=True。

请逐条审计下列 12 条待入账断言，每条给 PASS / PARTIAL / FAIL + 你的实测值（用脚本，不要凭记忆）。凡是你要否证的，必须给出地址+字节。

A1. 0x408080 函数体 11 条指令、ret 在 0x40809d、其前 0x408076 是 ret 且 0x408077..0x40807f 为 9 个 0x90。
A2. 0x408080 体内含：push 0x50；lea eax,[esi+0xa4]；push edx；call 0x7c91d0；mov byte ptr [esi+0xf3], 0。
A3. 0x7c91d0 是 strncpy 家族：首条 mov ecx,[esp+0xc]（第 3 参=计数）、体内直接 call 0 条、共 181 条指令、4 个 ret 站（0x7c9229/0x7c9258/0x7c92cd/0x7c9377）、函数后接 0x7c937a 起的 4 个 0xCC 填充。
A4. 0x408080 的到达面：对齐 call 口径 3 处 = 0x72073e/0x752311/0x752afc，jmp 0 处；e8+rel32 暴力口径同样 3 处同址。
A5. 三个调用点传入的 edx 串分别是 Music Stream(0x844750)/EVA Stream(0x84667c)/Taunt Stream(0x846688)，且三处前一条均为 mov ecx,eax（字节 8bc8）。
A6. 0x407860：入口 51 53 55，体内含 mov eax,0x1b58（@0x40787d）、push 0xf8 + call 0x7c8e17（@0x40789c）、rep stosd（@0x4078b1，ecx=0x3e）、mov edi,0x8162c8（Audio Stream）；体内 mov [reg],imm32 中属于 vftable 的项为 0；对齐/e8 两口径到达均 4 处 = 0x5bc8cd/0x72072b/0x7522fb/0x752ae6。
A7. 0x8162c8 处字符串 = Audio Stream，与 A5 三串不同（反控：不能把 0x8162c8 当作三者之一）。
A8. 0x4dc760 函数体 11 条指令 [0x4dc760,0x4dc785)：mov eax,[ecx+0x5d4]; test; je 0x4dc77e; mov eax,[eax+0x24]; mov dl,[eax+0xf2]; test dl,dl; je 0x4dc77e; fld qword [0x7e1718]; ret; 0x4dc77e: fld qword [ecx+0x530]; ret。0x7e1718 处 double = 1.0。
A9. 0x4dc760 到达面：对齐 3 处 = 0x42b50e/0x42bec3/0x42c2ba，e8 暴力口径同 3 处。
A10. 全 .text 内「mov byte ptr [reg+0xf2], ...」形态的写站点恰 2 处：0x6f07d9 与 0x6f138b，两者都落在 TeamTypeClass 的 0x6f06e0(ctor) 与 0x6f108a(INI 读) 体内。反控：把 word/dword 宽度的 +0xf2 站点也列出来（数量与地址），说明是否存在其它写入者。
A11. 0x6f06e0 体内对 [reg+0x24] 的访问 0 处（即中间对象 +0x24 不属 TeamTypeClass 自身的字段）。
A12. +0x530 站点 33 条，其中既有 fld qword [reg+0x530]（double 口径）也有 mov dword [reg+0x530],0x3f19999a（float 口径）⇒ 同偏移跨类语义不同、禁互代。

另请回答 3 个问题（不算 PASS/FAIL）：
Q1. 0x408080 与 0x4dc760 是否出现在任何 vftable 槽（vftable 判定：某 dword 值 V 的前一个 dword 是合式 COL（+0 ∈ {0,1,2} / +8 = 0 / +12 指 .data 的 TD / +16 指 .rdata 的 CHD，TD+8 内联名以 .?A 开头 @@ 结尾），V 起连续 .text 指针即槽）。给出是/否与所在的类名。
Q2. 依据 A10 与 A11，把 0x4dc76d 读到的 byte[+0xf2] 判为 TeamTypeClass::AvoidThreats 是否成立？若你认为存在别种解释，请指出需要什么额外证据。
Q3. 0x407860 分配的字节数与 rep stosd 清零点数是否自洽（0xf8 与 0x3e*4）？0x1b58 在该函数里是分配尺寸还是上下界常量？请给字节依据。

输出写 _r229/a1_audit.txt，最后给不超过 8 行的结论摘要（PASS/PARTIAL/FAIL 计数 + 你否证了哪几条）。
