# 卡 r220_a1_audit（审计员 · deepseek 只读复核，<=50 轮）

## 环境
- 工作目录 /home/t628/projects/ra2-campaign-forge
- 二进制 ra2bench/gamemd.exe，sha256 必须为 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- 可用 lib /home/t628/projects/ra2-campaign-forge/_r219_r17/lib_r219.py（bytes_at / dword / cstr / cfg / stats / find_e8_calls_all_text / refs_dword / _insn）
- 只读：只准写 /home/t628/projects/ra2-campaign-forge/_r220_r17/audit_a/ 下的文件
- 严禁 md.detail=True 跑整段 .text；用 _insn 单地址解码或 disasm_lite

## 待核条目（逐条判 TRUE / FALSE / DIFF / SKIP，必须自己写脚本复算，不得照抄我的数字）

C1. 0x7cda90 stats = 54 条 / 132 字节 / 2 ret，ret 地址 0x7cdad2 与 0x7cdad9。
C2. 0x7cda90 只读 [esp+4] 与 [esp+8] 两个入参；0x7cda98 test edx,3 判断双字对齐；0x7cdad4 sbb eax,eax + 0x7cdad6 shl eax,1 + 0x7cdad8 inc eax 构成 -1/0/1 三值返回；0x7cdad0 xor eax,eax 为相等路径。
C3. 0x7cda90 体内 call 站点 0。
C4. 全 .text 中 E8 目标为 0x7cda90 的站点数 = 17。
C5. 0x7c91d0 stats = 109 条 / 254 字节 / 3 ret，ret 地址 0x7c9229 / 0x7c9258 / 0x7c92cd。
C6. 0x7c91d0 的三个入参是 [esp+0xc]、[esp+0x10]、[esp+0x14]；其返回值为 [esp+0x10]（两处 ret）与 [esp+8]（一处 ret）。请核对我这个说法：若成立请判 TRUE，若不成立给 DIFF 并给出正确结论。
C7. 0x7c91d0 体内含魔数 0x7efefeff 一处（0x7c9261）、0x81010100 一处（0x7c9274）。
C8. 0x7c91d0 在源串短于 n 时会把目标缓冲剩余字节填 0：字节证据是 0x7c9246/0x7c9249 之后进入 0x7c924b mov byte ptr [edi],al / 0x7c924e dec ebx / 0x7c924f jne 0x7c924b 的字节填充环，以及 0x7c92b7 xor eax,eax / 0x7c92b9 mov dword ptr [edi],eax 的双字填充环。请判定这句是否成立。
C9. 0x7cbc32 stats = 51 条 / 125 字节 / 1 ret；首条为 cmp dword ptr [0xb78bb4],0。
C10. 0x7cbc32 体内 call 目标按顺序为 0x7d461e、0x7d15a0、0x7d15a0、0x7d45df 共 4 处。
C11. 0x7cbc32 体内 0xb781e4 读取站点 = 0x7cbc3b 与 0x7cbc59；0xb781ec 读取站点 = 0x7cbc48。
C12. 0x7cbc32 在 0x7cbca3 用 lea eax,[eax+edi+1] 返回「等号后一字节」的指针；0x7cbca9 xor eax,eax 为未命中返回 NULL。
C13. 全 .text 中 E8 目标为 0x7cbc32 的站点 = 2 个（0x7cbc1d、0x7d4d55）。
C14. 0x7d4d24 体内 0xb783a4 槽站点 = 0x7d4e6b（读）、0x7d4e85（读）、0x7d4ea2（写）。
C15. 0x7d4d24 体内 0x7d4e6b..0x7d4e7f 序列为：读缓存槽 → 若非零则 call 0x7cda90（两参：缓存串、新串）→ 返回 0 则跳 0x7d4f9f。
C16. 0x7d4d24 体内 0x7d4ec3 call 0x7c91d0 的三条 push 依次为 3、esi、dword ptr [0x87caec]（注意：cdecl 从右往左传参，请判定这等价于 strncpy(tzname[0], esi, 3)）。
C17. 0x7d4ed3 and byte ptr [eax+3],0 把 tzname[0] 第 4 字节强制置 0。
C18. 0x7d4ef5 与 0x7d4f24 与 0x7d4f4c 与 0x7d4f67 四处都写槽 0x87ca60；比例系数分别是 0xe10(3600)、0x3c(60)、无系数、neg 取负。
C19. 0x7d4f6d movsx eax,byte ptr [esi] + 0x7d4f72 mov dword ptr [0x87ca64],eax ⇒ 0x87ca64 存的是「UTC 偏移之后的第一个字符的符号扩展值」，不是指针。
C20. 0x7d4d24 体内 0x87ca64 站点 = 0x7d4dc6、0x7d4dd6、0x7d4f72（三条）。
C21. 0x7d4d24 体内 0x87ca60 站点 = 8 条，地址为 0x7d4d99、0x7d4dad、0x7d4ef5、0x7d4f1c、0x7d4f24、0x7d4f44、0x7d4f4c、0x7d4f67。
C22. 0x7cd9f5 的锁 id 来自 [ebp+8]，以 4 字节步长索引表 0x87c2a8；0x7d4d2c push 的立即数是 0x0c；0x7d4ce9 与 0x7d4d05 push 的立即数是 0x0b；⇒ TZ 解析用 0xc 号锁，_tzset 惰性触发用 0xb 号锁，是两个不同临界资源。
C23. 0x7d4d0e = 8 条 / 22 字节 / 1 ret（0x7d4d23），体内有 push 0xb → call 0x7cd9f5 → call 0x7d4d24 → push 0xb → call 0x7cda56；全 .text E8 调用者 0。
C24. 0x7d4d24 的 E8 调用者恰 2 个：0x7d4cfa、0x7d4d15。
C25. .rdata 0x7f9988 处字符串为 "TZ"，全 .text 内该 dword 的引用站点只有 0x7d4d51（即 0x7d4d4e mov dword ptr [esp],0x7f9988）。
C26. 0x7d4f9f/0x7d4fa0 与 0x7d4d65/0x7d4d66 与 0x7d4eb4/0x7d4eb5 三处都是先 push edi（edi=0xc 由 0x7d4d2c push 0xc / 0x7d4d2e pop edi 得来）再 call 0x7cda56 解锁 —— 请判定「解锁与加锁用的是同一个 id 0xc」这句是否成立（注意 _lock 与 _unlock 是不同函数，id 相同不代表同一把锁对象，请按字节本身判定）。
C27. 0x7d4d24 的基本块数在口径「leader = jcc 目标 ∪ jcc/JMP 顺序后继（不含 jmp 目标）」下为 38。

## 输出
- 写 /home/t628/projects/ra2-campaign-forge/_r220_r17/audit_a/a1.py（脚本）与 a1.txt（结论）
- 每条一行：C编号 TAB TRUE/FALSE/DIFF/SKIP TAB 你的实测值 TAB 判据说明（<=200 字符）
- 末尾汇总 TRUE=n FALSE=n DIFF=n SKIP=n
- 严禁修改任何仓内文件；严禁把 SKIP 写成 TRUE
