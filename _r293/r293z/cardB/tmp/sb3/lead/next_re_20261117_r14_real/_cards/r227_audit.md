# R227 跨家族只读审计（deepseek）· 0x7cdf2e locale 解析器 + 0x7d6d2a 区域解析器

工作目录：/home/t628/projects/ra2-campaign-forge
只读核验，禁止修改任何文件（除 _r227_r17/audit_ds/ 下自建产物）。
可用库：_r227_r17/lib_r227.py（off_of/bytes_at/body/fmt/dis/one/build_endmap/e8_targets；md=capstone 32 位 lite）。
硬纪律：禁止对整段 .text 开 detail=True 一次性反汇编（OOM）；全段扫描用 disasm_lite 分块（<=64KB）；所有命令带 timeout。
禁止运行 gamemd.exe。禁止追查 harness / re-tool / 服务器源码等元审计话题。

## 请逐条判定 TRUE / PARTIAL / FALSE，并给出你自己的复算命令与数值
C1. 0x7cdf2e 定体：入口首字节 55，线性条数 105（上界 0x7ce046），唯一 ret 在 0x7ce045，最大地址 0x7ce045。
C2. 0x7cdf2e 内 E8 直接调用 9 处：0x7cdf85/0x7cdf97 -> 0x7cda90；0x7cdfaa -> 0x7ce06e；0x7cdfc8 -> 0x7d6d2a；0x7cdfec -> 0x7ce13a；0x7cdffd/0x7ce038 -> 0x7d4bf0；0x7ce014/0x7ce02c -> 0x7d0a20。
C3. 0x7cdf2e 只读 [ebp+8]/[ebp+0xc]/[ebp+0x10]/[ebp+0x14] 四个参数槽，不读 [ebp+0x18]；但两个调用点（0x7cdcbc、0x7cdd7c）各压 5 个栈槽并以 add esp,0x14 清理，第 5 槽未被被调者读取。
C4. 全 .text 中 E8 直接调用 0x7cdf2e 的站点恰 2 个：0x7cdcbc（在 0x7cdb14 内，list 路径）与 0x7cdd7c（在 0x7cdd5a 内，setter 路径）。
C5. setter 路径 0x7cdd7c 的实参映射：arg1=[ebp+0xc]（locale 串），arg2=[ebp-0xa4]，arg3=[ebp-0x10]，arg4=[ebp-0x18]，第 5 槽=edi=类别索引。
C6. 0x7cdf2e 的 arg3 指向的 6 字节被三次 word 写 0（0x7cdf61/0x7cdf64/0x7cdf68），arg4 指向的 dword 被写 0（0x7cdf77）。
C7. 成功路径把 0xb782b8 起 6 字节 memcpy 到 arg3（0x7ce014 call 0x7d0a20，push 6），把 0xb782c0 起 4 字节 memcpy 到 arg4（0x7ce02c call 0x7d0a20，push 4）。
C8. 0x7cdf2e 成功返回值是立即数 0x87c3f8（0x7ce03e mov eax,edi，edi 在 0x7cdf7e 由 mov edi,0x87c3f8 设定）；"C" 快速路径（0x7cdf47..0x7cdf79）返回 eax=[ebp+0xc] 即 arg2 缓冲区指针。
C9. 0x7cdf2e 在 0x7cdfd8 读 movzx eax,word[0xb782bc]，并在 0x7cdfdf 写 dword[0xb782c0]=eax。
C10. 0x7d6d2a 定体：入口首字节 53，上界 0x7d6ea7，唯一 ret 0x7d6ea6；全 .text 中 E8 调用站点恰 1 个（0x7cdfc8）。
C11. 0x7d6d2a 读三参 [esp+0x10]/[esp+0x14]/[esp+0x18]（因体内 push ebx/esi/edi 三次），分别用作 locale 结构体、6 字节记录输出、字符串输出。
C12. 0x7d6d2a 通过两次二分查找 0x7d6ea7 检索表 0x87d1b0（count 0x40）与 0x87d0f8（count 0x16），表项步长 8 字节，首字段为串指针、次字段为 3 字母代码（dword）。
C13. 0x7d6d2a 的第三参输出使用 IAT 0x7e130c = KERNEL32!GetLocaleInfoA（两次，0x1001 到 esi、0x1002 到 esi+0x40），另有 IAT 0x7e1308 = IsValidCodePage、0x7e1304 = IsValidLocale。
C14. 0x7ce06e 解析 locale 串到 0x88 字节结构：偏移 0 起 language（容量 0x40）、+0x40 起 territory（容量 0x40）、+0x80 起 codepage 串；分隔符 '.' 与 '_'。
C15. 0x7ce13a 组装 normalized 名：strcpy(arg1,arg2) 后若 arg2+0x40 非空则追加 "_"+territory（0x818d7c='_'），若 arg2+0x80 非空则追加 "."+codepage（0x826598='.'）。
C16. 0x7d4bf0 与 0x7d4c00 是共享尾的 strcpy / strlen 一对（0x7d4bf0 起 jmp 到 0x7d4c61；0x7d4c00 是 strlen 主体，含 0x7efefeff/0x81010100 检测）。
C17. 上一轮 R226 结论"守卫槽 0xb78298+4i 有索引写"可由 0x7cddaf lea ebx,[edi*4+0xb78298] + 0x7cde03 mov [ebx],eax 复现；edi=3 时落 0xb782a4（LC_MONETARY 守卫）。
C18. IAT 槽 0x7e12d4 静态 dword 内容为 0x410e04，且 0x7e12d4 位于 .rdata（非 .data），0x410e04 位于 .text；该槽运行时被解析为 KERNEL32!GetCPInfo。
C19. 0x87c3f8 与 0x87c374 在 .data 中的静态初值首字节均为 0x43（'C'），且全 .text 中 0x87c3f8 绝对引用恰 1 处（0x7cdf7e）、0x87c374 恰 1 处（0x7cdf90）。
C20. 0x7ce046 与 0x7d6ce7 均为 33 c0 c3 三字节纯桩。

## 输出要求
- 写 _r227_r17/audit_ds/VERDICT.md：每条一行结论 + 一句依据（含你实测的数值/地址）。
- 写 _r227_r17/audit_ds/a1_audit.py 一条命令输出全部证据（正反控各至少 3 条），0 FAIL 才算跑通。
- 严格只用一次到位命令，禁止逐条单点试探；总工具调用尽量 <= 12 次。
- 卡面与产物中不要出现反引号。
