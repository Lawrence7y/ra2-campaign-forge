# R230R17 A1 跨家族只读审计卡（deepseek，只读，禁止执行类动作）

工作目录：/home/t628/projects/ra2-campaign-forge
只读：不得修改仓库任何文件；只允许写 _r230_r17/audit_ds/VERDICT.md 一个输出文件。
允许：python3 + capstone + pefile + rg + objdump。禁止启动 gamemd.exe；禁止联网。

## 通用规则
- 一条 bash 命令完成全部核验并落 _r230_r17/audit_ds/VERDICT.md；全段扫描只用 md.disasm_lite()，严禁整段 .text 开 detail=True（会 OOM）。
- 辅助库：sys.path.insert(0,'_r230_r17'); import lib_r230 as L。可用 L.bytes_at(va,n) / L.dword / L.u16 / L.cstr / L.extent(entry) 返回 (首VA,末VA,条数,指令列表[(addr,size,mn,op)]) / L.cfg / L.insn_at(va) / L.fmt / L.e8_sites(lo,hi) / L.TEXT_VA0 / L.TEXT_VSZ_END / L.DATA_VA0 / L.DATA_VSZ_END / L.SECS / L.off_of / L.in_image / L.IMAGEBASE / L.md（detail=False）。
- 判定必须来自你自己解码的字节，不得引用任何注释或文档结论。不要把卡面数字当既定事实。
- BSS 陷阱：off_of 返回 None 或越界的地址属 BSS/未映射，读到 0 是空断言，必须显式标注 OUT_OF_IMAGE。

## 待审断言（主会话 R230 主张，共 16 条）

A1　0x7d10c2 的 CFG 恰 177 条指令，唯一 ret 在 0x7d1263 且字节为 c3；末条指令在 0x7d12e1 且为 jmp 0x7d1252（即函数体并非以 ret 结尾）。

A2　0x7d10c2 体内对 0xb782cc 恰 4 个站点：0x7d10ea cmp [0xb782cc],edi（读判 0）、0x7d110e mov [0xb782cc],ebx（写 1）、0x7d112e mov dword [0xb782cc],2（写 2）、0x7d114d mov eax,[0xb782cc]（读分派）。全 .text 中 0xb782cc 的 4 字节小端 imm32 出现次数恰为 4，且 4 处全部落在指令边界。

A3　0x7d10c2 的调用点（E8 目标恰为 0x7d10c2）恰 6 处：0x7c98e7 / 0x7cb106 / 0x7d3793 / 0x7d37bb / 0x7dd089 / 0x7dd0b7。请用两种独立口径各报一次数：(a) 字节 find 0xe8 + rel32 计算；(b) 全段 disasm_lite 后按指令解码取 call 目标。两口径数必须一致，且全部落在指令边界。

A4　六个调用点每个都压 8 个 dword 实参（cdecl），但 0x7dd089 站点为 9 个 push。这 9 个里第一个（最靠近 call 之外的、地址 0x7dd077 的 push ebx）不属于实参，而是被调用者的临时保存：因为紧随 call 的 0x7dd090 add esp,0x20 恰清理 32 字节 = 8 个 dword。请判定该「9 push / add esp 0x20」的口径是否成立，并报 0x7dd089 站的 add esp 立即数。

A5　0x7d11d2 与 0x7d11d6，及 0x7d1286 与 0x7d128a，是两组 SEH filter/handler：两个 filter 的字节都恰为 6a 01 58 c3（push 1 / pop eax / ret，返回 EXCEPTION_EXECUTE_HANDLER=1），两个 handler 的首条都是 8b 65 e8（mov esp,[ebp-0x18]）。请核验四段字节。

A6　scope 表两条位于 .rdata 0x7f98f0 与 0x7f98fc，各为 3 个小端 dword：{0xffffffff, 0x7d11d2, 0x7d11d6} 与 {0xffffffff, 0x7d1286, 0x7d128a}。同时 .text 中 push 0x7cc1d4 的站点恰 14 个，且每个站点的前一条是 push -1、再前一条是 push 0x7f9xxx 或 0x7fa xxx（即 MSVC 的 push -1 / push scopetable / push handler 三连）。

A7　0x7cc1d4 是 __except_handler3：CFG 73 条、唯一 ret 0x7cc290，体内含 test dword ptr [eax+4],6、cmp esi,-1、lea ecx,[esi+esi*2]、call dword ptr [edi+ecx*4+4]、call dword ptr [edi+ecx*4+8]、mov [ebx+0xc],eax。请核验这六条特征是否全部存在，并说明它是否有任何 E8 调用者。

A8　0x7ca650 是 MSVC 的 __chkstk（栈探测）：CFG 17 条、首条 push ecx、末尾 ret、体内无 call，含 cmp eax,0x1000 与 mov esp,ecx。而 0x7ca610 是同区的另一个函数（CFG 31、含 push ebp 与 ret 0x7ca647）且不含 0x1000。请核验两函数的事实差异。

A9　0x7d12e6 是「有界串长」helper：读 [esp+4] 与 [esp+8]，两个 ret 分别在 0x7d130d 与 0x7d1310；其中 0x7d130d 前一条是 sub eax,[esp+4]（返回实际长度），0x7d1310 前一条是 mov eax,edx（返回上界）。请核验并判定它是否只有 1 个 E8 调用点（0x7d1143）。

A10　IAT 槽定名：0x7e11c4 = MultiByteToWideChar、0x7e124c = WideCharToMultiByte、0x7e12a8 = LCMapStringW、0x7e12b0 = LCMapStringA、0x7e127c = HeapFree。请用 pefile 导入表独立解析并报 (dll, name)。同时判定 0x87c2a0 是否在导入表中。

A11　0x7d10c2 内 LCMapStringW 调用 4 处（0x7d1104 探测、0x7d120f 宽路主体、0x7d1242 宽路带 cbDest、0x7d12aa 宽路二次），LCMapStringA 调用 2 处（0x7d1120 探测、0x7d1169 窄路主体）。MultiByteToWideChar 2 处（0x7d11a1 估长、0x7d11f9 实转），WideCharToMultiByte 1 处（0x7d12cf）。请逐地址核验槽地址并报总数。

A12　0x7d1192 起 12 字节为 8b 45 24 f7 d8 1b c0 83 e0 08 40 50，语义是把 arg8（[ebp+0x24]，即栈上第 8 参）的低字节非零判定折成 1 或 9（neg / sbb / and 8 / inc），作为 dwFlags 传给后续调用。请逐条核验该 12 字节能否解出这 12 条指令语义。

A13　WideCharToMultiByte 的 dwFlags 立即数为 0x220（0x7d12c7 处 68 20 02 00 00）。请核验该 5 字节。

A14　0x7f98e4 与 0x7f98e8 两处各 8 字节全为 0（即空串常量探针，不是单字符常量）。请核验并明确说明「这两处不能当字符常量」。

A15　0x7d1143 调用 0x7d12e6 时压两个 dword（0x7d113d push [ebp+0x14]、0x7d1140 push [ebp+0x10]），返回后 0x7d1148/0x7d1149 两条 pop ecx 清栈、0x7d114a mov [ebp+0x14],eax 回写 arg4。请核验这 5 条指令序列。

A16　类别表 0x87c480 的六行中，第 1..5 行的 val 指针全部等于 0x87c370，而第 0 行（LC_ALL）val = 0；第 6 行（越界行）name 指针 0x7f9858 解出字符串 (null)、val 指针 0x7f9848、hook 0x7d7ed2。并且 0x87c370 处前三个 dword 为 0x43 / 0x43 / 0。请逐项核验。

## 输出格式（严格）
- 每条一行起头 A1..A16 / VERDICT TRUE 或 PARTIAL 或 FALSE / 一句话理由，随后 2-6 行实测证据（地址 + 字节 hex + 指令）。
- 结尾必须给：TOTAL 16，TRUE a / PARTIAL b / FALSE c，以及至少 3 条负控（你断言「不存在」的事实 + 你的确认方法）。
- 报告写入 /home/t628/projects/ra2-campaign-forge/_r230_r17/audit_ds/VERDICT.md，并在最终回复里给出同样内容。
- 回复文本请控制在 3500 字符以内，超出部分只写进文件；不要使用反引号，代码与字节串裸写。
