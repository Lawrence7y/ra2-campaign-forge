# R234 跨家族只读审计卡（deepseek）：复核 R233 惯用法三桶数字是否可复现

## 你的角色
只读审计员。禁止修改任何既有文件；只允许在 _r234_r17/audit_ds/ 下写文件。
工作目录 /home/t628/projects/ra2-campaign-forge。可用 python3 + capstone + pefile。
复用 _r232_r17/lib.py 的 bytes_at / dword / sec_of / stream_sites / insn_at / fmt / EM_STARTS。
防 OOM 硬约束：禁止对整段 .text 调用 md.disasm()；只能用 lib.stream_sites。

## 背景事实（R233 已落盘，现需复核）
R233 声称：4200 条「非 esp 基址字面虚表存储」按存储位移与 RTTI COL+0x04(mdisp) 分三桶：
  惯用法 A 内联 disp==mdisp = 3879
  惯用法 B 基类构造 disp==0 且 mdisp!=0 = 46
  惯用法 C 嵌入成员 disp!=0 且 mdisp==0 = 275
  残余 0
并称 954 个符号虚表的字面存储共 4616 条。

## 主会话已复算出的对立结论（你要独立验证，不得默认采信）
C1 全 .text 中 imm32 命中 symbols.json 的 954 个 vtable_va 的 mov dword ptr [..], imm32 恰为 4616 条。
C2 capstone 对位移的渲染混用十进制与十六进制：既有 eax + 8 也有 eax + 0x10；既有 esi + 4 也有 eax - 8。
   若解析器只按 0x 前缀取位移或按 + 切分，则至少 138 条被错分。
C3 用正确解析（十进制/十六进制、带符号）后：disp==0 且 mdisp==0 为 2774；disp!=0 且 disp==mdisp 为 46；
   disp==0 且 mdisp!=0 为 0；disp!=0 且 mdisp==0 为 1456；纯绝对寻址 340；合计 4616。
C4 因此 R233 的 A=3879 与 C=275 不可复现；4200 也不可复现（真实非 esp 基址字面存储为 3428，
   其中寄存器基址 2969 + 纯绝对 340 + SIB 索引 0；若把 ebp 也当栈则 3309）。
C5 46 这个数字是真的，但它对应 disp!=0 且 disp==mdisp（即 +4 槽），不是 disp==0 且 mdisp!=0；
   按 R233 写的判据在 954 全集中命中 0 条。
C6 46 条站点的 vt 全部不在 symbols.json 的 954 里？不对：46 条的 vt 全部在 symbols.json 内，
   其偏移 0 的孪生虚表才不在 symbols.json（孪生 = vt + 0xCC，46/46 成立）。
C7 46 条的宿主函数都在同一函数内写了孪生虚表（disp 0），因此「基类 ctor 在另一个函数里写」这一
   R233 说法在本轮被推翻：46/46 都是同函数内先写 disp0 再写 disp+4，间隔 <= 0x20 字节。

## 交付格式
写到 _r234_r17/audit_ds/VERDICT.md，包含：
1. 对 C1-C7 逐条给出 TRUE / FALSE / PARTIAL，并给出你自己脚本得到的数字。
2. 你用来复算的脚本 _r234_r17/audit_ds/audit.py（必须能独立跑通，一次输出全部数字）。
3. 至少 3 条你发现的主会话未列出的疑点（若确实没有，写 NONE 并说明你查了什么）。
4. 一条反控：如果把 mdisp 的读取位置从 COL+0x04 改到 COL+0x08，各桶数字如何变化。

## 硬约束
- 50 回合内完成，一次到位，禁止逐条单点命令磨预算。
- 结尾打印 audit_total_checks 与 audit_false_count。
