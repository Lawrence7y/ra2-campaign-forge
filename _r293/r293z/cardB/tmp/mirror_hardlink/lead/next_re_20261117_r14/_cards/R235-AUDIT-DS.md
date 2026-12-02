# R235 跨家族只读审计卡（deepseek）：复核「开关跳转表吞掉函数入口」这一新结论

## 你的角色
只读审计员。禁止修改任何既有文件；只允许写 _r235_r17/audit_ds/。
工作目录 /home/t628/projects/ra2-campaign-forge。python3 + capstone + pefile。
复用 _r232_r17/lib.py（bytes_at / dword / sec_of / insn_at / stream_sites / EM_STARTS / TEXT_VA0 / TEXT_VA1）。
防 OOM 硬约束：禁止对整段 .text 调 md.disasm 且 detail=True；只用 lib.insn_at 逐点或 lib.stream_sites。
50 回合内完成，一次到位，禁止逐条单点命令磨预算。

## 主会话本轮结论（你要独立复算，不得默认采信）
K1 .rdata 全扫 + 谓词「dword(p-4) 是 COL 且 dword(p) 落在 .text」得到 1214 个虚表起点，
   symbols.json 的 954 个 vtable_va 全部含于其中。
K2 runlen(vt) = 从 vt 起连续多少个 dword 落在 .text；在 954 个符号虚表上 runlen 与
   symbols.json 的 vfunc_count 完全相等（954/954，0 例外）。
K3 但「落在 .text」是弱谓词。改用「该 dword 是 lib.EM_STARTS 里的权威指令起点」后，
   7 个符号虚表的 runlen 变短，合计 13 个槽位不是权威指令起点：
   007e22a4 341->80（6 个坏槽）、007e3ebc 322->2（2）、007e86dc 7->1（1）、
   007e8c94 341->1（1）、007eb058 343->1（1）、007f4730 24->1（1）、007f5a24 50->1（1）
   合计 13。260 个 sweep-only 虚表 0 个坏槽。
K4 根因判定：.text 内存在 387 条 jmp dword ptr [reg*4+表基址]（369 张不同表）。其中
   362 张的表尾落在 .text；表尾在 EM_STARTS 内的只有 103 张，259 张不在。
   那 13 个坏槽中 12 个恰好是「跳过表尾填充后紧跟的第一个函数入口」
   （例：表 0x4176dc 长 5，表尾 0x4176f0 即槽 007e22a4 的 #289 槽）。
   ⇒ 结论：线性扫描把开关跳转表当代码吞掉，导致紧跟其后的真实函数入口没被登记为起点；
   这 13 个槽指向的是真实函数，不是脏数据。

## 交付
写 _r235_r17/audit_ds/VERDICT.md：
1. K1~K4 逐条 TRUE / FALSE / PARTIAL + 你自己的数字。
2. 脚本 _r235_r17/audit_ds/audit.py，能独立一次跑通输出全部数字。
3. 至少 3 条主会话未列出的疑点（没有就写 NONE 并说明查了什么）。
4. 一条反控：把「表尾后跳过填充字节」的规则去掉（直接取表尾字节），13 个坏槽还能对上几个；
   再把 jmp *4 表改成「只认 ff 24 且 SIB scale==2」，表数如何变化。
5. 明确回答：13 个槽指向的到底是不是真实函数？给出你的独立判据。
