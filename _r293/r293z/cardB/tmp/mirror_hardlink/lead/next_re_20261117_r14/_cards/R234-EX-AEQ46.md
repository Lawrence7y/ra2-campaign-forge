# R234 执行卡 A：46 条 disp==mdisp 站点逐一配对「同一对象的 [reg+0] 源虚表」

## 使命
你负责静态字节取证，不做结论归纳之外的推测。工作目录 /home/t628/projects/ra2-campaign-forge。
输入文件（已由主会话生成，勿修改）：_r234_r17/m/aeq46.txt
列为：site vt base disp owner mdisp td vfc

## 必须交付（一条命令输出全部证据，禁止拆成多次单点命令）
写一个 python3 脚本到 _r234_r17/e1/run.py，用 sys.path.insert 复用 _r232_r17/lib.py 的
bytes_at / insn_at / dword / sec_of / cfg / fmt / stream_sites，然后一次性输出：

1. 对 aeq46.txt 里的每一条 site，反汇编该 site 前最多 40 条指令（用 lib.cfg 或线性回退，
   endmap 起点列表在 lib.EM_STARTS），列出同一宿主函数内**所有** dword ptr [<base>] 形式的
   立即数存储（不限虚表），尤其是同一 base 寄存器、disp 更小的那些。判据：同一 base 寄存器。
2. 对每条 site，回答：同一 base 寄存器在 disp==0 处是否也存在一个 imm32 存储？若有，给出
   该 site 地址、imm32 值、该 imm32 的 COL（vtable-4 处的 dword）、COL+0x04(mdisp)、
   COL+0x0c(td)。若无，写 NONE。
3. 汇总统计：
   count_with_offset0_sibling / count_without / count_with_sibling_same_td /
   count_with_sibling_diff_td
4. 对 46 条中 td 相同的组（已知 12 个 td 组：00820228 n=6、00820248/008202f8/008223e8/
   008254b8/00829648/0082c228/008399c8/0083f880/00847bf0 各 n=4、00844538/00844aa0 各 n=2），
   每组输出该 td 在 _r234_r17/m/stores.tsv 里出现的全部 vt 与 site。
5. 反控三条（必须打印 PASS/FAIL）：
   N1 把 base 换成 edi 后 offset0 sibling 命中数应显著变小；
   N2 把 sibling 判据改成「imm32 落在 .rdata 任意位置」应命中变多（证明当前判据不是同义反复）；
   N3 对 46 条中 vt 相同但 site 不同的记录，检查是否确实位于不同宿主函数。

## 硬约束
- 防 OOM：禁止对整段 .text 用 md.disasm()；用 lib.stream_sites 或 lib.insn_at。
- 不要跑超过 12 分钟；输出写到 _r234_r17/e1/out.txt 并同时在 stdout 打印关键段。
- 结尾打印 ex1_total_assertions 与 ex1_failures 两个整数。
- 不要修改仓库任何既有文件，只允许在 _r234_r17/e1/ 下写文件。
