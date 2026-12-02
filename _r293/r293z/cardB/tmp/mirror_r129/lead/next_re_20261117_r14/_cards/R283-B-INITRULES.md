# R283-B-INITRULES · gamemd.exe 0x52cd70 Init Rules 体内取证

## 目标（单一可验收事实集）
对 /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe（ImageBase 0x400000，sha256 前16位 73201cc021497c95）中函数入口 0x52cd70 做完整体内取证。R282 已把该入口标为待定的 Init Rules 候选（K 项未取得①）。本轮要回答的问题：0x52cd70 体内是否读取规则相关全局（如 RulesClass 指针 / INI 段名 / 0xa8e9xx 段），它对哪些全局地址写入，以及它调用的直接子函数中最深的两个是谁。

## 必须产出的证据（全部用一条 python 脚本一次跑完，输出到 txt）
1. 函数体边界：从 0x52cd70 线性反汇编直到 ret / ret imm 收尾，给出起止 VA、指令条数、全部 ret 地址清单；遇体外 jmp 记录目标。
2. 入口后 96 字节 hex 与入口前 16 字节 hex。
3. 体内全部 call 站点：地址 + 目标（立即数 / [reg+disp] / [abs]），并对每个立即数目标输出其前 16 字节 hex。
4. 体内全部绝对地址引用（mov/movzx/lea/push imm），输出 VA 清单并按是否落在下列区间标注：0x7e1000..0x812000（rdata）、0x812000..0xb79be4（data）、0x400000..0x7e1000（text）。
5. 体内所有 push 立即数且在 0x800000..0xb80000 区间者，尝试把该 VA 当 ASCII 字符串读出（最多 48 字节，遇 0 截断），输出字符串内容；若不可打印则标注 non-ascii。
6. 体内 call 目标去重后，若某个目标体内（最多 80 条指令）出现对同一全局地址的写，指出该全局 VA 与两处指令地址（父与子）。
7. 该函数的全部调用者：全镜像扫描 e8 相对 call 命中 0x52cd70，输出调用站点 VA 清单（预期包含 0x52caxx 段）。

## 正反控（必须写在脚本里并打印 PASS/FAIL）
- 正控 P1：0x52cd70 首字节必须等于 81 ec 0c 03 00 00（sub esp,0x30c）。
- 正控 P2：体内必须命中至少 1 条 ret，且 VA > 0x52cd70。
- 正控 P3：体内指令数必须 > 100（该函数栈帧 0x30c，属大函数）。
- 正控 P4：调用者扫描必须命中至少 1 个落在 0x52c000..0x52d000 的站点。
- 反控 N1：若把入口改成 0x52cd71（错位一字节），脚本必须报出无法解析出 sub esp,0x30c 的 FAIL 证据，证明判据有区分力。
- 反控 N2：对 0x52cd70 前后各 1 字节偏移的两次误判测试（0x52cd6f / 0x52cd71）都必须不满足 P1。

## 硬约束（违反即视为交付失败）
- 严禁对整段 .text 开 detail=True 一次性 disasm；只对目标函数窗口与命中的子函数窗口开 detail=True，全镜像 call 扫描用 disasm_lite 或字节匹配。
- 所有后台命令必须带 timeout。
- 脚本必须可重复运行，禁止依赖其他轮的产物。
- 输出目录 /home/t628/projects/ra2-campaign-forge/_r283/，文件名 B_initrules.py 与 B_initrules.txt。
- 禁止在交付文本中使用反引号。
- 一次跑完：全部证据在一次 python3 执行内输出。

## 交付格式
最终回复给出：函数起止 VA、指令数、ret 数、call 去重目标数、落在 data 段的绝对地址引用数、push 立即数字符串清单（最多 10 条）、调用者清单、8 条正反控 PASS/FAIL 汇总、脚本与 txt 绝对路径。不要粘贴大段反汇编。
