# 卡 R279-A-SLOTNAME（执行 / exec，轮次配额 80）

## 背景与目标
AbstractTypeClass 主虚表 0x7e2000 有 27 槽、AbstractClass 主虚表 0x7e1f50 有 24 槽（R278 已实测槽数与物理上界）。缺口是逐槽业务命名：目前只有槽 0..23 有旧 kb 的粗略定名，且 0x4c9150 空桩（xor eax,eax; ret）被多槽复用，无法区分。本卡目标：用**函数体字节 + 各槽真实调用点的参数装配形态**交叉给出 27 槽逐槽定名，最少也要把槽 0x0c / 0x2c / 0x48 三个高频槽钉死。

## 输入
- 二进制：/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- 指令全表：/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv（4 列 TSV：地址 TAB 字节 TAB 助记符 TAB 操作数，1392706 行）
- 工具库：/home/t628/projects/ra2-campaign-forge/_r279/n_util.py（rd / u32 / u8 / sec_of / SECS / _data / txt）

## 必须完成的取证（一次命令批量完成）
1. 打印 0x7e2000 表 27 项与 0x7e1f50 表 24 项的 (槽号, +off, 函数地址, 前 8 字节 hex)。
2. 对每个**非 0x4c9150** 的唯一函数体，给出：入口、ret 形式（ret / ret N / 无 ret）、体内所有 call [reg+disp] 的 disp 值、体内访问的 [ecx+disp] / [esi+disp] 字段偏移（区间 0x00..0xa0）。用固定小窗口（不超过 0x200 字节，遇 ret 且后续 4 字节为 0x90/0xcc 填充即止）逐函数 detail=True 反汇编。
3. 用 insn.tsv 统计每个槽位 disp 的 call dword ptr [reg + disp] 调用点：对 0x0c、0x2c、0x48 三个槽，给出调用点地址**全列表的数量、前 25 个地址**，并对其中至少 20 个调用点列出它前面 6 条指令（用 insn.tsv 回溯同地址区间），由此归纳"该槽被调用时 push 了几个栈参数"的分布。
4. 给出 0x4c9150 在 27 槽里出现了哪些槽号（列表）；再给出 0x4c9150 的完整函数体字节（从 0x4c9150 到第一个 ret 后填充止）。
5. 对有 ret N 的函数，把 N 换算成参数个数（N/4），与实际调用点 push 计数比较，报出一致/不一致的槽号。
6. 正控与反控：
   - 正控：0x7e2000 slot0 必须为 0x410260、slot1/2 为 0x410300/0x410310；0x7e1f50 slot8 必须为 0x4105a0；两表 slot0..slot22 前 23 项必须完全相同（这是已实测的继承关系）。
   - 反控：确认 0x7e2000 的 slot23 起与 0x7e1f50 不同（即 ATC 在 0x5c 之后新增 4 槽），并给出各自地址；确认 0x4105a0 体内 4 条 vptr 写指向 0x7e1f50/0x7e1f34/0x7e1f2c/0x7e1f24。

## 工具与方法约束
- python3 + capstone + pefile。只允许静态读，不许运行 gamemd.exe。
- 严禁对整段 .text 一次开 detail=True（OOM 红线）；只对 <=0x200 字节小窗口 detail，其余用 insn.tsv 文本检索。
- 一次命令输出全部证据，禁止逐条单点命令磨轮次。
- 卡面与产物文件里不要出现反引号字符。

## 交付
脚本 /home/t628/projects/ra2-campaign-forge/_r279d/d1_slotname.py，输出 tee 到 d1_slotname.txt。最终消息给：
- 27 槽逐槽表：槽号 / +off / 函数地址 / ret 形式 / 体内 call 位移 / 字段偏移 / 建议定名（不确定的标 UNKNOWN）
- 0x0c / 0x2c / 0x48 三槽的调用点统计与参数个数分布
- 0x4c9150 复用的槽号列表
- 正反控实测值 + 你认为最不确定的两条
