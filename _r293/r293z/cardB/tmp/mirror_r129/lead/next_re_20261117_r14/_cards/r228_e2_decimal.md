# R228 e2 · 十进制转换链 0x7d468c / 0x7d46b9 定体 + list 分隔器 0x7d6cf0 + 字符集扫描器 0x7cd790

工作目录：/home/t628/projects/ra2-campaign-forge
目标二进制：ra2bench/gamemd.exe（PE32，ImageBase 0x400000，.text VA 0x401000 raw 0x1000 rawsz 0x3e0000，文件 4825360 B）。
参考库：_r228_r17/lib_r228.py。已封装：
- off_of / bytes_at / dword / u16 / u8 / cstr / dis / body / one / fmt / build_endmap
- cfg(entry)（CFG 可达指令列表）、extent(entry) -> (start,end,insn_list)、rets / calls / jccs / global_refs
禁止改库；自建辅助写在 _r228_r17/e2/ 自己的脚本里。

## 任务（只读静态取证，禁止运行 gamemd.exe，禁止对整段 .text 开 detail=True）
1. cfg/extent 给 0x7d468c 定体：条数、区间、ret 地址（R228 主会话实测初值 18 条 / [0x7d468c,0x7d46b9) / 1 ret 0x7d46b8，请独立复算是否一致）。
   逐个列出栈参槽（[ebp+8] .. [ebp+0x18]）在体内的读次数与读点指令地址；给出每条的 push 顺序还原（若体内有 call）。
   关键比较：0x7d468f cmp dword ptr [ebp+0x10], 0xa 与 0x7d4695 cmp dword ptr [ebp+8], 0 的语义（基数/符号判定？）。
2. 0x7d46b9 定体（同一转换链的第二个入口）：条数、区间、ret；逐调用点列出 call 目标与实参（用 push 顺序模拟）；
   说明 0x7d46b9 与 0x7d468c 谁调用谁（全 .text 里 0x7d468c 的 E8 站点有哪些、0x7d46b9 的 E8 站点有哪些）。
   用 lib 的 build_endmap 或自己流式扫 E8 得到站点表（禁止整段 detail=True）。
3. 0x7d6cf0 定体（R228 待办④，R227 判为 list 分隔器，站点 0x7cdbb6 / 0x7cdc7e）：
   条数、区间、ret、体内 call 与全局引用全表；给出分离符常量（[esp+..] / 立即数 / .rdata 串）的确切字节与地址；
   明确指出它是按什么字符切分、返回什么（数组？链表？计数？），并给出所有与返回值相关的写点。
4. 0x7cd790 定体（字符集扫描器）：条数、区间、ret、体内 call 与全局引用全表；
   若体内读 [0x87c59a] / [0x87c590] / [0x87c79c]，给出确切指令与比较形式。
5. 断言级自测：写 _r228_r17/e2/m2.py，至少 20 条断言（含正控与负控，例如对 0x7d468c 的条数与某栈参读次数的正控，
   以及负数控制：断言 0x7d468c 体内 [ebp+0x18] 读次数不等于某个错误值），打印 PASS/FAIL，要求 0 FAIL。
6. 产物落到 _r228_r17/e2/：脚本 + out.txt + VERDICT.md 汇总表（逐条结论 + 实测数字 + 不确定项）。

## 纪律
- 每个数字先实测再写，禁止预估；不确定写 UNKNOWN 并说明原因。
- 一次命令输出全部证据；大脚本 nohup + timeout 后台跑再取输出，禁止逐条单点命令磨预算。
- 不得对整段 .text 开 detail=True；命令全部带 timeout；收口前 pgrep 确认无孤儿进程。
- 卡面与产物中不要出现反引号字符。
