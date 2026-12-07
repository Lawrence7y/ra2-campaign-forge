# R513 主会话裁决与复算记录

## 调度与用量
- 两张免费执行卡（HY4-free，provider magpie-anthropic，请 80 轮）：
  - 任务 2685 / S513-R513-A：实际 24 轮，233 秒，无 OVERTIME；产物 _r513/cardA/（forensic.py、raw_results.json、evidence.json、summary.md、run_stdout.txt、run_stderr.txt）。
  - 任务 2686 / S513-R513-B：实际 44 轮，277 秒，无 OVERTIME；产物 _r513/cardB/（forensic.py、raw_results.json、evidence.json、summary.md）。
- 派发前 harness-mem-budget MAX_SUBAGENTS=4，get_goal 内 cap=3，按 cap=3 并发派 2 张，未超额。

## 待回答游戏代码问题与区分观察
问题：0xb077b0/0xb077b4/0xb077b8/0xb077bc 四全局槽各自角色（表基/容量/游标/缓存键/链表头）；0x6d407e 默认路径与 [edx+0x60] 虚调用对象能否静态定位；0x4f4480 三层入站能否上溯。
区分观察：每个全局的全部写点（唯一写 vs 多处写）、写入值来源（指针/帧指针/计数）、消费函数的 cmp/stride 模式，以及 E8 字节扫描的三层站点集合。

## 主会话独立复算（规则 D）
- _r513/main_recompute.json：45/45 PASS。含 EXE sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476、ImageBase=0x400000、ret 5 条（0x69e598/5a8/5bf/701/735）、四全局函数内引用 1/5/3/3、全段引用 17/9/5/5、E8 入站 0x4f4480=26、L2=22、L3=101、门控与消费字节锚点、错锚与 deadbeef 全 0。
- _r513/card_claim_recompute.json：23/23 PASS。逐条复算两卡关键结论，全部从函数入口整段反汇编以保持指令边界；修正了复算脚本自身 2 处手写字节期望与 1 处 stack 口径。

## 采信结论
1. 0xb077b0：函数 0x69e580 内唯一写为 0x69e67a mov [0xb077b0],edx（edx 来自 [esi+0x18] 指针）；但全 .text 共 17 处引用、其中约 12 处写（0x69e144..0x69e553 与 0x69e978），H1「全段唯一写」前提不成立。链表头行为仅部分支持，精确语义仍需 win-main 动态确认。
2. 0xb077b8：0x69e607 mov [b077b8],eax 写、0x69e61e cmp [b077b8],ebx + 0x69e624 jge 0x69e6b3，符合上界/计数槽（函数内 3 次引用）。
3. 0xb077b4：函数内 5 次引用，配合表项寻址，支持表基角色（静态部分支持）。
4. 0xb077bc：失败路径 0x69e706 mov [b077bc],ebp 写帧指针派生值而非常量；成功路径 0x69e6cc 写 ecx=[edi+0x14]；函数内 3 次引用。状态/键样槽，具体角色静态不可定案。
5. 四消费函数 0x69e7a0/861/8d0/900：共享 lea reg,[reg+reg*2] 后 lea reg,[base+index*8+8] 的 24 字节 stride 加 8 偏移布局，与 0x69e7e0 同族。
6. 0x6d407e 默认路径：首个 ret 在 0x6d4b48；门控 0x6d3f7c je 0x6d407e 由 0x6d3f6c mov al,[esp+0x10c] 与 0x6d3f73 test al,al 驱动，在路径体外，与六组模式分支互斥。
7. 0x6d455e call [edx+0x60] 消费链：0x6d4556 mov ecx,[0x887314]；0x6d455c mov edx,[ecx]；0x6d455e call [edx+0x60]。vtable 候选静态定位为 0（数据段无法解引用），完整对象语义留 win-main。
8. 0x4f4480 调用链：L1=26、L2=22、L3=101（第三层站点 22 + 其所在函数上层 79），三层上溯可行。

## 剔除/订正
- B 卡 evidence.json 中 default_path.stack_rw_count=0 不成立：主会话在 0x6d407e..0x6d4b48 路径内实测 7 处 [esp+0x108/10c/110] 读取（0x6d407e、0x6d411a、0x6d445d、0x6d4565、0x6d457b、0x6d4758、0x6d490b），以主会话实测为准。
- ret 口径：严格半开区间 [0x69e580,0x69e735) 为 4 条；含末条 0x69e735 为 5 条。沿用 R512 含边界口径，两者并存不视为矛盾。
- A 卡自测中 entry8_shift1/shift2 各命中 1 次为函数体内部字节对齐解释性命中，非全局锚点错配，不采信为错误。

## 边界与红线
未改 EXE、FACT_INDEX、check_disc.py 或判据；未启动 gamemd.exe；无整段 md.detail；无孤儿进程；未做动态取证或元审计跑偏。
