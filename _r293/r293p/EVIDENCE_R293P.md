# R293P 静态本体证据：0x7c8e17 调用点实参形态全表与 0x7c9442 分配链边界

## A 两问与判据
问题一：0x7c8e17 的 2832 个调用点除 11 处 push 0x58 窗口对外，还有哪些静态实参形态，能否用一条窗口规则全量分类。判据为 TSV call 精确操作数与 PE E8 rel32 双证、call 前 8 指令窗口并在 ret/call 处截断、取最近 push 按字节编码分类。
问题二：0x7c8e17 转调的 0x7c9442 及其 0x7c946e 与 0x7d06e8 两条路径的函数边界、参数传递与分支条件能否静态确定。判据为四个入口最近前 ret/首个 ret、完整指令序列、精确 call 引用与错址负控。

## B 核心实测
EXE SHA256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase=0x400000，5 段，insn.tsv=1392706 行严格升序。

0x7c8e17 精确 call 引用 TSV=2832，PE E8 rel32=2832，地址集合相等。最近 push 窗口规则把 2832 站分为 imm8=1062、imm32=544、register=1143、memory=0、other=0、无 push=83，合计 2832。11 个已知 push 0x58 地址 0x48be97/0x52cbfb/0x52ccdb/0x52cdf1/0x52cf46/0x59820a/0x5d67c7/0x6c103c/0x6c14bc/0x6f4134/0x7274e2 全部按窗口规则恢复；严格紧邻 call 的只有 10 个，0x48be97 后隔 0x48be99 mov dword ptr [esi+0x20],eax 才 call。构造路径 0x5d5bd9 与 0x5d5bf9 相隔 9 条指令，故不属 8 窗口。全表 push 0x58 字节 6a58 共 12 处，第 12 处即 0x5d5bd9。0x7c8e18 精确 call 与窗口内 push 0x59 均为 0。0x7c8e17 六指令字节仍为 6a01ff742408e8200600005959c3。

函数边界（最近前 ret / 首个 ret / 指令数）：0x7c8e17 0x7c8e16 / 0x7c8e24 / 6；0x7c9442 0x7c9441 / 0x7c946d / 16；0x7c946e 0x7c946d / 0x7c94bb / 30；0x7d06e8 0x7d06e7 / 0x7d06ff / 11。0x7c946a 不是指令边界，位于 0x7c9469 jne 0x7c9449（75de）的位移字节中。精确 call 引用：0x7c9442=2、0x7c946e=1、0x7d06e8=3；错址 0x7c9443/0x7c946f/0x7d06e9 均 0。

0x7c9442 首两条为 837c2404e0 cmp dword ptr [esp+4],-0x20 与 7722 ja 0x7c946b，只拒绝 0xffffffe1..0xffffffff 区间，不是「大于 0x20」。随后 push [esp+4] call 0x7c946e，test eax,eax，零结果才进入 0x7c9457 cmp [esp+8],eax / je 0x7c946d；只有 eax 为零且 flag 比较非零才 push [esp+4] call 0x7d06e8。回退后再 test eax,eax 并 jne 0x7c9449 重试。0x7c946e 读 size、比较全局 [0x87c584]、分支内经间接调用 [0x7e1278]；0x7d06e8 经 [0xb782c8] 间接派发并把非零返回强制为 eax=1。全局是否为空闲表头、运行期堆状态、0x58 是否真的字节数均静态不可判。

## C 子代理与复算
task 1177 hy4flash-free/exec 申请 80 实跑 20 轮 4.88 分，交付 cardA.py/cardA.txt，39 PASS / 0 FAIL，无 OVERTIME；task 1178 同模型申请 80 实跑 14 轮 3.48 分，交付 cardB.py/cardB.txt，46 PASS / 0 FAIL，无 OVERTIME；task 1179 deepseek/audit 申请 50 实跑 51 轮 11.9 分失败 OVERTIME error_max_turns；task 1180 同审计卡 --force 重派申请 50 实跑 38 轮 10.5 分成功但标 OVERTIME，交付 audit.txt 145 行，14 CONFIRMED / 3 PARTIAL / 0 REFUTED。

主会话 lead_recalc_final.py 44 PASS / 0 FAIL，audit_recalc.py 13 PASS / 0 FAIL。三条 PARTIAL 均复算成立：Claim 5 窗口恢复 11 但严格紧邻仅 10、全表 6a58 为 12；Claim 10 首 ret 为 0x7c946d 而非 0x7c946a；Claim 14 回退条件为 eax 零且 flag 非零 conjunction。额外发现复算成立：cardB 原第 82 行把 12 个普通 call 起点误写为紧邻 push 0x58，cardB 原第 154 行把 cmp -0x20/ja 误写为 rejects above 0x20，cardA E4 标题把 call 地址写在 push-site 标题下；三处均已在备份后订正并重跑全绿。备份位于 R17_LEAD_BASELINE/cardA.r293_auditfix.*.bak 与 cardB.r293_backtickfix.*/cardB.r293_auditfix.*.bak。

## D 产物与格式
产物位于 _r293/r293p/：cardA/、cardB/、audit/、lead_recalc_final.py/.txt、audit_recalc.py/.txt、EVIDENCE_R293P.md。全部 LF-only、零 CR、零反引号；脚本 py_compile 通过；无整段 detail 反汇编，无孤儿进程。

## E 未取得
0x7c8e17 其余 2821 调用点的实参业务语义、imm8/imm32/register 各类立即数或寄存器的运行期值、0x7c946e 全局 [0x87c584] 是否空闲表头、0x7e1278 与 0xb782c8 间接落点、运行期分配地址与成功与否，须 win-main 动态取证。次优先门禁仍为 C16b unpinned 11 节重钉（check_disc.py exit 1 唯一 FAIL，ids 376 至 383，消息文本误写 8 个）、C11 十二永不 FAIL id 来历、C7 三死分支自然真实行；台账 F24/F29 精度审计与 F23/F35 禁止预估回填。
