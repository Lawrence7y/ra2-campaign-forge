# R299 静态本体取证：游戏堆后端描述符表与分配大小表达式归属

## 0 开局问题与区分判据

问题一：R298 已证 0x7c93e8 释放体依赖全局 0xb78b94/0xb78b98/0xb78b9c，这些全局是否构成一个有字节级布局证据的堆描述符表？判据是初始化体与消费体能否给出一致的 0x14 步长、字段偏移和 Win32 堆 API 链。

问题二：0x7c8e17 的 2832 调用者中 1681 个精确立即数的大小表达式，是否有重复值能静态映射到已知容器类（vptr 地址或构造器字段写）？判据是严格窗口频次排序后，前 12 个值是否等于 symbols.json 的 vtable 地址或落在构造器体的 c7 字段写中。

本轮沿用 R298 的分配/释放链，新增的独立证据是 0x7cf6xx/0x7cf7xx 堆后端函数体的原始指令与全局引用表，以及严格窗口大小表达式的 provenance 扫描；不是对同一批记录换统计口径。

## 1 输入与哈希

- ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行，四列 addr/bytes/mnemonic/operands
- out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
- PE image base 0x400000
- 子代理卡面无反引号，派发前 MAX_SUBAGENTS=3（MemAvailable 1634.6 MB），实际并发 3 张，未超上限。

## 2 问题一：0xb78b94/0xb78b98 是 0x14 字节描述符表

### 2.1 初始化体 0x7cf6b1

0x7cf6b1 调用 IAT [0x7e1298]（HeapCreate）并把返回句柄写入 0xb78b9c；失败时 call 0x7cf77f 初始化表，再失败则 push [0xb78b9c] 调 [0x7e1190]（HeapDestroy）。

### 2.2 初始化体 0x7cf77f

`push 0x140` 调 [0x7e1278]（HeapAlloc），成功返回值写入 0xb78b98，即表基址；随后清零 0xb78b90 和 0xb78b94，把 0xb78b84 设为 0x10。0x140 = 16 × 0x14，与表容量 16 个描述符一致。审计订正：`0x7cf7ac a38c8bb700 mov [0xb78b8c], eax` 存的是 eax 而非立即数 1；因 0x7cf792 test eax,eax 后的 jne 0x7cf79c 只在 eax==0 时不跳转，故该路径写入 0xb78b8c 的是 0；字面量 1 在 0x7cf7aa 是返回值。卡面"写 1 到 0xb78b8c"表述错误，主会话已复算订正。

### 2.3 消费体 0x7cf7bd

14 条指令、43 字节，原始字节 a1948bb7008d0c80a1988bb7008d0c883bc173148b5424042b500c81fa00001000720783c014ebe833c0c3。`lea ecx,[eax+eax*4]`（0x7cf7c2）与 `lea ecx,[eax+ecx*4]`（0x7cf7ca）合成 count×5×4=count×0x14，`add eax,0x14`（0x7cf7e0）逐项推进，`sub edx,[eax+0xc]`（0x7cf7d5）读句柄字段，`cmp edx,0x100000`（0x7cf7d8）给出跨度上界。审计订正：卡面"11 条指令"错误，实际 14 条；字节串本身逐字节正确。

### 2.4 消费体 0x7cf7e8

`mov eax,[ecx+0x10]`（0x7cf7f6）与 `sub esi,[ecx+0xc]`（0x7cf7fb）共享同一 0x14 描述符语义；sar 4 与 dec 得索引（0x7cf82f/0x7cf834），位图在 [esi*4+0x44] 或 [esi*4+0xc4]（0x7cf85f/0x7cf881），链表经 +4/+8 字段串接（0x7cf840/0x7cf844 比较后 0x7cf89a/0x7cf8a8 写回）。审计指出卡面 "shr 4" 应为 sar，位置在 test cl,1 之后，主会话复算确认。

### 2.5 全局引用与调用者

主会话独立流式扫描得到七个全局的引用数：0xb78b94=16、0xb78b98=13、0xb78b9c=17、0xb78b84=3、0xb78b8c=4、0xb78b90=21、0x87c584=5。七个函数的全语料 E8 直接调用者：0x7cf6b1=1（0x7cd868）、0x7cf6ed=0、0x7cf762=0、0x7cf768=0、0x7cf77f=1（0x7cf6d1）、0x7cf7bd=3（0x7c93f9/0x7d0f88/0x7d108a）、0x7cf7e8=3（0x7c9406/0x7d0fd8/0x7d101c）。IAT 解析：0x7e1278=HeapAlloc、0x7e1290=VirtualFree、0x7e1298=HeapCreate、0x7e1190=HeapDestroy、0x7e127c=HeapFree。

判据结论：HEAP_TABLE_VERDICT STRIDE_DESCRIPTOR_ARRAY，H1 成立。不主张运行期对象身份，不主张 16 描述符表在运行期不被重alloc。

## 3 问题二：分配大小表达式无法静态映射到容器类

严格窗口口径（≤16 条连续 TSV 行，遇 ret/jmp 或地址不连续截止）复现 R298 基线：2832 调用点、直方图 1681/1039/22/2/9/26/53/0、136 个不同立即数、全局 0xabed14 频次 2、窗口内 push 0x7c8d20 为零。

前 12 个立即数及频次：0x10=232、8=176、0x1c8=150、0xc=132、4=82、0x18=67、0x28=66、0x20=50、0x14=34、0x100=29、0x85=29、0x24=27。0 个等于 symbols.json 的 954 个 vtable 地址；c7 /0 寄存器相对字段写中带这些值的 102 处全部写 {4,8,0xc,0x10,0x14,0x18,0x20,0x24,0x28,0x85,0x100} 等尺寸/标量常量，无一处是 vptr 初始化。审计补充说明 c7 06 是 [disp32] 绝对地址编码而非寄存器相对字段，卡面措辞需区分。

判据结论：ALLOC_SIZE_PROVENANCE UNMAPPED，H2 成立。全语料确有 4 处 push 0x7c8d20（0x4013b1/0x4015c3/0x7348d2/0x734e89），但均不落在任何 0x7c8e17 调用者的 16 行参数建立窗内，故 R298 的"窗口内零"表述保持，不能泛化为"程序中从未 push"。

## 4 控制与主会话复算

- 正控：0x7cf7bd 首 5 字节 a1948bb700；0x7cf7b1 c705848bb70010000000；0x7cf7ac a38c8bb700；0x7cf7a3 8325948bb70000；0x7cf7e8 入口 55；0x5d85b6 与 0x5d8752 在 2832 调用点集合内；0x7cf6b1/0x7cf77f 各 1 调用者。
- 负控：伪 0x7cf7be、伪 0x7c8e18、伪 0xdeadbeef 零命中或不可映射；窗口内 push 0x7c8d20 为零。
- 主会话脚本 _r299/lead/lead_recompute.py 独立复算 46/46 PASS、0 FAIL，覆盖三张卡全部 V1..V8 关键结论、直方图、IAT 映射、全局引用计数与 433 个引用地址 PE 逐字节零失配。复算过程中修正了自身的三处实现问题（末 push 分类、16 进制全局解析、insn_by_va 索引），修正后全绿；未改动任何被审计结论。
- 所有数字先实测后写；无 gamemd.exe 启动、无整段 capstone detail=True、无孤儿取证脚本（收口检查 NO_ORPHANS）。

## 5 子代理用量与产物

- 免费执行卡 #1509（work/cn:hy4flash-free，申请 80 轮）：实跑 26 轮 / 218 秒，无 OVERTIME，交付 _r299/cardA_heap_tables/evidence.py、result.txt（542 行）、SUMMARY_A.md，判据 HEAP_TABLE_VERDICT STRIDE_DESCRIPTOR_ARRAY，362 地址零失配。
- 免费执行卡 #1510（work/cn:hy4flash-free，申请 80 轮）：实跑 48 轮 / 476 秒，无 OVERTIME，交付 _r299/cardC_caller_expressions/evidence.py、result.txt、SUMMARY_C.md，判据 ALLOC_SIZE_PROVENANCE UNMAPPED，215 地址零失配。
- 跨家族只读审计 #1511（work/cn:deepseek-v4.1-flash，申请 50 轮）：实跑 40 轮 / 686 秒，带 [OVERTIME]（11.43′ vs 8′），交付 _r299/audit/AUDIT.md、AUDIT_RECODE.py、_run_all.log，AUDIT_FINAL PARTIAL；V2 子项 6 与 V3 指令计数两处订正经主会话复算采纳，V1/V4/V5/V6/V7/V8 与主会话一致。
- 证据目录 _r299/；门禁/FACT_INDEX/不变量本轮未改，运行期对象身份留 win-main。
