# R296h 静态本体证据：dispatcher 实参来源与 accessor 入口普查

## 本轮待答问题与区分判据

- Q1：dispatcher 0x7d06e8 的三个调用点 S1=0x7c9461、S2=0x7d1063、S3=0x7d33df，各自传给回调的实参（由 `push` 放置、dispatcher 内 `push dword ptr [esp+4]` 转发）来自哪个表达式，调用后 eax 是否汇合？区分判据：若三处 push 源与调用后条件跳转共享同一结构，则 H2；否则 H1。
- Q2：slot 0xb782c8 的两个 accessor 入口 set=0x7d06be、get=0x7d06e2 是否有静态可见进入路径，写入者 0x7d06d2 的值能否追到可见调用者？区分判据：直接调用、真实 fall-through 或立即数间接分派任一非零则 H2，全零则 H1。

## 语料与复核常量

- insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，行数 1392706。
- gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，大小 4825360，ImageBase 0x400000，.text RVA 与文件偏移同为 0x1000。
- 主会话复算脚本 _r296h/lead/lead_recompute.py，输出 lead_recompute_out.txt，RESULT sha256 3706fddf85acdf01a66328681e98e3868533dde41ca3e4d794465c7402b77bd0，134 行。

## Q1 结果：S2/S3 共享 16 字节向上对齐模式，S1 不同；调用后不汇合

全 TSV 中 `call 0x7d06e8` 的直接调用恰 3 处，集合恰为 {0x7c9461, 0x7d1063, 0x7d33df}，编码分别为 e882720000、e880f6ffff、e804d3ffff，PE 字节逐字匹配。

### S1 0x7c9461
- 调用点位于独立小函数 0x7c9442 内：0x7c9442 `cmp dword ptr [esp+4],-0x20`，0x7c9447 `ja 0x7c946b`，0x7c9449 `push dword ptr [esp+4]` 调 0x7c946e，0x7c9457 `cmp [esp+8],eax`，0x7c945d `push dword ptr [esp+4]`，0x7c9461 调 dispatcher。转发给回调的实参是该函数自身栈参数 [esp+4]，与 esi 无关，无 16 字节对齐模式。
- 卡 A 曾把 0x7c941f 的 `push esi` 与 0x7c9415 的 `pop esi` 当作 S1 的 esi 源；规则 D 复算确认这两条属于上一个函数（0x7c9404..0x7c9416 分支，0x7c9416 为 ret），跨函数误归属，予以订正。卡 A 的 H1 结论不受影响。
- 调用后 `test eax,eax`（0x7c9466）、`pop ecx`（0x7c9468）、`jne 0x7c9449`（0x7c9469）形成循环回边；失败路径 `xor eax,eax`（0x7c946b）后 `ret`（0x7c946d）。

### S2 0x7d1063
- 调用前 `push esi`（0x7d1062）；最近 esi 写为 `and esi,0xfffffff0`（0x7d1040，编码 83e6f0），前方有 `add esi,0xf`（0x7d103d，编码 83c60f）与更早 `pop esi`（0x7d103c）。这是把某数量向上对齐到 16 字节边界的标准模式。
- 调用后 `test eax,eax`（0x7d1068）、`pop ecx`（0x7d106a）、`jne 0x7d0f75`（0x7d106b）回边，另有 `jmp 0x7d0f6e`（0x7d1071）。

### S3 0x7d33df
- 调用前 `push esi`（0x7d33de）；最近 esi 写为 `and esi,0xfffffff0`（0x7d3391，编码 83e6f0），前方有 `add esi,0xf`（0x7d338e），更远有 `imul esi,dword ptr [esp + 0x14]`（0x7d337b，编码 0faf742414）与 `mov esi,dword ptr [esp + 0xc]`（0x7d3376）。
- 调用后 `test eax,eax`（0x7d33e4）、`pop ecx`（0x7d33e6）、`je 0x7d33fd`（0x7d33e7）退出，另有 `jmp 0x7d3394`（0x7d33e9）回边。

### Q1 判词
S2 与 S3 在实参侧共享 `add 0xf; and 0xfffffff0` 的 16 字节向上对齐结构，S1 改为直接转发栈参数；三处调用后虽然都是 `test eax,eax; pop ecx`，但条件跳转目的地分别为 0x7c9449、0x7d0f75、0x7d33fd，并不汇合。因此"三个调用者完全结构平行"不成立，"三处实参各不相同"也不完全成立：准确口径是 S2/S3 参数形态平行、S1 不同，调用后无共同汇合点。此为对 H1/H2 的细化订正，记为 H1（差异主导）+ 部分 H2（S2/S3 对齐模式相同）。

## Q2 结果：setter 与 getter 均无静态可见入口，slot 单写者

- 0x7d06be（setter）：直接 `call`/`jmp` 引用 0，操作数文本命中 0；按指令长度计算的真实 fall-through 前驱 0（唯一长度邻接者 0x7d06bc 为 `jmp 0x7d067c`，跳走不算落入）。
- 0x7d06e2（getter）：直接 `call`/`jmp` 引用 0，操作数文本命中 0；真实 fall-through 前驱 0（长度邻接者 0x7d06e1 为 `ret`）。
- slot 0xb782c8 全 TSV 4 引用：0x7d06ca `mov esi,[slot]` 读、0x7d06d2 `mov [slot],eax` 写、0x7d06e2 `mov eax,[slot]` 读、0x7d06e8 `mov eax,[slot]` 读；写者恰 1。
- setter 体 0x7d06be..0x7d06e1：0x7d06be push esi，0x7d06bf push 9，0x7d06c1 call 0x7cd9f5，0x7d06c6 `mov eax,[esp+0xc]`，0x7d06ca `mov esi,[slot]` 保存旧值，0x7d06d0 push 9，0x7d06d2 写新值，0x7d06d7 call 0x7cda56，0x7d06dd `mov eax,esi` 恢复旧值返回。存储值源为 setter 自身参数 [esp+0xc]，在可见语料中无调用者，故无法追到更上层实参。
- Q2 判词 H1：两个 accessor 在可见镜像内均无直接调用、无真实落入、无立即数间接分派关联；slot 写入来源止于 setter 参数，静态不可再上溯。

## PE 锚点（VA 减 0x400000 得文件偏移，16 字节）

- 0x7c9461 e88272000085c05975de33c0c3568b74
- 0x7d1063 e880f6ffff85c0590f8504ffffffe9f8
- 0x7d33df e804d3ffff85c0597414eba9536a0057
- 0x7d06be 566a09e82fd3ffff8b44240c8b35c882
- 0x7d06c6 8b44240c8b35c882b7006a09a3c882b7
- 0x7d06d2 a3c882b700e87ad3ffff598bc6595ec3
- 0x7d06e2 a1c882b700c3a1c882b70085c0740fff
- 0x7d06e8 a1c882b70085c0740fff742404ffd085
- 0x7d06f5 ffd085c05974046a0158c333c0c3568b
- 负控：各锚点地址 +1 字节序列与对齐编码逐位不同（见 lead_recompute_out.txt）。

## 边界与未决

- 未启动 gamemd.exe，未做整段 .text detail 反汇编，无孤儿进程。
- 不推断运行期值、对象身份、分配器结果；回调实际落点与 out-of-image 写者继续留 win-main 动态派单。
- 门禁与 FACT_INDEX 未改动。

## 子代理与审计

- 执行卡 A：#1561，hy4flash-free，申请 80 轮，实际 36 轮 548 秒，标记 OVERTIME；判定 H1，产物 _r296h/cardA/{evidence.py,result.txt,SUMMARY_A.md}，result sha256 6907e8d5d9a247b59dd30d839f67c4000f805fa78613f06f36d8afa9d65ea87d。卡 A 将 S1 的 0x7c941f push esi 标为实参 push，规则 D 订正为 0x7c945d push [esp+4]；H1 结论不变。
- 执行卡 B：#1562，hy4flash-free，申请 80 轮，实际 10 轮 197 秒，无 OVERTIME（自报 6 轮）；判定 H1，产物 _r296h/cardB/{evidence.py,result.txt,SUMMARY_B.md}；两 accessor 零入口，slot 4 引用 1 写，存储值止于 caller_arg1 ([esp+0xc]) 无可见调用者。
- 跨家族审计：#1563，deepseek 只读，申请 50 轮，实际 6 轮 117 秒，无 OVERTIME；P1–P7 全 PASS，产物 _r296h/audit/audit_out.txt（5666 字节，CR=0，反引号=0，sha256 0c309afcdb698fff07812349f294c6ebcae6ecd2647bfbd47eaf1c2bbaece70f）；审计独立确认 S1 实参为 0x7c945d push [esp+4]，卡 A 标签误导。
- 规则 D 主会话复算：_r296h/audit/ruleD_recompute.py，8/8 PASS（P1,P2,P3,P4,P5×2,P6,P7,ALL），RULE_D_SHA256 ba4c246d635ca31a7a31bb0808d9b68ed2fef88b144ffcf5a8af176057b96e27；未直接采信审计结论。
- 全部子代理已在本会话 wait 回收，无孤儿；未启动 gamemd.exe，未做整段 detail 反汇编，门禁与 FACT_INDEX 未改。
