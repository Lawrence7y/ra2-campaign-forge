# R291P 静态本体证据：CCINIClass +0x38 两路径与 +8 VectorClass 字段读写

## A 两问与判据
问题一：MultiplayerGameMode +0x38 的两处 CCINIClass 虚表安装 0x5d5c23 与 0x5d6826 是否属于不同构造路径。判据为最近 ret 函数边界、内部立即调用目标、入口引用、push 0x58 与字段写序列。问题二：+8 子对象是否为 VectorClass<MultiplayerTeam *> 子对象，0x5d5d20 是否通过 slot3 间接调用后重装其虚表，以及 0x5c0e50/0x5d7f20 是否存在直接分支引用。判据为虚表精确 JSON 命中、PE 字节、字段读写指令、精确操作数引用与错位负控。

## B 核心实测
EXE SHA256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，insn.tsv=1392706 行严格升序，classes=988，PE 五段。0x7e1af4 精确唯一 CCINIClass，vfunc_count=1，slot0=0x40e4a0；0x7eee54 精确唯一 ?$VectorClass@PAVMultiplayerTeam@@，vfunc_count=7，slot3=0x5d83e0；0x7eed60 精确唯一 MultiplayerGameMode，vfunc_count=52，slot0=0x5d7f20，slot3=0x5c0e50；0x7eee34 精确唯一 ?$DynamicVectorClass@PAVMultiplayerTeam@@，slot3=0x5d80b0。错位 0x7e1af5/0x7eee55/0x7eed61 精确操作数命中均为 0。

+0x38 两路径：0x5d5c23 位于 0x5d5b60..0x5d5d1d，最近前 ret 为 0x5d5b5a，135 指令、17 立即调用、7 个直接入口引用，内部 0x5d5bd9 push 0x58 后 0x5d5bf9 call 0x7c8e17，安装字节 c707f41a7e00，随后 0x5d5c32 把结果写入 [esi+0x38]。0x5d6826 位于 0x5d67b0..0x5d688d，最近前 ret 为 0x5d67a2，71 指令、8 立即调用、2 个直接入口引用，0x5d67bd 检查 [edi+0x38] 为 0 后 0x5d67c7 push 0x58、0x5d67c9 call 0x7c8e17，安装字节 c706f41a7e00，随后 0x5d6839 把结果写入 [edi+0x38]。两路径函数边界、入口引用、立即调用目标与写序列均不同，静态判为构造路径与条件惰性填充路径。0x7c8e17 在 TSV 有指令行且有 2832 条精确 call 引用，是可执行调用目标，不是内存常量。运行期分配地址、是否同一对象实例、0x7c8e17 是否分配器均静态不可判。

+8 子对象：0x5d5b80 c7460834ee7e00 在构造阶段装 0x7eee34=DynamicVectorClass<MultiplayerTeam *>；0x5d5d4e 8b4608 把 +8 的 vtable 指针装入 EAX，0x5d5d51 8d7e08 把 +8 地址装入 EDI，0x5d5d54 mov ecx,edi 设 this，0x5d5d56 ff500c call dword ptr [eax+0xc] 作 slot3 间接调用；0x5d5d89 c70754ee7e00 才把 +8 虚表重装为 0x7eee54=VectorClass<MultiplayerTeam *>。调用发生在重装之前，故从构造路径出发其落点对应 0x7eee34 slot3=0x5d80b0，不能静态固定为 0x7eee54 slot3=0x5d83e0。0x7eee54 精确 store 共 4 处：0x5d5d89、0x5d7f86、0x5d8816、0x5d8866。0x5c0e50 与 0x5d7f20 在 TSV 中直接 call/jmp 引用均为 0，错位 +1 亦为 0；二者仅以 vtable 槽出现。运行期元素实例、堆分配、源字段名静态不可判。

## C 审计订正
deepseek task 1171 提出 D1：cardB 原第 86 行把 0x5d5d56 落点写成 target 0x5d83e0 via 0x7eee54。主会话复算确认 0x5d5b80 构造装 0x7eee34，其 slot3=0x5d80b0，0x7eee54 重装在调用之后，D1 成立；已备份并订正 cardB.py/cardB.txt 为“落点动态、不由该调用点固定”。L1：cardA 最近前 ret 原写 0x5d674c，实测 0x5d6826 最近前 ret 为 0x5d67a2（0x5d674c 与 0x5d6780/0x5d679e 之间尚有 5 个 ret），已备份订正 cardA.py/cardA.txt 的边界与自检行。审计 L2/L3/L4/L5 为不影响结论的标注差异。两执行卡 task 1169/1170 与审计卡 task 1171 均回收成功，三卡均标 OVERTIME。

## D 产物与复算
cardA.py/cardA.txt 42/42 PASS，cardB.py/cardB.txt 34/34 PASS；订正后四文件 py_compile 通过、0 CR/0 反引号。主会话 lead_recalc.py 覆盖 sha256、行数、五段、类映射、五个字节锚点、两路径边界、2832 条 call、动态落点判据、错位负控、产物格式与订正残留，结果见 lead_recalc.txt。

## E 未取得
+0x38 与 +8 的运行期分配地址、new size、是否同一对象实例、元素实例与动态调用落点须 win-main；t628 静态轮不自行做动态取证。次优先业务未取得仍为门禁 C11 十二永不 FAIL id 现态复测、C7 三死分支自然真实行、台账 F24/F29 正文精度跨家族审计与 F23/F35 禁止预估回填。
