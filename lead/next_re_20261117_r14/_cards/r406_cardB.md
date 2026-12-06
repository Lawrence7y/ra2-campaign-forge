# Card B · R406 · 0x7208e1 处 [ebp] 对象类型与 0x7208cc add ebp,esi 索引语义字节实证

你是 t628 本机 R17 静态逆向执行员。仅做静态 PE/字节/反汇编取证，禁止启动 gamemd.exe，禁止整段 .text 开 md.detail=True 一次性 disasm（全段用 disasm_lite 或 <=64KB 分块流式，命中地址单独 detail），禁止运行期推断。数字必须实测，禁止预估。

目标问题：R405 已证 0x7208e1 mov edx,[ebp] 后 0x7208ec fstp dword ptr [edx+0x284] 写某对象字段；0x7208c1 mov ebp,[edi+0x18]，0x7208cc add ebp,esi。本轮要独立回答：[ebp] 是否是一个 vtable 指针对象（即 [ebp] 指向虚表，+0x284 是对象字段）？esi 在 add ebp,esi 中是字节索引还是元素索引？[edi+0x18] 数组的基址与 esi 来源能否回溯到具体指令？

能区分候选解释的观察：
- 若 0x7208c1..0x7208ec 窗口内存在对 [ebp] 的虚调用（mov eax,[ebp] / call [eax+imm]）或 ebp 被用作 this 指针传入函数，则 H1=[ebp] 是 vtable 对象，+0x284 是实例字段，需给出调用点地址+hex。
- 若窗口内无虚调用、ebp 仅用于 0x7208e1 的一次 mov edx,[ebp] 且 [edx+0x284] 写入，则 H2=二级指针容器（[ebp] 是指向另一结构的指针），需给出 edx 的其他使用点证明。
- 若 esi 在 0x7208cc 之前由 imul/shl 放大（如 imul esi,imm 或 shl esi,imm），则 H3=esi 是元素索引乘元素大小；若 esi 直接来自 8/16/32 位 load 且无缩放，则 H4=字节偏移。必须给出 esi 在 0x7208c8..0x7208cc 之前的最后一个写入点地址+hex。
- 若证据不足，列 H5 并说明缺什么，不得编造。

产物目录：/home/t628/projects/ra2-campaign-forge/_r406/cardb/
输出文件：evidence.json、facts.md、commands.log（脚本同目录，例如 forensic_b.py）。

一次取证纪律：一条命令输出全部证据。建议 python3 + pefile + capstone 只读脚本，一次完成：PE sha256/段表；0x720800..0x720900 区间 detail 反汇编逐条列出（注意该段起始可能落在指令中间，以 0x72089b call 0x4085a0 为锚点回溯）；精确读取 0x7208c1/0x7208cc/0x7208ce/0x7208dc/0x7208e1/0x7208e4/0x7208e8/0x7208ec 的 hex；在 0x720700..0x7208e1 窗口内倒序搜索 esi 的最后一次写入（mov esi,... / xor esi,esi / imul esi / shl esi / lea esi,...），列出地址+hex；全段 <=64KB 分块 lite 扫描统计 8b5500 (mov edx,[ebp]) 在 .text 的出现次数作为交叉引用；正控为 0x7208c1/0x7208cc/0x7208e1/0x7208ec hex 必须实测匹配，反控为伪造地址 0x7208e2 的解码不应是 mov edx,[ebp]。

必须交付可复算裁决：H1/H2/H3/H4/H5 五选一，给出最关键 3-5 条地址+hex 证据，列出已排除解释与仍缺证据。符号或接口身份只有在 out/reverse/symbols.json 有明确命中时才可写，否则只写"静态槽目标函数地址"，禁止猜测具体对象类型名。

角色：执行员。模型：work/cn:hy4flash-free。请申请约 80 轮，取得可复算结果即交付。
