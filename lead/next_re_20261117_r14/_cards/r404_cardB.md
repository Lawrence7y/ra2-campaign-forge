# Card B · R404 · 0x408560 尺寸计算语义与 WAVEFORMATEX 到 [edx+0x284] 数据流字节实证

你是 t628 本机 R17 静态逆向审计员。任务边界：仅做静态 PE/字节/反汇编取证，禁止启动 gamemd.exe，禁止整段 .text 开 md.detail=True 一次性 disasm（全段先用 disasm_lite 或 <=64KB 分块流式，命中后单独 detail），禁止运行期推断。

背景：R401 已证 0x408610 是 RIFF/WAVE 解析器，fmt 分支 cmp eax,0x12 后清零 18 字节并写六个 WAVEFORMATEX 字段，返回堆分配指针存 [esi+0x9c]。R403 已证 0x7208ce 调用 0x408560 计算尺寸，0x7208dc 调用 0x7c9380 是 64 位除法辅助而非 free。本轮要回答：0x408560 的完整字节语义是什么（输入参数、输出值、是否读取 WAVEFORMATEX 的 nChannels/wBitsPerSample 等字段）？从 0x7208ce 调用到 0x7208dc 除法结果之间，是否存在 fild/fstp 把结果写入 [edx+0x284] 的完整数据流？BYTE** 输出槽里的指针是否参与该计算？

能区分候选解释的观察：
- 若 0x408560 读取 WAVEFORMATEX 字段并用采样率/位宽/声道数算出字节数，且结果经 0x7208dc 除法写入 [edx+0x284]，则 H1=完整尺寸计算链成立，给出每步地址+hex；
- 若 0x408560 只是简单常数返回或长度透传，未读 WAVEFORMATEX 字段，则 H2=尺寸计算和格式无关，需给出反汇编证明；
- 若 [edx+0x284] 写入路径不存在或来自别处，则 H3=数据流不闭合，列出仍缺证据；
- 证据不足记 H4，不得编造。

产物目录：/home/t628/projects/ra2-campaign-forge/_r404/lead/cardB/
输出文件：evidence.json、facts.md、commands.log（脚本同目录，例如 forensic_b.py）。数字必须实测，禁止预估；证据含地址、hex 字节、反汇编、交叉引用、段映射校验、正反控。

一次取证纪律：用一条命令输出全部证据。建议 python3 + pefile + capstone 只读脚本，一次完成：PE hash/段表；0x408560 函数入口到 ret 的连续 detail 反汇编（仅该函数区间开 detail），列出所有参数寄存器/栈槽使用、读取的 WAVEFORMATEX 字段偏移、返回 eax 来源；0x7208b8 至 0x7208dc 的连续 detail 反汇编，逐条列出 0x7208ce call 0x408560 前后参数装载、0x7208dc call 0x7c9380 前后 eax/edx/ecx 变化、以及是否存在 fild/fstp 或 mov 写 [edx+0x284]；全段交叉引用统计 0x408560 与 0x7c9380 的 E8 调用次数（disasm_lite 或分块流式），命中地址列表作为正反控。

必须交付可复算裁决：H1/H2/H3/H4 四选一，给出最关键的 3-5 条地址+hex 证据，列出已排除解释和仍缺证据，不得编造。

角色：审计员。模型：work/cn:hy4flash-free。请申请约 80 轮，取得可复算结果即交付。
