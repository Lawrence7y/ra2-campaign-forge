# R414 Card B · 0x7ea584 处数据结构类型与 RTTI 独立取证

请80轮，拿到可复算证据即交付。产物写 /home/t628/projects/ra2-campaign-forge/_r414/S414-R414-B/EVIDENCE.md。

问题：0x7ea584 是类的虚表（函数指针数组）还是 RTTI/type_info 对象？判别：虚表应有连续有效的 .text 函数指针；RTTI 应有 Microsoft type_info/vtable 结构（vptr 指向 .rdata 的 ??_7type_info@@6B@、name 指针指向字符串）。

必做（一条 python3 脚本一次输出所有证据，只写 EVIDENCE.md）：
1. PE 解析得到节表与 exe_sha256/.text sha256（应分别是 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 与 c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738）。
2. 从 0x7ea584 起读 0x100 字节，按 4 字节小端拆成 dword 数组，逐个判断是否落在 .text 范围 [0x401000,0x7df38d)，若落在则标记 VALID_TEXT_PTR，同时对前 12 个指针用 capstone detail=True 仅在该地址解码 4 条指令，打印地址/字节/反汇编文本。
3. 检查 0x7ea584 前方 0x20 与后方 0x20 字节窗口：查找 ascii 可打印串、??_C、?_RTTI、type_info 特征；输出命中或明确写未命中。
4. 穷举 .data/.rdata 中所有对 0x7ea584 的 4 字节小端引用（VA 形式）位置，列出全部（最多 50）；统计 .text 中把 0x7ea584 作为立即数写入模式的次数（如 c705 imm32 disp32、c7 05、mov imm32），列出前 20 个地址与字节窗口。
5. 与已知相似虚表比对：在 .rdata 和 .data 扫描连续 8 个以上均落在 .text 的 4 字节数组起点（步长 4），检查 0x7ea584 是否属于这种数组；给出数组长度估计（连续有效指针个数）以及终止后第一个非 .text dword。
6. 正控：0x7ea584 前 8 个 dword 都落在 .text；0x4e7e58 c705243da80084a57e00 写该值到 [0xa83d24]。反控：随机错锚 0x7ea585 开始按 4 字节拆分，不应形成同样长的连续 .text 指针数组；在 .data 中搜索 0x7ea585 小端引用数应为 0 或显著更少。
7. 裁定 H1（纯虚表）/H2（RTTI/type_info）/H3（无法区分），列出仍缺证据，不猜类名、不启动 gamemd.exe。
