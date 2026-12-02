# R281-A · 装载器 0x530460 的分级出口与关机释放覆盖缺口

## 角色与预算
执行卡，role=exec，预算 80 轮，模型 work/cn:hy4flash-free。纯静态，禁止动态调试。
一次命令输出全部证据，禁止逐条试。严禁对整段 .text 开 capstone detail=True 一次性 disasm；只用文本指令表与定点小窗口反汇编。

## 可用地面真值（主会话实测，直接引用，不要重测）
- 镜像 /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe，.text VA 0x401000 大小 0x3e0000。
- 指令文本表（本轮重建，连续扫描无分块断点）/home/t628/projects/ra2-campaign-forge/_r281/insn2.tsv，制表符四列 address_hex / bytes_hex / mnemonic / op_str，1394186 行。
- 旧表 /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv 在 0x530ffd 处有一次解码失步（漏掉指令 8b15e04d8800），已确认在关注区间内只此一处，不要再用旧表。
- 装载器 0x530460 是 sub esp,0x198 开头的函数，下一个函数起点 0x5312a0；函数内 ret 共 7 处：0x5304fe、0x53067f、0x530708、0x530791、0x530b75、0x530c08、0x531292。
- 关机释放段位于 0x6be5d0 到 0x6bea00，形态为 判空 cmp reg,ebx → je 跳过 → mov reg,[全局] → push 1 → call [reg] → mov [全局],0。
- 装载器写入的全局与字符串已实测（节选）：0x884e38 CONQMD.MIX、0x884e18 GENERMD.MIX、0x884e14 GENERIC.MIX、0x884e28 ISOGENMD.MIX、0x884e24 ISOGEN.MIX、0x884e3c CONQUER.MIX、0x884e40 CAMEOMD.MIX、0x884e44 CAMEO.MIX、0x884e60 MAPSMD、0x884e64 MAPS、0x884dd8 MULTIMD.MIX、0x87e738 THEMEMD.MIX 或 THEME.MIX、0x884e2c MOVMD 系列。

## 待回答的问题
1. 装载器 0x530460 的 7 个 ret 出口各自返回什么值（al 的来源），每个出口之前已经写入了哪些全局，失败时是否回滚已安装的 MIX。
2. 0x87e738（THEME/THEMEMD 落点）在关机释放段 0x6be5d0..0x6bea00 内是否有释放站点；若没有，全镜像内谁释放它，释放点所在函数边界能否用 ret/填充定界。
3. 装载器内部缺陷：0x5304ff 起的第二段直接把 0x884e18 当 ecx 使用却没有任何判空（首段是 new 后判空），请核实并给出字节。
4. 0x884e2c 在装载器内被写 3 次（0x530f7b、0x5310a6、0x53125c），对应 MOVIES01/MOVMD01/MOVMD03 与 MOVMD%02d / MOVIES%02d 两条通配路径，请给出每处的来源串与是否覆盖前值。

## 必须交付的数字
- 7 个 ret 出口逐个：地址 / 返回 al 的取值来源指令 / 之前已写全局数 / 是否有回滚调用（回滚判据：出口与写点之间出现对 0x7c8b3d 或 call [reg] 的调用即为有回滚）。
- 关机释放段内 mov ecx,[全局] 的完整站点数，以及其中属于装载器写入集合的全局列表与不属于装载器写入集合的全局列表。
- 0x87e738 全镜像引用清单，逐条给 address / mnemonic / op_str，并标出写 0 与写值两类。

## 输出与自测
脚本 /home/t628/projects/ra2-campaign-forge/_r281/A_loadatomic.py，结果 /home/t628/projects/ra2-campaign-forge/_r281/A_loadatomic.txt，两文件都要落地。
必须带正反控：
- 正控 1：装载器区间内 call 0x5b3c20 的站点数必须等于 22。
- 正控 2：0x530460 到 0x5312a0 之间 ret 必须正好 7 个，且末个是 0x531292。
- 反控 1：0x5312a0 不得被算进装载器（它属于下一个函数，独立 sub esp,0xa8）。
- 反控 2：不得把 jmp 到 0x5304dc/0x530532 这类段内跳转当成出口。

## 最终消息格式
不超过 45 行：逐条给结论 + 地址 + 字节或指令原文。不得复述任务描述，不得写推测性措辞（例如可能、应该）除非明确标注为待验证。
