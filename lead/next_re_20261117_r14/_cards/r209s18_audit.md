# R209S18 跨家族只读审计卡（deepseek / audit）

## 审计对象（只需复核下列 6 条主张，其余不必展开）
工作目录 /home/t628/projects/ra2-campaign-forge，目标 ra2bench/gamemd.exe（4825360 B，sha256 73201cc0…3476）。
公共映射 _r185/pe185.py（RAW / r2o(va) / dw(va) / sec_of(va)），已解析 PE 段表：.text 0x401000..0x7e1000（文件长 0x3e0000）、.rdata 0x7e1000..0x812000、.data 0x812000..0x87e000 文件尾 / 虚拟尾 0xb79be4（即 .data 后约 2.9 MB 是 BSS）。

### C1 类工厂注册函数 0x6bb9a0 的唯一调用者 = WinMain
主张：全 .text 内 E8/E9 rel32 目标恰为 0x6bb9a0 的站点恰 1 个：0x7cd8ea（字节 E8 B1 E0 EE FF，rel32=-1122127）。该站点位于 PE 入口 0x7cd80f（Characteristics=0x032f 未置 0x2000，Subsystem=2 GUI）体内，四实参为 WinMain(hInstance=GetModuleHandleA(NULL)[IAT 0x7e1240], hPrev=0(esi), lpCmdLine=[ebp-0x64], nCmdShow=eax 取自 GetStartupInfoA 的 wShowWindow 或常量 0xa)。
请核：站点地址/字节/rel32/唯一性/四实参推导是否成立；是否存在 E9 或间接调用（dword 指针表）漏计。

### C2 上一段判「E8 站点=0」是假阴性，根因已定位
主张：0x6bb9a0 体为 0x6bb9a0..0x6bec44（3745 条指令，尾部 jmp 0x7b86b0），故 R209 第十七段报的「全 .text 对 0x6bb9a0 的 E8 站点 0」是假阴性。根因：capstone disasm_lite 在 64 KB 分块下遇到不可解码字节即整块静默停止——块 0x7c1000 内 lite 只解 7002 条就到 0x7c5d91 停住（下一个字节 0xfe 不可解码），而 strict+skipdata 在同一块解 23361 条。实测块 0x1000/0x4000 时站点命中 1，块 0x10000/0x40000/整段时为 0。
请核：上述块大小敏感性数字、停止点 0x7c5d91/0x7c5d92、不可解码首字节 0xfe 是否成立；是否还有别的解释（例如 lite 的 API 语义差异）。

### C3 0x7f7c70 的接口名 = IID_IPersist（三条独立证据线）
主张三条：
(a) 字节面：0x7f7c70 = {0000010C-0000-0000-C000-000000000046}，data1=0x010C，data4=C000-000000000046。
(b) 表结构面：0x7f7c70/0x7f7c80/0x7f7c90/0x7f7ca0 是连续 4 个 OLE 核心 IID，依次为 {0000010C}/{00000109}/{00000000}/{00000001}，即 IPersist / IPersistStream / IUnknown / IClassFactory。
(c) 消费面：IID 分发器 0x410260（体 0x410260..0x4102fa）以 mov ecx,4 + repe cmpsd 依次比较 0x7f7c90、0x7f7c80、0x7f7c70、0x7e9ae0，命中后统一 mov [eax],ebx；另有 3 个同模板分发器站点 0x4f68c9 / 0x5125dd / 0x55aa2d 也各自把 0x7f7c70 与 0x7f7c80 并列比较。按 OLE 规范 data1=0x010C 即 IPersist。
请核：三条证据是否都逐字节成立；若认为「IPersist」这个名字超出自证边界（属外部规范知识），请明说应降级到哪一档（strong/weak/not_determined），不要含糊。

### C4 0xa8e8c8 是 BSS 里的预留工厂槽位
主张：0xa8e8c8 不在任何段的文件背书范围（.data 文件尾 0x87e000 < 0xa8e8c8 < 虚拟尾 0xb79be4），故 r2o 返回 None、静态不可见其 vptr；全镜像 dword==0xa8e8c8 的指针站点恰 2 个：.text 0x4e7ce2 与 0x6bc436（后者在注册函数首段的 push 序列里）。因此它只能是运行期被赋值的静态类工厂单例，静态侧无法证明其类型。
请核：这两个站点地址与「BSS 无文件背书」的结论。

### C5 执行员 #670（hy4 执行卡 A）结论复核
它报：.rsrc 113 叶、类型 {1:1,3:7,4:1,5:98,12:1,14:4,16:1}、RT_STRING(6)=0、全镜像 GUID 文本 0 个、CLSID 字面量 8 个、call esi=78 段 + 78 个唯一 rclsid。
我方独立复算：叶子 113 与类型集合一致，但 type16 声明字节为 1032 而非它报的 308（308 是 type1 的字节数，它把行错配了）；78 段与 78 个 GUID 集与顺序逐位一致（交集 78）。另我方复算全函数 call esi = 84 段，多出的 6 段前置形态为 ecx/edx/eax 等非 imm。
请核：谁对（type16 字节数 1032 vs 308）；84 与 78 的差额是否为 6、位置 0x6bbf3d/0x6bbf7a/0x6bd8ac/0x6bd8b8/0x6bec0a/0x6bec1c 是否成立。

### C6 执行员 #671（hy4 执行卡 B）结论纠错
它报「0x7f7c90 = 零 GUID，不是 IID_IUnknown；0x7f7ca0 才是 IUnknown」。我方按字节反驳：0x7f7c90 的 16 字节是 00…00 C0 00 00 00 00 00 00 46，data4=C000-000000000046，即 {00000000-0000-0000-C000-000000000046} = IID_IUnknown；0x7f7ca0 是 {00000001-…} = IClassFactory。它把 data1 全零误当成「零 GUID」。它另外报的两个数我方复现：0x7f7c70 imm32 站点 4 个（0x4102b1/0x4f68c9/0x5125dd/0x55aa2d，均为 5 字节 mov edi,imm32）、0x7f7c80 imm32 站点 64 个。
请核：我方对它的纠错是否成立；4 与 64 两个站点数是否复现。

## 纪律
- 只读，不写任何仓库文件；产物写 _r209/audit_s18.md（若目录不可写则直接在最终消息里给结论）。
- 每条主张给 TRUE / PARTIAL / FALSE + 复算数字 + 依据的字节或指令行。不得只给结论不给数字。
- 禁止对整段 .text 开 md.detail=True；全段只用 disasm_lite 或 <=64KB 分块 + skipdata。命令带 timeout。
- 若某项无法在预算内复算，直说未复算，不要猜。
