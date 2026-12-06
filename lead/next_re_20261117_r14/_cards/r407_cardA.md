# Card A · R407 · 0x7208c1 [edi+0x18] 数组基址回溯与 0x720833 ebx 元素来源字节实证

你是 t628 本机 R17 静态逆向执行员。仅做静态 PE/字节/反汇编取证，禁止启动 gamemd.exe，禁止整段 .text 开 md.detail=True 一次性 disasm（全段用 disasm_lite 或 <=64KB 分块流式，命中地址单独 detail），禁止运行期推断。数字必须实测，禁止预估。

目标问题：R406 已证 0x7208c1 mov ebp,[edi+0x18] 取数组基址，0x720833 lea esi,[ebx*4] 给出 4 字节缩放，0x7208cc add ebp,esi，0x7208e1 mov edx,[ebp] 解引用，0x7208ec fstp [edx+0x284] 写实例字段。本轮独立追问两个未决点：(1) edi 从哪来、[edi+0x18] 这个二级指针数组属于哪个对象/调用约定；(2) 0x720833 的 ebx 是如何产生、如何被循环计数约束的。能区分候选解释的观察：若 edi 由函数入口参数（ecx/ebx/[esp+imm]）直接装入且 [edi+0x18] 在入口附近被初始化，则 H1=对象自有数组；若 edi 来自 0x7c8e17 分配/构造链，则 H2=动态容器；若找不到明确来源则 H3=证据不足。对 ebx：若 0x720800..0x7208cc 内 ebx 由 xor/imul/inc 构成自增索引且有 cmp jb/jae 循环边界，则 H4=数组下标；若 ebx 来自外部参数或字段读取，则 H5=外部索引；证据不足列 H6。不得猜测 symbols.json 未给出的名字。

产物目录：/home/t628/projects/ra2-campaign-forge/_r407/carda/
输出文件：evidence.json、facts.md、commands.log（脚本同目录，例如 forensic_a.py）。

一次取证纪律：一条命令输出全部证据。建议 python3 + pefile + capstone 只读脚本一次完成：PE sha256/段表/ImageBase；从函数入口（沿 0x7208ec 向前找 push ebp / ret 边界，给出入口实测地址）到 0x7208ec 的 detail 反汇编逐条列出，重点标注 edi 与 ebx 的每个写入点（mov edi / lea edi / xor edi / mov ebx / xor ebx / inc ebx / lea esi,[ebx*4] / cmp 与 jcc）；精确读取 0x720833 / 0x7208c1 / 0x7208cc / 0x7208e1 / 0x7208ec 的 hex 和反汇编；对 0x720700..0x720900 统计 8b5f18 (mov ebx,[edi+0x18] 实际编码可能不同以实测为准)、8b4700/8b4f18 类 [edi+0x18] 读写的出现次数；用 <=64KB 分块 lite 扫描 .text 统计 8d34?? (lea esi,[ebx*4] 家族) 与 8b5f18 的出现次数作为交叉引用（仅统计不整段 detail）；正控为 0x720833/0x7208c1/0x7208cc/0x7208e1/0x7208ec 的 hex 必须实测匹配，反控为伪造地址 0x720834 的解码不应是 lea esi,[ebx*4]。

必须交付可复算裁决：如 H1/H2/H3 之一加 H4/H5/H6 之一，给出最关键 3-5 条地址+hex 证据，列出已排除解释与仍缺证据。符号或字段名只有在 out/reverse/symbols.json 有明确命中时才可写，否则只写静态地址与字节事实。所有数字先实测再填，禁止预估。

角色：执行员。模型：work/cn:hy4flash-free。请申请约 80 轮，取得可复算结果即交付。
