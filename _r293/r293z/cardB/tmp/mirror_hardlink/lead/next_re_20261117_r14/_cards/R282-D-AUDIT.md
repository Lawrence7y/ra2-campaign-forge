# 卡 R282-D-AUDIT（只读跨家族审计 / audit，轮次配额 50）

## 身份与禁令
你是跨家族只读审计员。只读、只算、不改任何文件（除自己的产物目录 _r282r/）。禁止运行 gamemd.exe。禁止对整段 .text 开 detail=True（OOM 红线）。一次命令输出全部证据，禁止逐条单点命令磨预算。50 轮内一次交付，超时即失败。

## 输入
- 二进制 /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe（ImageBase 0x400000）。
- 指令全表 /home/t628/projects/ra2-campaign-forge/_r281/insn2.tsv，4 列 TSV（地址hex / 字节hex / 助记符 / 操作数），1394186 行，sha256 a1ad61377dd9715ced6b64a34d8e4025bdb6217773d61a4eaeb8bbb3e79d840b。
- 工具库 /home/t628/projects/ra2-campaign-forge/_r279/n_util.py（rd / u32 / u8 / dis / sec_of / SECS）。

## 待审结论（逐条给 CONFIRMED / REFUTED / UNDETERMINED，并给出你自己算出的数字）
P1：函数 0x52ba60 是 "Init Game" 体：首条 mov eax,0x2f30 后 call 0x7ca650（栈探测），随后 push 0x826180 指向字符串 "Init Game\n"。体区间 0x52ba60..0x52c9c3，共 8 个 ret 站点（52bab5 / 52baf9 / 52bb94 / 52c409 / 52c5be / 52c6bb / 52c734 / 52c9c3），其中只有 52c409 的返回值来自 mov eax,1，前三处为 or eax,0xffffffff，后四处为 mov eax,ebp。
P2：0x52c580 不是函数入口，只是 0x52ba60 体内的一条指令（cmp esi,ebx）。因此上一轮"0x530460 的调用方是 0x52c580"表述错误，真实调用点是 0x52c59c，位于 0x52ba60 体内。
P3：0x530460（MIX 装载器）在 Init Game 体内唯一调用点 0x52c59c；其返回值 test al,al → jne 0x52c5d3（成功），失败落到 0x52c5a5 打印 " ...Failed!!!\n"（0x825f70）后走到 0x52c5b2 mov eax,ebp 的收尾并 ret（即 Init Game 返回 ebp 的值，不是 0）。
P4：0x4068e0 与 0x4a4ac0 都是单字节 0xc3（ret）打桩函数，实测首 8 字节分别为 c390909090909090 与 c390909090909090；全镜像 call 0x4068e0 共 1672 处、call 0x4a4ac0 共 33 处。因此本镜像里所有"打印日志"调用都是空操作。
P5：Init Game 的唯一调用者是 0x48cccf（call 0x52ba60），位于函数 0x48ccc0 体内；0x48ccc0 内对返回值判 0 / 判负：cmp eax,ebx + je 0x48cd91（0 值走错误转储），jge 0x48cfc6（非负走正常返回）。
P6：0x48ccc0 被 0x6be041 与 0x6be061 两处 call 调用，两点都在函数 0x6bb99b 体内（该函数到 0x6bec44 结束）；0x6be176 是该函数内部另一函数的入口（有 SEH 序言 push 0x10 / push 0x7cf / push 0x840e0c "D:\ra2mdpost\Startup.CPP"），不是 0x6bb99b 体的续接。
P7：0x884dc0 向量的元素是 MixFileClass* 指针（元素内容 0x28 字节，构造器 0x5b3c20 写 vptr 0x7edf50 = .?AVMixFileClass@@，调用点 0x699ce8），push_back 写入唯一站点 0x699d49；0x884dc0 的两个 vtable 0x7e1a44 = .?AV?$DynamicVectorClass@PAVMixFileClass@@@@、0x7e1a64 = .?AV?$VectorClass@PAVMixFileClass@@@@。
P8：vtable 0x7f1294 的类名是 .?AV?$VectorClass@VWstring@@@@，vtable 0x7f12b4 的类名是 .?AV?$DynamicVectorClass@VWstring@@@@；0x69a3b0 构造器把 0x7f12b4 写到对象 +0x1a4，而析构器 0x69a1f0 又把 +0x1a4 复位成 0x7f1294。因此 +0x1a4 是子对象的"基类视图复位"，上一轮把它当作初值写 0x7f1294 的说法需要订正。
P9：0x699980 分配的 0x1bc 字节对象在偏移 0 处没有 vptr（构造器 0x69a3b0 首部只把 word [ebx] 清零，未见任何 mov dword ptr [ebx],0x7f....），因此它不是多态类。
P10：0x884da8 与 0x884de0 两个向量在关机函数 0x6be176..0x6bec44 体内零引用，且其数组指针字段 0x884db8 / 0x884df0 在关机体内也零引用；两者的 atexit 体（0x40d480 / 0x40d500）各只有一次 call 0x7c8b3d（站点 0x40d49f / 0x40d51f），体中没有计数循环、没有间接虚调用。

## 你需要的判据
- 函数入口：只看 0x?c3（ret）或 0xe9（jmp）之后是否有 0x90 填充，或是否有 SEH 序言 push imm / push imm / push <文件名字符串>。不要用"最小地址"猜。
- 返回值为负：or eax,0xffffffff 或 mov eax,ebp 且 ebp 先前被置 0xffffffff。
- 引用计数口径：按操作数字面量 0x<addr> 精确匹配（不要子串匹配，避免 0x884da 误配 0x884dac）。

## 输出
脚本 /home/t628/projects/ra2-campaign-forge/_r282r/D_audit.py，结果 /home/t628/projects/ra2-campaign-forge/_r282r/D_audit.txt。
必须自带正反控：正控 = 用同一判据验证 0x52ba60 与 0x6be176 的入口形态（前者栈探测 mov eax,0x2f30 + call 0x7ca650，后者 SEH 三连 push）；反控 = 用同一"入口判据"去测 0x52c580 必须判为否，测 0x4068e0 首字节必须为 0xc3。
最后一段只用 <=12 行给 P1..P10 的判定表（编号 / CONFIRMED 或 REFUTED 或 UNDETERMINED / 你算出的关键数字），不要复述任务。
