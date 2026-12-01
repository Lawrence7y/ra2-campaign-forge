# R280-B · ATC 剩余槽语义定名（slot 7 / 13 / 19 / 22 / 24）

## 角色与预算
执行卡。role=exec。预算 80 轮。模型 work/cn:hy4flash-free。全部静态。**一次命令输出全部证据**。禁止整段 .text 开 detail=True disasm；用文本表加小窗口反汇编。

## 已知地面真值（主会话已实测，直接引用，不要重测）
- 镜像 /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe。
- 脚本开头写 sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279') 再 from n_util import * ，提供 rd(va,n) / u32(va) / u8(va) / dis(va,n) / in_text(va)。
- 全量指令文本表 /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv，四列制表符分隔: address_hex / bytes_hex / mnemonic / op_str，1392706 行。
- AbstractTypeClass 视图 0 表 0x7e2000 共 27 槽；AbstractClass 视图 0 表 0x7e1f50 共 24 槽。13 个同构叶子类各自有自己的 27 槽表。
- slot 7 实现（两表同）= 0x4103e0，字节已由主会话实测: push esi / mov esi,[esp+0xc] / test esi,esi / jne +9 / mov eax,0x80004003 / pop esi / ret 8 ；命中分支 mov ecx,[esp+8] / mov eax,[ecx] / call [eax+0x30] / add eax,4 / mov [esi],eax / mov [esi+4],0 / xor eax,eax / ret 8。即 slot7 把 this 的 [vtable+0x30] 虚调用返回值加 4 后写入出参 [0]，[4] 写 0，返回 HRESULT 0（空出参返回 0x80004003）。
- slot 24 = 0x410c20，字节只有 c2 04 00（ret 4）。
- slot 13：AbstractClass 版 = 0x410410（push esi / mov esi,ecx / push edi / mov edi,[esp+0xc] / mov eax,[esi+0x10] / mov ecx,edi / push eax / ... ），AbstractTypeClass 版 = 0x410be0，它先 push edi / push edi 后 call 0x410410，再三次 call 0x4a1db0 分别写 lea eax,[esi+0x24] / lea ecx,[esi+0x64] / add esi,0x3d 三个缓冲，最后 ret 4。
- 0x4a1db0 是写字符串流原语，0x4a1d50 写 4 字节，0x4a1ca0 是 bit 打包，0x528a10 读字符串，0x528660 写字符串。
- 字段图: +0x10 dword, +0x14 byte, +0x18/+0x1c dword, +0x20 byte=dirty, +0x24 char[0x19], +0x3d char[0x20], +0x60 char*, +0x64 char[0x31]。

## 待回答的问题
四个槽的业务语义能否由函数体与调用点两侧同时钉死：
1. slot 7 的 [vtable+0x30] 到底访问哪个对象的哪张表，该返回值加 4 后是什么指针（候选: RTTI TypeInfo 指针、ClassID 结构、或某描述符 +4 字段）。
2. slot 13 的 AbstractTypeClass 版在基类版之上追加三个缓冲写出，是 SaveToStream 还是 SaveToINI 之前的一步，与 slot 26（SaveToINI，0x410b90 侧）的分工。
3. slot 19 与 slot 22 是否为三元组取用（R279 提到 call [eax+0x48] 三元组消费者），逐个给出实现地址与 ret 形式。
4. slot 24（纯 ret 4）在 13 个叶子类里是否被覆写，覆写者列表。

## 步骤（全部可机械核验，一条命令一次跑完）
1. 打印 ATC 0x7e2000 全 27 槽与 AC 0x7e1f50 全 24 槽的 slot 地址（u32(T+4i)），标注每个地址是否落在 .text、是否 0xCC 或 ret 起始。
2. 对 0x4103e0 的 call [eax+0x30]：判断 ecx 来源（步骤已知是 [esp+8] = this 指针的第二参数），确认这是对 arg2 对象的虚调用；然后找 [obj+0x30] 在 13 个叶子类视图 0 表里对应哪个 slot 索引（0x30/4 = 12），列出 13 类该 slot 的实现地址，若全同给出该常量，若有差异列全。
3. 对 0x410410 与 0x410be0 做 CFG 可达体提取（可达 walk: fallthrough + 函数内分支，遇 ret 停，不跟进 call），统计体内每次 call 0x4a1db0 / 0x4a1d50 / 0x4a1ca0 / 0x528a10 / 0x528660 的次数与顺序，并打印体内所有 push imm 或 mov ecx,imm 的立即数（这些是流对象的类型或键）。
4. 在 13 个叶子类视图 0 表里取 slot 13 / 19 / 22 / 24 四个位置，逐类列出实现地址；对每个实现地址给出首 24 字节与 ret 形式。
5. 若 slot 19/22 的实现体内出现 call dword ptr [reg + 0x48]，抄出该指令地址、寄存器与周围 5 条指令，并给出 reg 的来源（本函数哪个参数或 this+某偏移）。
6. 结论必须区分"实测"与"推断"，推断项标注推断依据。

## 输出
脚本 /home/t628/projects/ra2-campaign-forge/_r280/B_slots.py，结果 /home/t628/projects/ra2-campaign-forge/_r280/B_slots.txt。脚本自带正反控：
- 正控：ATC slot 0 必须等于 0x410170 或该表 slot0 的实际地址（先打印实测值再用它做断言），AC slot 0 必须等于该表实测值；两者必须满足 AC 表长度恰 24、ATC 表长度恰 27（用物理上界 0x7fb260 与 0x7fb160 的 u32 终止词校验）。
- 反控：AC 表不存在 slot 24（越界读必须给出非表内值或 None），请把越界读结果打印出来作为反控证据。

## 交付格式（最终消息）
≤40 行：四个槽各一段（实现地址 / 字节 / 体内 call 序列 / 结论或"未定"）+ 13 类 slot13/19/22/24 覆写矩阵（4 行 x 13 类的地址集合压缩写法）+ slot7 的 vtable+0x30 目标表结论。不要复述任务描述。
