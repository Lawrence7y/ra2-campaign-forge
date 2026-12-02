# R282-A · 0x699980 PKT 元素布局与元素类名（vtable 0x7f1294 / 字段 +0x1a4）

## 角色与预算
执行卡。role=exec。轮次预算 80 轮。模型 work/cn:hy4flash-free。全部静态、只读二进制。
硬纪律：一次 Bash 命令输出全部相关证据（检索 + 统计 + 校验同条命令完成），禁止把一个事实拆成多次单点命令。
禁止对整段 .text 开 detail=True 一次性 disasm（OOM 红线）；只用文本指令表加小窗口反汇编（rd + dis(va,n)）。

## 已实测地面真值（主会话已核，直接引用，不要重测）
- 镜像 /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe，ImageBase 0x400000。
- 脚本开头：sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279') 然后 from n_util import *（提供 rd(va,n) / u32(va) / u8(va) / dis(va,n) / sec_of(va) / SECS / _data / txt）。
- 指令全表 /home/t628/projects/ra2-campaign-forge/_r281/insn2.tsv，四列制表符：地址hex / 字节hex / 助记符 / 操作数，1394186 行（这是 R281 重建的连续扫描表，比旧表 _r281_lead/insn.tsv 更准，只用新表）。
- 0x699980 的完整入口字节：81 ec c4 05 00 00（sub esp,0x5c4）；前一条 0x69997a 是 c2 14 00（ret 0x14）+ 5 个 0x90。
- 0x699980 的全镜像唯一调用者 = 0x697ad7（call），该调用在函数 0x697ad0 体内（push ecx/ebx/ebp/esi/edi 后 mov ebp,ecx 再 call）。
- 0x884dc0 是 DynamicVectorClass 实例，元素写入唯一站点 0x699d49 指令 89 3c 81 = mov [ecx+eax*4],edi，基址载入在 0x699d43 的 8b 0d c4 4d 88 00 = mov ecx,[0x884dc0]。
- 已实测：0x699d20 mov eax,[0x884dc0]、0x699d28 mov ecx,0x884dc0。
- 0x697af6 push 0x83ef00 后 call 0x7cbc11（疑似 fopen），0x697b3c push 0x83eed4 后 call 0x4068e0，0x697b41 mov [ebp+0x144],eax。
- 0x697adc call dword ptr [0x7e1530] 取返回值存 [esp+0x10]，0x697ae6 call 0x48dd50，0x697af1 call 0x64de80。

## 本轮要回答的问题（每条都要给地址 + 字节/指令 + 判据）
1. 0x699980 内的元素分配与构造：定位 push <size> 与 call 0x7c9430（malloc 风格）或 call 0x7c8b3d（free）等，给出元素大小立即数（实测 push imm / mov 立即数），并给出元素 +0x1a4 处写入 vtable 的确切指令地址与字节（预期形如 mov dword ptr [reg+0x1a4], 0x7f1294）。
2. vtable 0x7f1294 的类名：按本镜像 RTTI 四段判据解析。判据链：vtable 表 T 前 4 字节 u32(T-4) = COL 地址；COL 结构 +4 = offset 值、+0xc = pTD、+0x10 = pCHD；pTD 指向结构，u32(pTD) = 魔数 0x7f9594，pTD+8 = 类名字符串地址（形如 .?AV@@ 修饰名）。请给出 T-4 的 u32、COL+0xc、pTD、u32(pTD)、类名字符串及其内容，并给出 u32(T) 即 slot0 实现地址，和该表的槽数上界（向下一个 COL 或遇到 0 值终止的判断要写清）。
3. 0x699980 读取文件的哪几个字段：给出体内所有 mov reg,[reg+imm] 的 imm 集合（去重排序），标出哪些落在元素基址上（即偏移 < 元素大小），并给出每条对应的使用场景（比较 / 作下标 / 当指针 / 当长度）。
4. 元素 +0x1a4 的读写全集：全镜像检索该偏移的写者与读者（注意这是 reg+0x1a4 形式的位移，不要只搜字面量 0x1a4），给出站点地址与所在函数，判断它是"只有构造时写一次的表指针"还是"运行期被替换"。
5. 0x699980 的返回语义与失败出口：给出所有 ret 站点、每条 ret 前的 eax 来源（立即数 / 比较结果 / 指针），以及失败时是否 free 已分配元素（检索体内 call 0x7c8b3d 的次数与位置）。

## 输出
脚本 /home/t628/projects/ra2-campaign-forge/_r282/A_pktdesc.py，结果 /home/t628/projects/ra2-campaign-forge/_r282/A_pktdesc.txt。
脚本自带正反控（都要打印实测值再断言）：
- 正控 1：0x699980 的首 6 字节必须等于 81ecc4050000。
- 正控 2：0x884dc0 的元素写入站点在全镜像恰 1 处，且地址必须是 0x699d49。
- 正控 3：u32(0x7f1294-4) 必须是 .data 段内的合法地址，且 u32(该地址+0xc) 指向的 pTD 的 u32 必须等于 0x7f9594。
- 反控：随便挑一个明显不是 vtable 的地址（例如 0x401000 与 0x7f1290），用同一判据跑一遍，必须不通过（打印被判否的理由）。

## 交付格式（最终消息，<=40 行）
每条问题一段：实测地址 + 关键字节 + 结论；推断项必须标"推断"并写依据。不要复述任务描述，不要贴大段反汇编。
