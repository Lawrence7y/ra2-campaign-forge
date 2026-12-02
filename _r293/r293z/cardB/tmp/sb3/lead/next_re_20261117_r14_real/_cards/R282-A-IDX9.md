# 卡 R282-A-IDX9（执行类 / exec，申请 80 轮）

## 本轮唯一要回答的代码问题
T1 分发表 0x52eb58 的 idx9 项值 0x52df05（入口 esi=8）这一 case 体，业务语义究竟是什么？
待验证的候选解释只有一个主命题（P）：
「0x52df05 是"新战役/单人战役开局"路径：它先把全局对象 0x8a38e0 复位，再确认战役列表 0xa83cf8 非空（空则现场枚举 BATTLEMD*.INI 填充），非空后显示装载等待态并忙等至就绪，最后把结果写回 [0xa8b230]+0x34cc。」
任何一条子句不成立就写 REFUTED 并给出反例地址。允许在结论节写 UNRESOLVED，但必须写明"已排除哪几种解释"。

## 硬约束
- 禁止对整段 .text 开 md.detail=True 一次性 disasm（会 OOM）。优先复用四列 TSV：
  /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
  （无表头，列序：十六进制地址 TAB 十六进制字节 TAB 助记符 TAB 操作数字符串，1392706 行）。
- 需要 opcode 字节或读静态数据时，用 /home/t628/projects/ra2-campaign-forge/_r279/n_util.py 的 rd / u32 / sec_of（只读 4 到 16 字节）。RTTI 类名解析可参考 /home/t628/projects/ra2-campaign-forge/_r280_rtti.py 里的 nm() 写法（TypeDescriptor 魔数 0x7f9594）。
- 所有命令带 timeout 120。产物只写 /home/t628/projects/ra2-campaign-forge/_r282a/ 目录（不存在则 mkdir -p）。
- 脚本名 a_idx9.py，输出 a_idx9.txt，末尾打印 PASS=n FAIL=m。必须带正控与反控自测。

## 必须交付的实测项
A1. 给出 case 体 0x52df05 到 0x52e0be（含共享尾巴 0x52e092 到 0x52e0be）的完整反汇编清单（地址 / 助记符 / 操作数），并按基本块标注。明确指出该 case 有几个出口（jmp 0x52e092、je 0x52e036、jmp 0x52e446 之类），每个出口的前置条件。
A2. 全局对象 0x8a38e0：实测 rd(0x8a38e0, 0x48) 的静态字节；列出全程文件里以它为立即数出现的指令（本卡不要求统计寄存器间接使用），并给出构造器 0x4c60f0 与复位函数 0x4c6140 的完整体（各自从入口到 ret），逐字段说明 0x4c6140 到底把对象哪些偏移写成什么值。回答：0x4c6140 在全文件里被调用几次、分别在哪。
A3. 战役列表 0xa83cf8：静态读出 0xa83cf8..0xa83d10 每个 dword。给出写入 [0xa83cf8] 立即数 vtable 的那条指令地址与立即数值。用 RTTI 解析该 vtable 的 CompleteObjectLocator 指向的类名（vtable-4 取 COL，COL+0xc 取 TypeDescriptor，Descriptor+8 起读名字），把类名原样贴出。
A4. 0xa83d08 与 0xa83cfc：全文件枚举所有写入指令（必须用"目标操作数"判据，即逗号左边含该地址或含该地址的基址寄存器写法），按 mov 立即数 / mov 寄存器 / 其它 分组，给出每条的地址。并说明：idx9 里 0x52df13 读 [0xa83d08]、0x52df2a 再读一次，两次读之间调用了 0x52cb90，那么 0x52cb90 是否可能写 [0xa83d08]？给出 0x52cb90 的完整体（入口到 ret），并指出它是否通过间接写（例如写 [0xa83cfc] 数组、写 [0xa83d08]）改变计数。
A5. 0x52cb90 的 API 锚点：实测它调用 0x7e1208（IAT 槽，请自行用 pefile 解析该槽对应的 DLL 名与函数名）时的三个 push 参数，并把 0x8261a8 处的 C 字符串原样贴出。回答：这个模式是否与"按通配枚举磁盘上的战役文件"一致。
A6. 0x8a38e0 与 0x52cb90 之间是否共享数据？即 0x52cb90 的返回值 / 出参（esp+0x14 / esp+0x18 之类）与 0xa83cf8 列表之间的关系。若静态看不出，写"静态不可判"。
A7. 后续动作链逐段定性，每段给出首末地址与关键立即数：
   (a) 0x52df39 call 0x72d9a0 与 0x52e089 call 0x72daa0 —— 分别读哪些全局、返回什么寄存器，是否为配对的显示/恢复（给出两函数前 12 条指令）；
   (b) 0x52df3e mov ecx,0xa8f300 后连续调用 0x405be0 / 0x405d40 / 0x406130 —— 给出三函数各自前 10 条指令，并说明 0x406130 的返回值用在什么条件分支；
   (c) 0x52df48 mov edx,0x52ec00 / mov ecx,0x94 / push ebx / call 0x622650 —— 实测 0x52ec00 处 16 字节，判断它是代码还是表；给出 0x622650 前 20 条指令并说明它的 ecx / edx 分别被当作什么；
   (d) 0x52df7c call dword ptr [0x7e1470] —— 用 pefile 解析该 IAT 槽的 DLL 与函数名，指出三个 push 参数分别是什么；
   (e) 0x52e036 起的忙等循环：给出回边条件与 0xbb8 这个立即数的用法，说明超时语义；
   (f) 0x52e092 起的收尾：把 [0xa8b230]+0x34cc 写成什么，随后 0x52e0a3 的比较与 0x52e0af 的置位含义。
A8. 结论节：逐条判定主命题 P 的四个子句（复位 0x8a38e0 / 确认战役列表非空 / 装载等待忙等 / 写回 [0xa8b230]+0x34cc），每条给 CONFIRMED 或 REFUTED 或 UNRESOLVED 并附地址证据。最后给出"已排除的解释"清单（例如它不是录像回放、不是多人开局、不是 CD 检查等，凡能排除的都写明依据）。

## 输出格式
按 A1..A8 分节，每节先数字结论后明细。末尾汇总 PASS/FAIL。所有数字必须来自实测，禁止估计。

## 禁止事项
- 不得修改 lead/ 下任何台账、看板、LEAD_LOCK、R14_COMMON、GOAL 文件；只写 _r282a/。
- 不得运行 gamemd.exe，不做动态取证，不连接任何网络节点。
- 不得追查 harness / re-tool / server.py / re_guardian.py 源码。
- 卡面与产物中不要使用反引号字符。
