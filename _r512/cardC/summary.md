# S512-R512-C 独立复核总结

## 范围与方法

本复核只在 t628 本机做静态取证。EXE 为 /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe，大小 4825360 字节，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase 0x00400000，.text 为 0x00401000 到 0x007E1000。forensic.py 只运行一次；detail 反汇编只用于显式短窗口，全 .text 仅用 64KB 分块 disasm_lite。未启动 gamemd.exe，未注入，未修改 EXE 或任何判据。

需要说明的脚本缺陷：首次运行的 forensic.py 对三处派生统计实现有偏差，原始字节与指令证据完整落盘在 raw_results.json，但 evidence.json 中的派生字段已按落盘指令重算修正。偏差一，0xB077B4 等三全局的读写方向被错误归为 read；按指令操作数和字节重算后，五个 mov 写被识别为 write。偏差二，stride 指令检测要求单条 lea 同时出现 scale 3 与 disp 8，而真实布局是 lea reg,[reg+reg*2] 后接 lea [reg+reg*8+8]，脚本因此输出 0；已从落盘指令重新识别。偏差三，二层入站按每个一层站点重复累加得到 54；按 B 卡的按调用函数去重口径重算为 22。所有重算只用 raw_results.json，未重跑取证，也未改判据。

## 工作项 1：0x69e580 主函数与 stride

detail 反汇编 0x69E580 到 0x69E735，窗口内 139 条指令。11 个给定目标地址全部命中真实指令，且与 raw_results.json 中逐地址记录一致：

0x69E5A9 mov eax, dword ptr [0xb077bc]，字节 a1bc77b000
0x69E5B5 mov eax, dword ptr [0xb077b4]，字节 a1b477b000
0x69E5EE mov eax, dword ptr [0xb077b4]，字节 a1b477b000
0x69E607 mov dword ptr [0xb077b8], eax，字节 a3b877b000
0x69E614 mov dword ptr [0xb077b4], eax，字节 a3b477b000
0x69E61E cmp dword ptr [0xb077b8], ebx，字节 391db877b000
0x69E6A6 mov dword ptr [0xb077b4], eax，字节 a3b477b000
0x69E6AB mov dword ptr [0xb077b8], ebx，字节 891db877b000
0x69E6C2 mov eax, dword ptr [0xb077b4]，字节 a1b477b000
0x69E6CC mov dword ptr [0xb077bc], ecx，字节 890dbc77b000
0x69E706 mov dword ptr [0xb077bc], ebp，字节 892dbc77b000

窗口内真实 ret 共 4 条，地址 0x69E598、0x69E5A8、0x69E5BF、0x69E701。A 卡所称 5 ret 不成立；A 卡 raw_results.json 自身也记录 ret_count_in_r511_body 为 4。

三全局在 0x69E580 到 0x69E735 函数体内的精确读写为：0xB077B4 读 5、写 0；0xB077B8 读 3、写 0；0xB077BC 读 3、写 0。逐地址为 0xB077B4 的 0x69E5B5、0x69E5EE、0x69E614、0x69E6A6、0x69E6C2，0xB077B8 的 0x69E607、0x69E61E、0x69E6AB，0xB077BC 的 0x69E5A9、0x69E6CC、0x69E706。按 moffs A1 表示装载、A3 表示存储、普通 modrm 由目的操作数判读，mov dword ptr [global],reg 与 cmp dword ptr [global],reg 的方向已逐条核对。三个全局触及次数 5/3/3 成立；A 卡只写数字 5/3/3 而未说明读写方向，本复核确认计数成立，但方向必须按 evidence.json 与 raw_results.json 的逐条指令判读。

四个后续函数与 0x69E7E0 基线共享同一索引布局。真实模式是两条 lea 组合：lea ecx,[ecx+ecx*2] 完成乘 3，随后 lea eax,[eax+ecx*8+8] 或 lea ecx,[eax+ecx*8+8] 完成 24 字节 stride 与 +8 偏移。实测乘 3 加 8 组合第二段指令位于 0x69E7B9、0x69E7F8、0x69E87B、0x69E8E8、0x69E918；0x69E7E0 窗口内复用 0x69E7F8。对应乘 3 第一段位于 0x69E7B6、0x69E7F5、0x69E878、0x69E8E5、0x69E915。四个后续函数共享同一 24 字节 stride 加 8 偏移布局成立。

## 工作项 2：E8 rel32 入站

对 .text 原始字节做单遍 E8 rel32 扫描，结果如下：

0x69E580：5 处，站点 0x69E7A0、0x69E7E0、0x69E861、0x69E8D0、0x69E900。
0x69E7A0：0 处。
0x69E7E0：54 处。
0x69E861：0 处。
0x69E8D0：0 处。
0x69E900：1 处，站点 0x4AF126。
0x4F4480：26 处。
0x6D3D10：3 处，站点 0x4F44DF、0x4F44F4、0x4F4515。

错锚加 1、加 2 对上述八个目标全部为 0，deadbeef 的 E8 入站为 0。A 卡关于四个后续函数 E8 入站全部为 0 的陈述只对 0x69E7A0、0x69E861、0x69E8D0 成立；0x69E900 有 1 处直接 E8 入站，0x69E7E0 作为基线有 54 处。A 卡因自测缺陷把外部调用链结论整体剔除是合理的，但不能据此说所有后续函数都无直接入站。

0x4F4480 一层入站 26 处，按调用函数去重后的二层入站为 22 处，分布在 13 个调用函数下。B 卡的 26 与 22 成立。forensic.py 原始按站点重复累加得到 54，evidence.json 已按 B 卡口径重算为 22。

## 工作项 3：0x6d3d10 门控与消费链

detail 反汇编确认门控链逐条为：

0x6D3F6C，字节 8a84240c010000，mov al, byte ptr [esp + 0x10c]
0x6D3F73，字节 84c0，test al, al
0x6D3F75，字节 8b842410010000，mov eax, dword ptr [esp + 0x110]
0x6D3F7C，字节 0f84fc000000，je 0x6d407e
0x6D3F82，字节 85c0，test eax, eax
0x6D3F84，字节 7409，je 0x6d3f8f
0x6D3F86，字节 83f803，cmp eax, 3
0x6D3F89，字节 0f85ef000000，jne 0x6d407e

因此 0x6D3F7C 的 flags 来自 0x6D3F73 的 test al,al，al 由 0x6D3F6C 从 esp+0x10c 装载。B 卡门控来源成立。需要注意 0x6D3F6C 的真实字节是 8a84240c010000，先前 B 卡摘要文本中的 8a442410 是不带 SIB 与四字节位移的简写或转写错误；本复核以实测字节为准。je 本身是 0f84fc000000，不是 7400；这也解释了 forensic.py 中两条预置字节期望未命中，属于期望常量错误，不是链不成立。

交换段 0x6D4047 到 0x6D4055 实测为 mov eax,[esp+0x110]、test eax,eax、je 0x6D4057、cmp eax,3、jne 0x6D407E，确认另一分支由 esp+0x110 控制。

消费链逐条为：

0x6D4556，字节 8b0d14738800，mov ecx, dword ptr [0x887314]
0x6D455C，字节 8b11，mov edx, dword ptr [ecx]
0x6D455E，字节 ff5260，call dword ptr [edx + 0x60]
0x6D4561，字节 8b442420，mov eax, dword ptr [esp + 0x20]
0x6D4565，字节 8b9c2408010000，mov ebx, dword ptr [esp + 0x108]
0x6D456C，字节 a314738800，mov dword ptr [0x887314], eax

0x6D4556 先取得 0x887314 指向对象，0x6D455C 取虚表或函数指针，0x6D455E 间接调用，构成真实消费。B 卡消费链成立，且字节序列实测与 B 卡一致。

错锚加 1、加 2 对 0x6D3F6C、0x6D3F73、0x6D4556、0x6D455E 的期望字节命中均为 0；.text 中 deadbeef 四字节出现次数为 0。全 .text 64KB 分块 disasm_lite 扫到指向 0x887314 的引用 255 个去重地址，不能替代 B 卡的 300 次全量计数，但足以作为非零正控。

## 正反控自测

正控全部非零：11 个目标块、4 条 main ret、10 条按布局识别的 stride 相关 lea、E8 入站合计 89、4 条关键消费字节精确匹配、255 个 0x887314 lite 命中、22 条去重二层入站、3 条 0x6D3D10 入站。

负控全部为 0：八个 E8 目标的错锚加 1 加 2 合计 0，deadbeef E8 入站 0，关键消费字节错锚合计 0，.text 中 deadbeef 字节 0。

## 逐条判定

A 卡成立项：11 个目标块地址与指令成立；三全局触及次数 5/3/3 成立；四个后续函数与 0x69E7E0 共享 24 字节 stride 与 +8 偏移布局成立；0x69E7A0、0x69E861、0x69E8D0 的直接 E8 入站为 0 成立；A 卡自测存在缺陷、其整体调用链结论应剔除的程序性判断成立。

A 卡剔除项或修正项：5 ret 不成立，实测为 4；四个后续函数 E8 入站全部为 0 不成立，0x69E900 有 1 处；A 卡把三全局写操作误归类的方向性描述不成立，必须以逐条指令为准；A 卡单一 lea 同时要求 scale 3 与 disp 8 的 stride 判据不成立，真实布局是组合 lea；因自测缺陷，不得以 A 卡原始调用链结论作为最终结论。

B 卡成立项：0x6D3F7C 的 flags 来自 0x6D3F73 test al,al，al 来自 0x6D3F6C mov al,[esp+0x10c]，成立；0x6D4556 到 0x6D455E 是真实消费，成立；0x4F4480 一层入站 26，成立；二层 22 在按调用函数去重口径下成立；0x6D3D10 一层入站 3 成立。

B 卡修正项：0x6D3F6C 的字节应为 8a84240c010000，0x6D3F7C 的字节应为 0f84fc000000；摘要中若写为 8a442410 或 7400 属于转写错误，不影响指令级结论。
