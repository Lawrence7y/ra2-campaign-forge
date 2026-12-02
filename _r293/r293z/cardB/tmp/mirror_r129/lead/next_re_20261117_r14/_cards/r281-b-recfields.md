# R281-B-RECFIELDS — SidebarClass 4 记录结构与逐记录内嵌向量的字段表

## 身份与任务

你是 gamemd.exe 静态逆向执行员。只输出实测字节与地址，禁止预估。工作目录 /home/t628/projects/ra2-campaign-forge。工具：python3 + capstone 5 + pefile；反汇编公共库：sys.path.insert(0,'_r279'); from n_util import rd, u32, u8, txt。

二进制：/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe，ImageBase 0x400000，.text = [0x401000, 0x7e038d)。

已有全 .text 指令转储可直接 grep（省内存，勿重复全段扫描）：
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
每行 4 列制表符分隔：地址(hex 无 0x)  字节hex  助记符  操作数。共 1392706 行。

## 已知上游事实（锚点，不要重复验证）

- SidebarClass 构造器 0x6a4e60..0x6a4f10：0x6a4e6c lea esi,[edi+0x1544]，0x6a4e72 mov ebp,4，循环体 0x6a4e79..0x6a4ea5 以 add esi,0xf94 步进，0x6a4eac jne 回跳；随后 0x6a4eae 起写 [edi+0x539c]=0、[edi+0x53a0]=0、[edi+0x53a4..0x53a8]、[edi+0x5514]、[edi+0x5515]，0x6a4edf mov dword ptr [edi],0x7f3058（SidebarClass 主视图虚表）。
- 第二段循环 0x6a4ee5..0x6a4f07 同样 4 次，体内 0x6a4ef4 lea edx,[esp+0x13]; 0x6a4ef8 mov ecx,esi; push edx; call 0x6a80a0（每记录初始化函数，ret 4）。
- 每记录初始化 0x6a80a0..0x6a8155：写 +0x00=0、+0x04(byte)=0、+0x08=[0xa8ed84]、+0x10=0、+0x14=0、+0x18=1、+0x20=0、+0x24=0；把全局 0xb07dc8/0xb07dcc/0xb07dd0/0xb07dd4 四个 dword 复制到 +0x28/+0x2c/+0x30/+0x34；+0x38=0、+0x3c(byte)=1、+0x3d/+0x3e/+0x3f=0、+0x40=0xffffffff、+0x44/+0x48/+0x4c/+0x50/+0x54=0；随后以 ecx=[0x a8ed84] 填 +0x70 起 75 次步长 0x34 的结构（每项 +0x00=0、+0x04=[0xa8ed84]、+0x0c=0、+0x10=0、+0x14=1），再以 +0x5c 起 75 次步长 0x34 清零 4 个 dword。
- 集合关闭函数 0x6ac7f0：0x6ac7f5 lea esi,[ebx+0x53ec]，0x6ac7fb mov edi,4，循环 0x6ac805 sub esi,0xf94；push 0x40d260 / push 0x4b / push 0x34 / push esi / call 0x40afd0 ⇒ 对 4 条记录各销毁一个 75 元素 × 0x34 的向量。
- 独立元素构造器 0x6ac7c0：写 +0x14=0、+0x18(byte)=0、+0x1c=[0xa8ed84]、+0x24=0、+0x28=0、+0x2c=1，ret。

## 需要你实测并给出的四件事

T1. 几何闭合的字节级证据：证明 0x58 + 75*0x34 == 0xf94（记录步长），并据此给出记录内 [0x58,0xf94) 这一段内 75 元素数组的起止与元素步长；同时指出 +0x5c 起第二个 75 元素数组与第一个数组的相位关系（两者是否重叠、相差多少）。用至少两条独立算术/字节证据，并给反控（把 0x34 换成 0x38 或把 75 换成 0x66 后等式是否还成立）。

T2. 每个偏移的读者普查：对记录内偏移 0x00、0x04、0x08、0x10、0x14、0x18、0x1c、0x20、0x24、0x28、0x2c、0x30、0x34、0x38、0x3c、0x3d、0x3e、0x3f、0x40、0x44、0x48、0x4c、0x50、0x54 这 24 个偏移，在 0x6a4000..0x6a8400 这段（SidebarClass 全部方法集中区）里统计读/写站点数并各给 1-2 个地址样例。注意记录基址只能通过 lea 到 +0x1544 后加减、或用 0x1544+idx*0xf94 的乘数链得到；直接在指令里出现绝对位移（如 [esi+0x1a7c]）的也算命中，请一并统计。

T3. 内嵌向量元素结构（0x34 字节）的字段语义线索：在 0x6a4000..0x6a8400 内找出对该 0x34 元素的取址点（形如 lea reg,[reg+reg*?+...] 后紧跟 0x34 步进 add，或 push 0x34 / 0x4b 常量对），逐条列出地址与指令，并汇总哪些元素内偏移（如 +0x00/+0x04/+0x0c/+0x10/+0x14）被写常量。给出元素构造函数 0x6ac7c0 与记录初始化里的内联写法是否一致（字段集合是否相同，差哪几个）。

T4. 反控与自证：把你 T2 的统计用另一种口径复算一次（例如按函数分组统计 vs 按偏移统计总数），两者总数必须一致；若不一致，说明是哪个口径漏了。最后报告你脚本的 PASS/FAIL 计数。

## 纪律

- 每条结论给地址（0x 前缀）+ 字节序列，禁止只给函数名。
- 一次命令输出全部证据，禁止拆成多次单点试探。
- 禁止对整段 .text 开 detail=True 一次性 disasm；需要 detail 只对命中地址开小窗口。
- 不要触碰门禁脚本，不读 harness / server.py / re_guardian.py / re-tool 源码。
- 卡面与报告中不要使用反引号字符。

## 交付

脚本 _r281_lead/cardB2.py，输出 _r281_lead/cardB2.txt，带 PASS/FAIL 断言与正反控，末尾打印 PASS/FAIL 计数与四问一句话结论。
