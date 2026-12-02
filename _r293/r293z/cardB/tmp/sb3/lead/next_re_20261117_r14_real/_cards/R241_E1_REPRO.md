R241 执行卡 E1 · hy4 独立复现：MSVC x86 RTTI 发射单元的记录块归属定律

目标（只做取证，不做推断，一次命令输出全部数字）
在 t628 本机 Python3 直接读二进制，禁止启动 gamemd.exe，禁止 capstone detail 全段反汇编。

输入
- PE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- ImageBase 与段表用 pefile 读取；RVA 转文件偏移必须用 PointerToRawData + (VA - VirtualAddress - ImageBase)，越界即 None。
- 可复用现成解析：/home/t628/projects/ra2-campaign-forge/_r237_r17/lib.py（提供 bytes_at/dword/cstr/sec_of），
  以及 /home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py 前半段（提供 COLS/rd32/cstr_at/sec_of）。

已知口径（R240 已钉，作为你的前置门，先用它们验证你的解析没跑偏）
- COL 判据：dword[p]==0 且 p+0xc 指向的 TD 在 .rdata/.data 内且 TD+8 的 C 串以 .?A 开头 且 p+0x10 的 CHD 合法
  （CHD+8 = num in 1..64，CHD+0xc = bca 在段内），合法 COL 总数应为 1214，去重 TD 应为 954。
- 每个 TD 的 primary COL = 该 TD 名下 mdisp==0 的那条 COL。
- 每个类单元 = [BCA 4*num][pad 4 或 8][CHD 0x10][COL 0x18]；pad = chd - (bca + 4*num)，只取 {4,8}。
- 全镜像被 BCA 引用的 BCD 记录地址去重应为 1002。

必须输出的数字（逐项，全部实测）
T0 sha256、文件字节数、段表（.text/.rdata/.data 的 VA/VS/RawSize/PTR）、COL 数、TD 数、BCD 去重数。
T1 记录块物理归属：对每个类 X，取其 BCA 地址之前紧邻的极大 0x18 连续合法 BCD 记录串长度 Lb(X)，
   以及其 primary COL 之后（primary+0x18 起）紧邻的极大连续合法 BCD 记录串长度 La(X)。
   输出：Lb 直方图、La 直方图、Lb>0 的类数、La>0 的类数、sum(Lb)+sum(La) 与 1002 的关系，以及块之间是否重叠（重叠计数）。
T2 块内容匹配：对每个 Lb(X)>0 的类，检查该块内每条记录的 pTD 是否等于 X 的某个 BCA 槽值的 pTD，
   输出 匹配数/总数、不匹配样例（最多 6 条，给名字）。
T3 自记录唯一性：对每个类 X，判断 X 自己的 pTD 对应的那条记录（pTD == X 的 TD 且 mdisp==0 且 pdisp==0xffffffff）
   是否恰在 X 自己的块内（Lb 或 La），输出 命中数/954 与未命中类名最多 6 个。
T4 复算 R240 的 walk 直方图（口径：q=bca-0x18 向下，当 q 落在 S(TD)={本类全部 COL 地址} ∪ {本类 BCA 各槽值的 dword 值} 内就继续，步长 0x18），
   应复现 {0:236,1:401,2:214,3:25,4:66,5:6,6:1,7:1,11:1,13:2,14:1}，逐档报数并给出汇总相等与否。
T5 正反控（必须做）：
   X1 把 Lb 的判据改成「不校验合法性，只按 0x18 网格取 num 条」→ 命中类的数量必须显著不同，报两个数；
   X2 把块归属反向（取 BCA 之后而不是之前）→ 命中类数必须显著不同，报数。

硬性要求
- 全部检查写进一个脚本，一次运行输出全部 T0..T5；脚本落盘路径 /home/t628/projects/ra2-campaign-forge/_r241_r17/e1/e1_repro.py，
  输出同时 tee 到 _r241_r17/e1/e1_out.txt。
- 禁止对整段 .text 开 capstone detail=True 一次性 disasm；本卡不需要反汇编。
- 脚本必须带正向与反向自测（每项检查打印 PASS/FAIL 并给出实测数字），最后打印 FAILS=n/m。
- 禁止预估：任何数字先跑出来再写。取不到就写 未取得 并给出原因，不要编。
- 只读 gamemd.exe 与上述现成脚本，不修改仓库任何既有文件；只允许在 _r241_r17/e1/ 下新建文件。
- 完成后在回复里贴出 T0..T5 的关键数字摘要（不超过 25 行），并明确哪些项 PASS、哪些项 未取得。
