# R278-A-SINGLETON — 静态单例 0x87f7e8（SidebarClass）的绝对操作数全量普查与相对偏移映射

## 身份与任务

你是 gamemd.exe 静态逆向执行员。只输出实测字节与地址，禁止预估。工作目录 /home/t628/projects/ra2-campaign-forge。工具：python3 + capstone 5 + pefile。反汇编公共库：sys.path.insert(0,'_r279'); from n_util import rd, u32, u8, txt, sec_of, MD。

二进制：ra2bench/gamemd.exe，ImageBase 0x400000，.text = [0x401000, 0x7e038d)，.data 原始数据只覆盖到 VA 0x87e000，之后是运行期 BSS（rd 返回 None 属正常，不要据此判错）。

已有一条全 .text 指令转储，直接 grep，严禁自己重扫全段：
_r281_lead/insn.tsv，4 列制表符分隔：地址(hex 无 0x) / 字节hex / 助记符 / 操作数。共 1392706 行。

## 主会话已取得的上游事实（作为定位锚，不要重复验证）

- 0x87f7e8 是 SidebarClass 的静态单例：0x40d190 mov ecx,0x87f7e8 -> 0x40d195 call 0x5bda40；0x5bda40 内 0x5bda43 call 0x692290；0x692290 内 0x692293 call 0x6cfe20；0x6cfe20 内 0x6cfe2b call 0x6a4e60。四层均 ecx 原样透传（0x5bda41 / 0x692291 / 0x6cfe24 各一条 mov esi,ecx），故 0x6a4e60 的 this = 0x87f7e8。
- 0x6a4e60 在 this+0x1544 起建 4 条 0xf94 步长记录（0x6a4e6c lea esi,[edi+0x1544]、0x6a4e72 mov ebp,4、0x6a4ea5 add esi,0xf94、0x6a4eac jne）。
- 由此记录 0 基址 = 0x880d2c，记录 3 尾 = 0x884b7c = 0x87f7e8+0x5394。
- 0x884b84 为 +0x539c（0x6aab82 mov dword ptr [0x884b84], esi），0x884b8d/0x884b8e/0x884b8f 分别为 +0x53a5/+0x53a6/+0x53a7（构造器 0x6a4eba..0x6a4ec6 写 +0x53a4/+0x53a5/+0x53a6/+0x53a8）。

## 需要你实测并给出的四件事

T1. 用 insn.tsv 全量筛出所有操作数里出现 0x8 开头的 8 位十六进制绝对地址、且该地址落在闭区间 [0x87f7e8, 0x884b7c) 的站点。逐条输出：指令地址、字节、助记符、操作数、绝对地址、相对偏移（绝对地址 − 0x87f7e8）。按相对偏移升序分组。给出总站点数。这是本轮核心表，务必完整，不要截断。若超过 200 条，先按相对偏移聚合给出 偏移 -> 站点数 的完整清单，再按站点数从多到少列出前 60 条明细。

T2. 对 T1 得到的相对偏移集合做特征判定：
  (a) 哪些偏移落在记录区内（偏移 − 0x1544 后对 0xf94 取模，余数记为记录内位移），逐条给出记录内位移；
  (b) 哪些偏移落在 4 条记录合计区间 [0x1544, 0x5394) 之外（即对象级字段）；
  (c) 是否出现形如「连续 4 个 dword 相邻」的偏移簇（例如 0x1564/0x1568/0x156c/0x1570）——若有，列出该簇，并说明它落在记录内哪个位移上。

T3. 正反控各一条：
  正控：确认 0x87f7e8 本身在 .text 出现的站点总数，并给出助记符分布（例如 mov ecx 若干、push 若干、其它若干），逐个统计数字必须来自 insn.tsv 实测。
  反控：确认 0x881ce0、0x883c08、0x884c00、0x87f7e4、0x87f7ec 这五个地址在 .text 的站点数（预期全为 0，若不为 0 请列出站点，并说明它是否属于另一对象）。

T4. 在 T1 的偏移集合里，标出三个已知字段的实测站点：+0x5388、+0x539c、+0x53a5 各自是否有站点、站点地址是什么；若 T1 结果里没有某字段，明确写「无站点」，不要用相邻字段替代。

## 纪律

- 每条结论必须给地址（0x 前缀）+ 字节序列。禁止只说函数名。
- 一次命令输出全部证据，禁止拆成多次单点命令试探。
- 禁止对整段 .text 开 detail=True 一次性 disasm；需要 detail 只对命中地址小窗口开。
- 不要触碰门禁脚本，不要读 harness / server.py / re_guardian.py / re-tool 源码。
- 卡面与报告中不要使用反引号字符。

## 交付

脚本写 _r278_lead/cardA.py，输出重定向 _r278_lead/cardA.txt，脚本自带 PASS/FAIL 断言与正反控，末尾打印 PASS 数 / FAIL 数。最后用一句话汇总四问结论。
