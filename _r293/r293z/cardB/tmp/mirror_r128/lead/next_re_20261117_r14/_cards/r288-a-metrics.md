# R288-A-METRICS — 侧栏 18 个度量全局的读写普查与 0x6a5130 函数定界

## 身份与任务

你是 gamemd.exe 静态逆向执行员。只输出实测字节与地址，禁止预估。工作目录 /home/t628/projects/ra2-campaign-forge。工具：python3 + pefile + capstone 5。反汇编公共库：sys.path.insert(0,'_r279'); from n_util import rd, u32, u8, txt, in_text, MD。

二进制：ra2bench/gamemd.exe，ImageBase 0x400000，.text = [0x401000, 0x7e038d)。.data 原始数据只到 VA 0x87e000；0x87e000 之后是运行期 BSS（rd 返回 None 属正常，不要据此判错）。

已有一条全 .text 指令转储，直接读它，严禁自己重扫全段：
_r281_lead/insn.tsv，4 列制表符分隔：地址(hex 无 0x) / 字节hex / 助记符 / 操作数。共 1392706 行。注意第 3 列是字节、第 3 列之后是助记符：切分后 p[0]=地址 p[1]=字节 p[2]=助记符 p[3]=操作数。

## 主会话已取得的上游锚点（作为定位锚，不要重复验证）

- 0x6a5090 是一条以 [0xa8b230]+0x34b8 标志选两支的度量计算函数，0x6a509d jne 0x6a50dc 为分支，末 0x6a50db c3 是支内 ret，函数整体到 0x6a5127 c3。
- 0x6a5130 取入口字节参数（0x6a5130 mov al, byte ptr [esp+4]），末 ret 4 出现在 0x6a52bb / 0x6a52e3 / 0x6a5305。
- 0x6a5243 mov dword ptr [0xb0b504], eax，其中 eax 由 0x6a5239 lea eax,[edx+edx*4] + 0x6a523c lea eax,[eax+eax*4] + 0x6a523f shl eax,1 得 50·edx。
- 0x6a5293 mov dword ptr [0xb0b4f4], ecx，ecx 来自 0x6a5284 lea ecx,[ebx+0x16]。
- 0x6a5287 mov dword ptr [0xb0b514], 0x32。

## 需要你实测并给出的四件事

T1. 对下面 18 个全局逐个做全 .text 读写普查，每个全局输出：写站点数 / 读站点数 / 其它站点数（如 push、lea、cmp 内存操作数），以及每一类的前 8 条明细（指令地址、字节、助记符、操作数）。判定口径写清：目标操作数是内存且操作数是这 18 个地址之一 ⇒ 写（mov/and/or/add/sub/imul/xor/shl/shr/inc/dec 均算）；出现在源操作数或 cmp 第二操作数 ⇒ 读；出现在 push/lea/mov reg,imm 形态 ⇒ 其它。18 个地址：
0xb0b4dc 0xb0b4e0 0xb0b4e4 0xb0b4e8 0xb0b4ec 0xb0b4f0 0xb0b4f4 0xb0b4f8 0xb0b4fc 0xb0b500 0xb0b504 0xb0b508 0xb0b50c 0xb0b510 0xb0b514 0x886f90 0x886f94 0x886f9c

T2. 定界 0x6a5130 的函数体：给出入口地址、所有 ret 的地址与 ret 的字节、函数尾地址、其后补位 nop 区间、下一个函数入口地址。要求用指令转储逐条给出判据（不允许只给结论）。同时给出 0x6a5090 的入口/所有 ret/尾地址/下一个函数入口。

T3. 在 0x6a5130 的完整函数体内，按地址顺序列出所有对这 18 个全局的写站点（地址、字节、助记符、操作数），并给出每个写站点的「右值来源」表达式（例如 ebx+0x16、50·edx）。要求至少覆盖 0x6a5243 / 0x6a524e / 0x6a5258 / 0x6a5269 / 0x6a5275 / 0x6a527a / 0x6a5287 / 0x6a5293 / 0x6a52a6 / 0x6a52ac / 0x6a52b2 / 0x6a52cd / 0x6a52d3 / 0x6a52d9 / 0x6a52f0 / 0x6a52f6 / 0x6a52fb 这些站点，若某个地址不是写站点请明确指出。

T4. 正反控各一组：
正控：确认 0x6a5130 在 .text 的 call/jmp 目标站点数与地址列表（预期 3 条，给出全部）；确认 0xb0b4f8 的写站点数（预期 2）并给出地址。
反控：确认下列 8 个地址在 .text 的站点数（应当全为 0，若非 0 请列出并说明是否属另一对象）：0xb0b4d8、0xb0b4fa、0xb0b502、0xb0b506、0xb0b512、0xb0b518、0x886f8c、0x886f88。

## 纪律

- 每条结论给地址（0x 前缀）+ 字节序列，禁止只给函数名。
- 一次命令算出全部证据，禁止拆成多次单点命令试探。把脚本写到 _r288/cardA.py，输出写 _r288/cardA.txt。
- 禁止对整段 .text 开 detail=True；需要 detail 只对命中地址小窗口开。
- 不碰门禁脚本；不读 harness / server.py / re_guardian.py / re-tool 源码。
- 卡面与报告中不要使用反引号字符。
