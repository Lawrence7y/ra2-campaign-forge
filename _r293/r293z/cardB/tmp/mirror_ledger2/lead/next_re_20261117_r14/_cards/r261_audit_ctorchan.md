# R261 审计卡：只读复核主会话两处结论（不执行任何写操作）

机器 t628。只读。唯一允许写的文件：/home/t628/projects/ra2-campaign-forge/_r261_r17/audit_ctorchan_deepseek.md

## 需要复核的主张

**主张 1（R261 m13，构造通道）**：177 个 .data 绝对地址槽，每个槽的「构造期 vptr 写入」都能归属到某个 CRT 启动表项（0x812004 起 3944 项 + 0x815dac..0x815db8 共 4 项，合计 3948 项），其中 171 个槽由启动表项直接完成、6 个槽（0x87f7e8、0x884d00、0xa83d24、0xa8ece0、0xabfda0、0xac4f58）的构造发生在 atexit 注册函数里。证据文件：
- _r261_r17/m13_unique_ecx.json
- _r261_r17/m11_fnset_full.json
- _r261_r17/m14_block_attr.json

**主张 2（执行卡 A，disp 语义）**：457 个「严格经静态槽虚调用」站点的 disp 只取 0x0/0x8/0xc/0x10/0x48 五个值，disp 是该槽终态虚表内的槽位索引乘 4，不是基类子对象 vptr 的字节偏移。依据：edx/ecx 直接装槽里的 vptr 后没有对基址做 add/sub（仅 2 例 add 0x4），且 k=disp/4 全部小于该表 slots 数。证据文件：
- _r261_r17/A_tdisp.json
- _r261_r17/A_tdisp.txt

## 你要做的事（只读）
1. 复算主张 1 的关键数字：从 _r255_r17/m7.json 与 _r260_r17/exec/A_absmap.json 出发，独立数一遍 177 槽中「启动表项直连」与「atexit 注册」各多少。不要读 m13/m11/m14 的中间结论当答案，只把它们当对照。
2. 找反例：是否存在某个槽的构造期写点所在块起点既不在启动表、也不在 atexit 注册列表里？若存在，报出槽地址与该写点。
3. 复核主张 2 的否定面：是否存在 disp 超出「该槽终态表 slots 数」的站点？是否有任何站点在 mov edx/ecx 装槽值之后对基址做过 add/sub 且该立即数等于某个基类 mdisp（md 数组里的非零值）？
4. 指出任何你认为是「口径错误 / 循环论证 / 未排除的替代解释」的地方，逐条给出可复算的判据。

## 输出
- 文件 audit_ctorchan_deepseek.md：分「主张 1 复核」「主张 2 复核」「反例与替代解释」「裁定」四节，每条都要带可复算的地址或计数。
- 允许运行只读命令（python3、objdump、grep），不得修改任何既有文件。

## 纪律
- 不做动态取证，不启动 gamemd.exe。
- 不要写元审计内容（不要讨论 harness/re-tool 源码、轮次历史）。
- 卡面不出现反引号。
