# 卡 R278-C —— 跨家族只读复核：R278 四条主结论的可复算性

只读审计。项目根 /home/t628/projects/ra2-campaign-forge。禁写任何文件（可写 /tmp）。禁 git commit。
**最多 50 轮**，一次到位，禁止逐条命令磨预算：每个审计项用一条命令跑完（读证据 + 自己重算 + 反控同一命令）。卡面禁反引号。

## 你要复核的主张（逐条给 CONFIRM / REFUTE / 部分成立，并给出你自己的数字）

样本 ra2bench/gamemd.exe，.text VA 0x401000 vsize 0x3df38d raw 0x1000。环境 python3 + capstone 5.0.7 + pefile。

A1 主张：R277 标定的「disasm_lite 未开 skipdata 时遇坏字节终止」只波及「朴素分块扫描」这一形态，不波及 R272/R275 实际使用的计数循环。证据：R272 m15 循环形态（0x10000 窗口、detail=True、无产出则 pos+=1）实测指令数 1394444，与 R272 记载逐位相同；skipdata=True 64KB 分块为 1392706，单次全段为 1392592。请自己复算这三个数字（注意 detail=True 全段扫描很慢，约 65 秒一轮，请只跑必要的口径）。

A2 主张：三批历史计数在满覆盖下逐位不变。你要复核的具体数字：装表（census 1214 张虚表作白名单、正则只认十六进制位移）= 4951，esp 基址 1112；同白名单、正则放宽到十六进制+十进制 = 5724，esp 1188；槽 READ=6491 / WRITE=2521；IAT 直接形 3838、两指令形 79。
提示：census 虚表的构造方式是「.rdata/.data 里 dword[va] 落 .text 且 dword[va-4] 是合法 COL」；合法 COL 判据是 dword[col]==0 且 dword[col+0xc] 指向 type_info（其 vftable 为 0x7f9594 且 +8 起是 .?AV/.?AU 名）。若你的 census 数与 1214 不同，先报差异再判定。

A3 主张：装表站点的权威口径（capstone operands，目标含负位移如 [eax - 8]）为 5729 / esp 1188，比 R276 的 5724 多 5 条；这 5 条地址是 0x4a8648、0x4a864f、0x4a8660、0x4a86ab、0x656a41。请逐条核验这 5 个地址的指令字节与立即数，并给出你自己按 operands 口径算出的总数。

A4 主张：xwis.dll 的 .detour 读取器 0x10033ce0 从 PE entry 0x1003b07e 可达，路径是 entry → call 0x1003b0a1 → call 0x10014930 → call 0x10034170 → call 0x10034120 → call 0x10033ce0，并指出「只做 E8 图 + 不走顺序流」的 BFS 会错误地报不可达。请核验这条路径每一跳的字节，并核验「0x10033ce0 在 xwis 全镜像中作为 raw dword 出现 0 次」（即不存在函数指针表门）。

A5 主张：xyr.dll 的三段拷贝函数 0x10026000 在静态 CFG 上可达（从 PE entry 展开 18568 条指令内可达），但在本样本上因条目数组为空（dword2==dword3）而在运行期不会被执行；因此「不可达」只能表述为数据条件不可达。请核验 0x10026000 是否在从 entry 展开的控制流闭包内，并核验 0x10025fc0 处 call 0x10026000 的两条前置条件（cmp 两个栈变量非 0）。

## 交付
只输出纯文本：每个 A 项一行结论 + 支撑数字 + 你跑的命令摘要。最后写一节「我无法判定的部分与原因」。
不要读主会话的脚本，自己写。不要修改任何仓库文件。

## 禁止
- 禁整段 .text 一次性 detail=True 且保留全部指令对象（会 OOM）；分块 64KB。
- 禁追查 harness / server.py / re_guardian.py / re-tool 源码；禁元审计。
