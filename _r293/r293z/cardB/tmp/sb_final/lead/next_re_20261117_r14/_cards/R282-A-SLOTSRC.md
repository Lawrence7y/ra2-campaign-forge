# R282-A · 静态定位 RTTI 基类数组槽 1 的上表写入方（谁把 INoticeSink 桩填进次视图槽 0）

角色：exec（执行类）。只做静态取证，绝对不要运行 gamemd.exe，不要开窗口，不要用 Ghidra GUI。
80 轮配额。一次取证纪律：把检索、统计、校验合并成尽量少的命令，禁止一条命令只查一个地址。

## 开局问题
R281 事实：mdisp=8 的 78 张接口次视图里，75 张槽 0 指向 0x410580（字节 32 c0 c2 08 00 = xor al,al; ret 8），
BCD 名为 INoticeSink；mdisp=12 的 78 张槽 0 全部指向 0x410590（c2 04 00 = ret 4），BCD 名 INoticeSource。
本轮要回答：静态上能不能指认「是谁在装表时把这些指针写进槽 0」。
判别观察：RTTI 基类数组 BCD 集合中的槽 1 与槽 0 有对应关系——若存在系统性规律（例如槽 1 恒为槽 0 那一项的基类条目），
则装表逻辑不看槽 1；若规律不成立，则槽 1 可能是独立字段（另有语义）。这两种解释给出可区分的计数。

## 输入与只读工具
- 镜像：/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- 已有共享读取器：/home/t628/projects/ra2-campaign-forge/_r279/common.py
  它提供 B（整个文件 bytes）、SECS、TIVFT=0x7f9594、sec_of(va)、dw(va)、raw_span(sec)。
  只允许通过 raw-backed 的 VA 读取；sec_of 返回 (None,None) 表示不可读，必须当 None 处理。
- 可用库：python3 + capstone（含 capstone.x86），pefile 可用。
- 段表事实（已实测，勿重复推导）：.text VA 0x401000 vsize 0x3df38d raw 0x1000；.rdata VA 0x7e1000 raw 0x3e1000；.data VA 0x812000 raw 0x412000。

## 已确认的结构布局（直接用，不要重新猜）
- COL（Complete Object Locator）：+0 签名(0)、+4 mdisp、+0xc pTypeDescriptor、+0x10 pCHD。虚表地址减 4 指向 COL 只对 1214/1216 成立，剩下 2 张没有 COL，必须判空。
- TypeDescriptor：+0 vftable==0x7f9594，+8 名字（.?AV...@@）。
- CHD：+8 numBaseClasses，+0xc pBCDArray（numBaseClasses 个 DWORD 指针）。
- BCD（0x14 字节）：+0 pTypeDescriptor、+4 numContainedBases、+8 mdisp、+0xc pdisp(-1)、+0x10 vdisp(0)。
- 已实测样例（可作正控）：Host vt 0x7e1f50 -> COL 0x7fafd8 之外，实际是 COL@0x7e1f4c? 不要依赖这句，自己按上面的规则算。

## 任务（按顺序，全部一次跑完）
1. 枚举全镜像所有 COL（.rdata 与 .data 中 4 字节对齐、+0 为 0、+0xc 能解出合法 TypeDescriptor 名的位置），记录 (COL VA, mdisp, 宿主类名, CHD VA)。
2. 对每个宿主 CHD，解析 BCD 数组，输出每条 BCD 的 (numContainedBases, mdisp, 类名)，并统计：
   a. 槽 0 与槽 1 的 numContainedBases 分布；
   b. 槽 1 类名是否恒等于某一「知名基类」（例如 AbstractClass / IUnknown / IRTTITypeInfo），给出精确计数；
   c. 若槽 1 恒是同一 TypeDescriptor，给出该 TypeDescriptor 的 VA 与名字（数出有多少个 CHD 满足，多少个不满足）。
3. 统计全镜像中值恰为 0x410580 与 0x410590 的 DWORD 出现位置（地址 + 所属段），按段分组给计数。
   注意：虚表里的槽 0 就是这些位置，其余出现（例如 .text 里的 push/call 立即数）才是真正的「谁引用它」。
4. 对 0x410580 与 0x410590 做完整交叉引用扫描：在 .text 里找所有把这两个立即数当源的位置
   （push imm32 = 0x68 ii ii ii ii；mov reg,imm32 = 0xb8+rd；以及 4 字节对齐出现的 32 位常量引用），
   排除虚表自身，输出地址列表与前后 16 字节原始 hex。同样做一次反控：
   用一个已知只出现在虚表里的桩地址（例如 0x4105a0）跑同一扫描，报告它的非虚表命中数，若无命中则说明扫描器分辨力正常。
5. 结论：给出「槽 1 是否有独立语义」的可复算答案，并明确写出「谁把桩写进槽 0」这一问题在当前静态证据下是否可判定；
   若不可判定，写出缺什么证据。

## 硬约束
- 严禁对整段 .text 开 detail=True 一次性 disasm。用 md.disasm_lite 或 64KB 分块流式迭代并及时释放；只对命中地址单开 detail。
- 所有脚本必须带正反控自测：正向（已知命中必须命中）+ 反向（已知不该命中的必须 0）。
- 后台命令带 timeout；结束前确认没有残留 python 进程。
- 数字全部实测，禁止预估。任何一个数字如果来自计算而非读取，必须写明算式。

## 交付
- 脚本：/home/t628/projects/ra2-campaign-forge/_r282/cardA.py（可重复运行，输出确定）
- 报告：/home/t628/projects/ra2-campaign-forge/_r282/cardA.txt
  报告须含：各项计数的数字、正反控结果、结论、未取得项。禁止写反引号字符。
- 结束时在报告末尾写一行 SELF_TEST: 全部 <N> 项正反控 PASS / FAIL 清单。
