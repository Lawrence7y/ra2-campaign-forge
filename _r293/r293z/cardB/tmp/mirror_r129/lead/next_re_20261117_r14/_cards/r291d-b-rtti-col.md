# R291D-B — RTTI COL 0x806f28 与虚表 0x7eed20 的归属独立取证

身份：exec，家族 hy4，provider magpie-anthropic，model work/cn:hy4flash-free。申请 80 轮，取得可复算结果即交付。

工作目录：/home/t628/projects/ra2-campaign-forge
只读语料：_r281_lead/insn.tsv（4 列制表符 p0=hex 地址 p1=字节 p2=助记符 p3=操作数，1392706 行）
二进制：ra2bench/gamemd.exe（ImageBase 0x400000，.text RVA 0x1000 原始偏移 0x1000）
工具：python3 + pefile + capstone 5.0.7

防 OOM 硬红线：全段统计只用 insn.tsv 文本扫描；detail=True 只对少数命中地址的 32 字节窗口开启；禁止整段 .text 一次性 disasm；后台命令带 timeout。

## 开局问题与判据

虚表 0x7eed20 的 -1 槽是 COL 0x806f28，历史材料称其为 DynamicVectorClass<MultiplayerGameMode> 的 RTTI/COL，但没有从 PE 原始字节把 COL 结构、类型描述符名字与 0x7eed20 的 vftable 字段三者同时读出的独立证据。本轮追问这个归属链是否成立。

候选 H1：0x806f28 处 5 个 dword 中首个指向一个可被解析为 DynamicVectorClass 类型描述符的结构，且该描述符/COL 的某字段指向 0x7eed20（或 0x7eed1c 的虚表数组）；H2：字节无法解析成上述结构，或名字与 MultiplayerGameMode 不符，或 0x7eed20 并不出现在任何可达字段中。
区分观察：从 PE 原始字节读取 0x806f28 起的 20 字节，解析每个 dword；若为 RVA 则读出其目标处字节串，尝试提取可读类名；并读取 0x7eed1c 起 32 字节核对虚表数组。只有在名字与链接字段同时成立时才判 H1。

## 上游锚点（仅定位，不重复验证）

- 0x7eed1c 起 32 字节实测为 286f800000895d0050855d0030875d0010815d00e0875d0040815d0060815d00；小端解析 -1 槽 0x806f28，七槽 0x5d8900 0x5d8550 0x5d8730 0x5d8110 0x5d87e0 0x5d8140 0x5d8160。
- out/reverse/symbols.json 的 classes 段含 DynamicVectorClass 相关条目，可按文本检索但不得把 symbols.json 的标签当作 PE 字节证据。
- 0xabfda0 容器头字段 Items=0xabfda4 / Count=0xabfdb0 / Capacity=0xabfdb4（R295/R297 已闭合）。

## 需要一次脚本算完并输出的事项

T1. 用 pefile 打开 ra2bench/gamemd.exe，确认 ImageBase=0x400000，列出 .rdata 段 RVA 与原始偏移范围；从 PE 原始字节读 0x806f28 起 20 字节，给十六进制串和 5 个小端 dword 值。正控：第一个 dword 必须是有效的虚拟地址（落在已加载段内，即 0x400000 到 image end 之间）。反控：同一段随机取地址 0x806f30，读到的字节串应与 0x806f28 不同。

T2. 对 T1 的每个 dword，若其落在有效虚拟地址范围内，按 ImageBase 换算 RVA 并读出该处 64 字节（受段末边界限制），给十六进制串与可打印 ASCII 过滤结果；检查是否包含类名字串 DynamicVectorClass 或 MultiplayerGameMode 的子串。正控：若存在名字串，必须给出该串的精确虚拟地址与字节偏移。反控：不把偶然的 ASCII 片段当作类名，除非连续可读长度至少 8 且整体单词可辨。

T3. 在 PE 原始字节中全 .rdata 段搜索 ASCII 串 DynamicVectorClass 与 MultiplayerGameMode（大小写不敏感），逐条给虚拟地址与前后 32 字节十六进制；检查这些串址是否与 T2 中某个 dword 指向的地址相同、或相差固定 RTTI 结构偏移（若相差，给出差值与结构假设，不得臆造字段）。正控：若 symbols.json 里有同名条目，PE 中应当至少出现一处对应 ASCII 串；反控：若 PE 中完全搜不到，明确写搜不到，不得引用 symbols.json 代替。

T4. 检查 T1/T2 的 dword 中是否有等于或指向 0x7eed20 / 0x7eed1c 的值；若没有，进一步扫描 0x806f28 周边正负 0x100 字节内的所有 dword，看是否存在 0x7eed20 或 0x7eed1c，给地址与字节。正控：0x7eed1c 处必须读到 0x806f28（本轮独立复核虚表 -1 槽）。反控：不在 0x806f28 结构内的巧合值不得称为 COL 链接字段。

T5. 给 H1/H2 裁决，并用一句话说明 0x7eed20 与 MultiplayerGameMode 的关联在本轮证据下是「PE 字节闭合」「仅符号表标签」「仍缺链接」中的哪一种。禁止把 symbols.json 的文本标签当作 PE 字节证据。

## 纪律

- 一次脚本完成全部取证，脚本写 _r291/r291d/cardB.py，输出写 _r291/r291d/cardB.txt；报告必须含正反控、脚本自测；每个 T 项独立小节。
- 卡面与报告禁止反引号字符；数字先实测再填。
- 不碰门禁脚本，不读 harness/server.py/re_guardian.py/re-tool 源码，不做动态取证。
