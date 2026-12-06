# R483 静态取证结论（主会话规则 D 复算裁定）

## 提问与判据
问题：R482 S1 `0x4d101a call dword ptr [eax+8]` 前序四条 `mov [edi+off],imm32` 写入的
`.rdata` 值 `0x7e8b38/0x7e8b1c/0x7e8b14/0x7e8b0c` 是编译器 RTTI 虚表、手写函数指针表，还是普通数据？
区分观察：(a) 四个锚点的字节内容与后续 dword 是否指向 `.text` 函数；(b) 是否存在连续的 `.text` 指针表结构；
(c) 是否存在严格 MSVC COL/TypeDescriptor 关联；(d) 错误锚点/哨兵反控是否为 0。

## 两张 HY4-free 执行卡（各申请 80 轮）
- 2592（cardA）：succeeded 13轮 / 6.80分 / 无 OVERTIME。产物 `_r483/cardA/forensic.py|evidence.json|summary.md`。
  判定 `function_pointer_table_vtable_like`；两个 VA 作为表基址（25/6 项），0 个作为表项。
- 2593（cardB）：succeeded 20轮 / 4.55分 / 无 OVERTIME。产物 `_r483/cardB/forensic.py|evidence.json|summary.md`。
  声称 C++ RTTI vtable（4 个"结构 COL"），但其自身 evidence.json 中 `col_count=0`、`strict_matches=[]`、
  `td_name=""`、`0 vftable-addr matches` —— 结论与证据自相矛盾。

## 主会话独立复算（`_r483/main_recompute.py`，15/15 PASS）
1. SHA256 自洽；image base `0x400000`；5 节（`.text/.rdata/.data/.rsrc/.detour`）。
2. 四个锚点均在 `.rdata`，首个 dword 均为 `.text` VA：
   `0x7e8b38→0x410260`、`0x7e8b1c→0x4105e0`、`0x7e8b14→0x410580`、`0x7e8b0c→0x410590`。
3. 全文件 LE dword 交叉引用各 8 次；四个写入点 `0xd0fa7/0xd0fae/0xd0fb5/0xd0fbc` 均在其中。
4. 连续 `.text` 指针 run（≥2）共 1061 段，最长 344；四个锚点中只有
   `0x7e8b38`(25项) 与 `0x7e8b1c`(6项) 是表基址；`0x7e8b14`/`0x7e8b0c` 后随 `0x800700`/`0x8006e8`（`.rdata` 数据），
   非函数表；0 个锚点作为表项。
5. 严格 RTTI：全 `.rdata` 扫描 sig=0 + pTD 偏移 + `.?AV`/`??_` mangled name + vftable 落 `.rdata/.data`，
   合法 TypeDescriptor 0、合法 COL 0；4 个锚点 `[vftable-4]` 的 `0x800768/0x800700/0x8006e8/0x8006d0`
   是 `0x800730` 前序指针数组中的条目，其 +4/+8/+c 字节（`0/0x4/0x8/0xc`）不构成有效 pTD/pCD；
   `0x822438` 为字符串 `.?AVFoggedObjectClass@@` 的起始区，不是标准 MSVC TypeDescriptor（raw=0x7f9594、name 在 +8）。
   与 R481/R482 "严格 RTTI 关联 0" 一致。
6. 反控：`0x7e8b39`、`0x7e8b3a`、`0xdeadbeef` 全文件 LE dword 命中均为 0；四条写入指令字节精确匹配；
   `0x4d0ef7: 8bf9` = `mov edi,ecx`（this 指针）已确认。

## 裁定
- **排除** cardB 的 "C++ 编译器 RTTI vtable" 结论：其严格 RTTI 计数为 0，结构 COL 判据无效（字段偏移误用，
  把 `[COL+0xc]` 当 pTD，实际是 `0x4/0x8/0xc` 等小整数）。
- **采纳** cardA 的可复算部分：两个锚点是函数指针表基址（`.rdata` 内 25/6 项连续 `.text` 函数地址），非 RTTI。
- 最终定性：`S1` 前序四条写构造的是一个**手写或编译器生成的间接函数指针表对象**（`this` 成员函数初始化模式，
  `mov edi,ecx`，`lea eax,[edi+0x40]`），其中 2 个槽为函数表基址、2 个槽为数据指针；
  `call [eax+8]` 的 `eax=[eax]` 装载链的具体运行期对象身份仍属 win-main 动态项。
- 未改 EXE / FACT_INDEX / DISC_RECHECK / check_disc.py；未启动 gamemd.exe；全程 64KB 分块或单地址 detail；无孤儿进程。
