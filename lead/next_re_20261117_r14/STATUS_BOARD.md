## R315 · 静态本体：12 字节记录模式与第二 TLS 消费者
- 两问：0x7d4b92 的 12 字节记录模式；0x7d4a7b 所属函数如何获取 TLS 对象与传入 +0x50 表。判词 H1/H1。
- 免费执行 1871 8 轮 5.03 分、1872 12 轮 1.75 分无超时；审计 1873 23 轮 10.32 分 OVERTIME，Q1/Q2 均 H1、八控 PASS、一处格式反驳。主会复算 1392706 行、三哈希、八项控制与 14 个 PE 锚点。
- 看板归档两旧段后 247 行，追加后 <=300 行，CR=0；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r315/EVIDENCE_R315.md。

## R316 · 静态本体：12 字节记录追加路径与 0x7d4a10 调用者
- 两问：0x7d48de..0x7d48e7 是否写 0x87cba4 并按 12 字节追加，0x7d4b20..0x7d4b42 是否按 0x87cba4 计数清零整条记录；0x7d4a10 是否有调用者及四全局的 [ebp+8] 选择关系。判词 H2/H1。
- 规则 D：0x7d48de 只读计数，0x7d48e7 add eax,0xc 推进指针，全 TSV 无 0x87cba4 写入；零化循环只清字段 +8，边界来自 0x87cb98/0x87cb9c。唯一调用者 0x7dc703 call 0x7d4a10 压入选择子 22；选择子映射 2到b782dc、15到b782e8、22到b782e0、23到b782e4。
- 免费执行 1875 18 轮 5.28 分无超时、1876 20 轮 8.63 分 OVERTIME；审计 1877 33 轮 7.33 分无超时。主会复算三哈希、1392706 行、全部精确 token、xref、体行数 105/138/25/20 与 PE 锚点，纠正两处控制标签与选择子映射。
- 看板 252+5=257 行，CR=0；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r316/EVIDENCE_R316.md。

=== R317 (2026-12-05) gamemd.exe 静态：copy-on-write 守卫与计数写入点 ===
- 两问：0x7d4888/0x7d488d/0x7d4890 是否构成从共享表 0x87cb20 复制私有表的 copy-on-write 守卫；0x87cba4 是否存在静态写入。判词 H1/H2。
- 规则 D：0x7d4888 加载共享基址到 edi，0x7d488d 比较 [esi+0x50]，0x7d4890 相等才进入复制；0x7d4898 call 0x7c9430 分配，0x7d48a0 mov [esi+0x50],eax，0x7d48a9/af/b0 压入 size/source/dest 后 0x7d48b1 call 0x7d0a20，0x7d48b6 add esp,0xc；两路在 0x7d48b9 汇合。0x87cba4 全表仅 3 行读取、0 行写入，盘上 dword 0xa，对齐指针扫描 0 命中。
- 免费执行 1879 25 轮 5.17 分、1880 29 轮 5.10 分均无超时；审计 1881 24 轮 10.7 分 OVERTIME。主会复算三哈希、1392706 行、八项控制、token/xref/PE 锚点，修正一处操作数空格 predicate 后结论不变。
- 看板 258+5=263 行，CR=0；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r317/EVIDENCE_R317.md。

=== R317 A2/B2 (2026-12-05) gamemd.exe 静态：只读全局与 callee 体语义 ===
- 两问：0x87cba0/0x87cb98/0x87cb9c 是否有静态写者；0x7c9430/0x7d0a20 是否按本体语义为分配器与块拷贝。判词 H2/H2。
- 规则 D：三全局 exact-token 行 2/4/4 全为读，零写者，对齐指针扫描零命中；盘上 dword 0x78/0x3/0x7，计数 0xa 于 0x87cba4，0x78 等于 10 乘 12 字节步长。0x7d0a20 四行 rep movsd 且栈参 [ebp+8]/[ebp+0xc]/[ebp+0x10] 为 dest/src/size；0x7c9430 仅六行 thunk，push 0xb782c4 与 size 后 call 0x7c9442，体内无分配器导入。伪 token 0x7d0a21 操作数零行，执行卡 NEG-B1 FAIL 系地址行口径差异。
- 免费执行 1883 10 轮 2.12 分、1884 11 轮 3.03 分均无超时；免费审计 1885 18 轮 9.65 分 OVERTIME，Q1/Q2 均 H2 且八项控制全 PASS，独立驳倒执行卡 NEG-B1 口径。主会规则 D 复算三哈希、1392706 行、全部计数、xref 54/11、体 6/121、PE 锚点、八项控制与 token 自测。
- 看板先归档最早两段后追加本条，行数 <= 300，CR=0；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r317/EVIDENCE_R317_A2B2.md。
## 第 318 轮 R318 静态本体收口
0x7c946e 30 行体证实为按 0x87c584 分流的双路小分配器：小路径经 0x87c2a8 临界区表 0x7cd9f5/0x7cda56，大路径 16 字节对齐后经 IAT 0x7e1278 调用 KERNEL32 HeapAlloc，句柄取自 0xb78b9c。0x7d06e8 为 11 行回调 thunk，唯一写者 0x7d06be 是临界区保护的交换写入器，指针由参数提供而非立即数，三处调用含分配器重试环 0x7c9461，故语义 H1 但卡片合取判定 H2。free #1887 26 轮 7.68 分、#1888 33 轮 6.35 分无 OVERTIME，audit #1889 见 AUDIT.txt；规则 D 复算三哈希、1392706 行、token 计数、调用交叉引用、体行数 30/37/7/11/13、六项 IAT 解析、四处 PE 锚点及全部正反控 PASS。未改门禁/FACT_INDEX，无动态、无整段 detail、无孤儿。证据 _r318/EVIDENCE_R318.md。

## 第 317 轮 R317 静态本体收口
0x7cfb13 是自包含池分配器体，275 行 777 字节，唯一 ret c3 在 0x7cfe1b；体内对 0x87c584、0xb78b9c、0x7e1278、0x7c946e、0x7cd9f5、0x7cda56 全零，仅两条冷路径 helper 调用 0x7cfe1c 和 0x7cfecd，入站直调三处 0x7c9484、0x7d0fb6、0x7d33ab，R316 三处 HeapAlloc 系越界归属 artifact。0x7d1063 与 0x7d33df 均以 e880f6ffff 和 e804d3ffff 直接调用 thunk 0x7d06e8，经 0xb782c4 门控，二者均不引用 0x7d06be 或 0xb782c8，唯一槽写入 a3c882b700 在 0x7d06d2，判为调用者而非安装者。免费执行 1891 21 轮 7.35 分、1892 23 轮 6.78 分无 OVERTIME；免费审计 1893 十一项全 PASS。主会规则 D 复算哈希、PE 锚点、体界、token、xref、调用点、门控、唯一写槽与全部正反控 PASS。未改门禁/FACT_INDEX，无动态、无整段 detail、无孤儿。证据 _r317/EVIDENCE_R317_STATIC.md。

## 第 317 轮 R317 续静态本体收口
0x7cfe1c 为 53 指令 177 字节竞技场增长 helper，ret c3 于 0x7cfecc，四个 IAT 调用分别为 HeapReAlloc 0x7e12a4、HeapAlloc 0x7e1278、VirtualAlloc 0x7e1294、HeapFree 0x7e127c，句柄 0xb78b9c 三次而全局 0x87c584 零次，唯一调用点 0x7cfbdf。0x7cfecd 为 85 指令 251 字节子竞技场初始化器，ret c3 于 0x7cffc7，仅一次 VirtualAlloc，无句柄与尺寸全局，唯一调用点 0x7cfbee。卡片前提 0x7e127c 为 HeapReAlloc 被否，实为 HeapFree；HeapReAlloc 在 0x7e12a4。thunk 0x7d06e8 无静态可识别安装者：setter 0x7d06be 直调与 token 交叉引用均为零，无 call/lea 物化，写入槽的是调用者栈参数。免费执行 1895 2 轮 7.37 分、1896 8 轮 3.68 分无超时；免费审计 1897 19 轮 5.52 分 69 PASS 0 FAIL。主会规则 D 复算哈希、PE 锚点、导入、体界、token、E8 调用与全部正反控 PASS。已归档最早两段，看板 257 行 CR=0；无动态、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r317/EVIDENCE_R317C.md。
## 第 319 轮 R319 静态本体收口
- 两问：0x87c584 竞技场阈值由哪条路径设置；0x7cfecd 子竞技场是否按 0x1000 步长链接到 0x7000 边界。判词 H1/H1。
- 规则 D：getter 0x7cf762 为 a184c58700c3，setter 0x7cf768 为 8b4424043df8030000760333c0c36a01a384c5870058c3，仅接受不大于 0x3f8 的参数；0x87c584 五处 token 中三处为读，0x7cf779 为写，原始 E8/E9 到两个访问器均为 0。子竞技场 VirtualAlloc 大小 0x8000，edx 为 edi 加 0x7000，行循环 0x7cff3d 至 0x7cff74 每次加 0x1000，共八次。
- 免费执行 1899 26 轮 9.58 分 OVERTIME、1900 11 轮 4.55 分交付；免费审计 1901 23 轮 4.90 分全过 7 项声明与 9 项控制。主会规则 D 复算 SHA、PE 锚点、导入、token、xref、两段体与 20 项正反控全部 PASS，并订正执行卡 A 对 0x7cf779 的误分类。
- 看板先归档最早两段；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r319/EVIDENCE_R319.md。
## 第 320 轮 R320 静态本体收口
- 两问：0x7cf768 阈值 setter 是否有静态间接路由；0x7c946e 是否调用 0x7c9442。判词 H2/H2。
- 规则 D：两个访问器地址的 dword 物化和 E8/E9 交叉引用均为 0，距 0x87c584 token 最近的 ff /2 或 ff /4 点在 0x46f4a6，相距 0x359fcf。0x7c946e 体 78 字节止于 0x7c94bb，三条 E8 仅到 0x7cd9f5、0x7cfb13、0x7cda56；0x7c9442 反而在 0x7c944d 调用 0x7c946e，入站 E8 只有 0x7c8e1d 与 0x7c943a。
- 免费执行 1903 23 轮 6.55 分、1904 18 轮 2.82 分，免费审计 1905 16 轮 5.85 分，均无超时，A1 至 B3 全 PASS；主会规则 D 复算 26 项正反控全 PASS。
- 看板先归档最早两段；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r320/EVIDENCE_R320.md。
## 第 321 轮 R321 静态本体收口
- 两问：阈值访问器 0x7cf762/0x7cf768 是否有基址相对偏移表的静态间接路由；0x7c9442 的两处入站调用是否属同一外层例程。判词 H2/H2。
- 规则 D：绝对地址与 0x3cf762/0x3cf768/0xf762/0xf768 相对偏移槽全为零；E8/E9 到两个访问器为零。78 个带静态 preload 的间接站点仅 14 个不同值，全是 IAT 槽，零命中。0xf768 三处命中 0x4c8573/0x4e3930/0x553a0d 附近只有 IAT 与虚表调用。
- 两处重试调用分属 0x7c8df0 与 0x7c93e8，验证过的入站 E8 分别 11 与 141 个；0x7c8e17 尾块 push 1、0x7c9430 尾块 push [0xb782c4]，参数来源独立。0xb782c4 位于 .data 零初始化尾部，盘上无 raw 字节属正常。
- 免费执行 1907 7 轮 3.03 分、1908 18 轮 3.00 分，均无超时；主会 ruleD 25 项、indirect 6 项、caller 8 项共 39 项正反控全 PASS。
- 看板先归档最早两段；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r321/EVIDENCE_R321.md。
- 审计 1909 报 Q1 DISAGREE、Q2 AGREE，七项控制全 PASS；主会复算裁定 Q1 DISAGREE 系 push imm32 0xf7 误报与错位解码 predicate 缺陷，audit_check.py 30/30 PASS，最终判词维持 H2/H2。
## R317 补充静态本体收口
- 两问：阈值访问器是否仍有栈参数、寄存器尾跳或非标准基址表路由；0x7c9442 两处调用是否属同一族并共享尺寸参数来源。判词 H2/H2。
- 规则 D：三处 0xf768 命中均为 68f7000000 即 push imm32 0xf7；间接候选装载与栈链终点均零，E8/E9 到两个访问器为零。两处分配器调用分属尾块 0x7c8e17 与 0x7c9430，首压参数分别为立即数 1 与 dword ptr [0xb782c4]，调用者集合交集为空。
- 免费执行 1911 与 1912 交付；card A 的 known_dword_slot 正控失败且其唯一路由为 push imm32 假命中，主会复算 25 项全 PASS 并推翻其 H1。等待命令前台 10 分钟转后台、后台再超时后主会停止等待，实测轮次未回收，未记为子代理 OVERTIME。
- 看板先归档最早两段；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r317_followup/EVIDENCE_R317_FOLLOWUP.md。
## 第 317 轮静态本体收口
- 两问：0x595d04/0x595d78/0x595ddb 的 0x140 是否进入分配器尺寸参数，0x7c9461 的回调槽是否有静态安装链。判词 H1（附参数位置订正）/H2。
- 三处 68 40 01 00 00 均调用 A tail 0x7c8e17；0x140 在 0x7c9442 入口为 [esp+4]，[esp+8] 仍是 A tail 压入的 1。回调槽 0xb782c8 仅 4 处引用，唯一写在 0x7d06d2，来源为 0x7d06c6 的调用方栈参，无立即数安装器，槽为虚拟零填充。
- 免费执行 1914 27 轮、1915 25 轮无 OVERTIME；card B 的 POS3 FAIL 是报告口径产物，主会话规则 D 复算 50 项全 PASS。四件套 wx 备份并回读，看板先归档最早两段；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r318/EVIDENCE_R318.md。
## 第 317 轮 R317 第二轮静态本体收口
- 三问：境界全局 0x87cb98/0x87cb9c/0x87cba4 是否有静态写者；setter 0x7d06be 是否可静态到达且 0x7d1063/0x7d33df 是否为其安装包装；三处 0x140 是否同一对象路径。判词 H2/H2/H1。
- 规则 D：三个全局精确命中 4/4/3 全读零写，raw LE32 4/4/3 全为位移内嵌、零指令起点；0x7d06be 的 E8/E9 与 raw LE32 均零，两个兄弟体首直接调用 thunk 0x7d06e8 且分别在 0x7d1059/0x7d33d5 以 0xb782c4 门控；三处 push 0x140 同处 257 行 ret 界定体 [0x595cd3,0x595fa7)，入口 0x595ce0 唯一调用者 0x596274，A tail 0x7c8e17 有 2832 条 E8。
- 免费执行 1917 40 轮、1918 17 轮、1919 19 轮，审计 1920 10 轮，均无 OVERTIME，三卡 AGREE 6/6、6/6、9/9；主会话规则 D 33/33 PASS。已归档最早两段，看板 265 行 CR=0。无启动、无整段 detail、无动态、无孤儿；门禁/FACT_INDEX 未改。证据 _r317/EVIDENCE_R317B.md。
## 第 322 轮 R322 静态本体收口
- 两问：0x595ce0 的 0x140 分配是否属于 RTTI 可识别的 WIN32_FIND_DATAA 指针动态向量对象；0x87cba4 计数族是否为 10 项 12 字节记录表。判词 H1/H1。
- 规则 D：0x595ce0 首个 ret 严格体 [0x595ce0,0x595fa7) 245 行 712 字节，0x595cf4 写 0x7ed94c 派生 vptr，0x5ad9f0 在 0x5ada08 写 0x7ed92c 基类 vptr，三处 push 0x140 后调 0x7c8e17；symbols.json 对两表各唯一映射。唯一调用者 0x596274 所在体解析出 FindFirstFileA、CreateDirectoryA、CopyFileA 与 rmcache\*.mmp、RandomMap、RandMap.img 常量，属随机地图缓存目录初始化。
- 全局 0x87cb98/9c/a0/a4 盘上为 3/7/120/10，120 除 10 为 12；两个 25 行助手体均实现 count*12 与 +0xc 游标，0x7d4b92 比较 +4 键且有 2 个调用者，0x7d5a2e 比较 +0 键且有 1 个调用者，三全局 11 处命中全读零写。
- 免费执行 1922 63 轮、1923 16 轮，免费审计 1924 14 轮无 OVERTIME；执行卡按 2 分钟等待预算标记 OVERTIME。审计 12 项控制全过，主会独立复算 32 项全 PASS，并订正调用体起点与 160 行 cap。
- 看板先归档最早两段；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r322/EVIDENCE_R322.md。
## 第 323 轮 R323 静态本体收口
- 两问：12 字节记录表的三个调用者是否共享单一拥有者并可命名偏移 0 和 4 为键字段；0x7ed94c 虚表数组在哪里被消费以及三个 0x140 分配承载什么。判词 H2/H1，H1 仅限静态窄判词。
- 规则 D：0x7d4b92 入边 0x7d48bd/0x7d4a7b，0x7d5a2e 入边 0x7d5903；strict body 起点 0x7d482c/0x7d4975/0x7d58f0，后两者无 0x87cba0 与 0x87cba4，故不能确认共享拥有者或跨调用者键字段命名。全局 token 4/4/2/3，伪邻位全零。
- 0x7ed94c 唯一 token 在 0x595cf4；0x595d5f 与 0x595dc2 的 call [reg+8] 在 0x595ce0 内消费该 vptr，PE 原始 +8 槽为 0x5aca60。三个 push 0x140 在 0x595d04/0x595d78/0x595ddb，缓冲区交给 FindFirstFileA/FindNextFileA，指针另存 [ecx+eax*4]。
- 免费执行 1926 20 轮、1927 38 轮，免费审计 1928 29 轮，均申请 80 轮且均按 2 分钟等待预算标记 OVERTIME；审计 C1-C8 全过，主会独立复算 36/36 PASS，并订正 0x7d4a7b 的目标助手与 slot +8 的下标口径。
- 看板先归档最早两段；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323/EVIDENCE_R323.md。
## 第 323 轮 R323B 规则 D 订正与收口
- 两问：0x595d5f/0x595dc2 的 call [reg+8] 目标是否为 0x5aca60；0x7d4975/0x7d58f0 是否可作为函数体起点。判词 H2（订正）/H2（订正）。
- 规则 D：两表 slot +4 同为 60 ca 5a 00（0x5aca60，逐元素相等比较），派生表 slot +8 为 e0 cb 5a 00（0x5acbe0，写 [esi+0xc] 并分配的 copy/assign），基表 slot +8 为 a0 ca 5a 00；调用字节 ff 50 08 与 ff 52 08 证实实际目标为 0x5acbe0。0x7d4a0d 为 ret 4，0x7d4a10 为 push ebp 新函数入口，0x7d4975 是 0x7d4939 的 je 目标并回到 0x7d482c 共享尾段。
- 次优先实测：C11_LANDABLE 十二 id 全在 DISC_RECHECK.tsv 中以 无 开头，3/4/22/27/28 是 R129 撤回五条，R137 5 FAIL 已过期；V658 高于指针 V657 且未被三方声明，C20 三方同路径无法覆盖；coverage.tsv 与 function_atlas.tsv 全仓为 0，F23 未取得、F35 [流程] 不回填。
- 免费执行 1930 7 轮、1931 37 轮（OVERTIME 8.02 分对 8 分预算）、1932 29 轮、1933 14 轮，均 magpie-anthropic work/cn:hy4flash-free 且申请 80 轮；首轮 wait 超 600 秒转后台后已停止孤儿进程，短时回收确认四卡 succeeded。主会话规则 D 复算覆盖槽字节、目标体、函数边界、版本目录与 grade，订正 0x5aca60 与 0x5acbe0 的槽位混淆。
- 四件套 wx 备份并回读，看板先归档最早两段；无 gamemd 启动、无整段 detail、无动态值、无孤儿取证进程，门禁/FACT_INDEX 未改。证据 _r323/EVIDENCE_R323B_*.md 与 _r323/owner87cb98/SUMMARY.md。
## 第 323 轮 R323C 静态本体收口
- 两问：派生与基类向量 slot +8 是否为 mutating copy/assign，TLS 0x74 对象的 [obj+0x50] 是否唯一写入者。判词 H1/H2。
- 规则 D：0x7ed94c slot +8 = 0x5acbe0，调 0x7c8e17/0x7c8b3d 且写 [esi+0xd]/[esi+0x10]；0x7ed92c slot +8 = 0x5acaa0 无派生字段；0x5aca60 无调用仅比较。+0x50 写入者 0x7d13fc 与 0x7d48a0 两处，(1,0x74) 分配点 0x7d13a0/0x7d142b 两处；助手参数 ff7650 经 [esi+0x50]。
- 免费执行 1935 37 轮、1936 30 轮，均申请 80 轮且均按 8 分预算标记 OVERTIME；主会规则 D 28/28、验证 48/48 PASS。
- 看板先归档最早两段；无 gamemd 启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323c/EVIDENCE_R323C.md。
## 第 323 轮 R323D 静态本体收口
- 两问：0x7d482c 的上层间接链与 10 项 12 字节设施能否具名；0x595d5f 与 0x595dc2 是否分别绑定不同栈局部向量对象。判词 H2/H2。
- 规则 D：0x7d482c decoded refs、直接 E8/E9、near jump、raw 2c487d00 均为 0；0x87cba0/0x87cba4 精确命中为 2/3，助手入边为 0x7d48bd、0x7d4a7b、0x7d5903；symbols.json 与 0x400 字节内 RTTI 均不能具名。两调用点同一栈 this 0x595d5b/0x595dbe 的 lea [esp+0x20]，site 1 eax 来自 [esp+0x20] 且 edx 无定义，site 2 edx 来自 [esp+0x18] 并持有 0x7ed94c。
- 免费执行 1938 8 轮、1939 27 轮，均申请 80 轮且无 OVERTIME；主会话一次复算 69/69 PASS。
- 看板先归档最早两段；无 gamemd 启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。
## 第 323 轮 R323E 静态本体收口
- 两问：0x7d482c 的间接分派路径与参数向量来源；0x595d5f 处 edx 是否可由调用方证明。判词 H2/H2。
- 规则 D：三个全局宿主函数体间接 call/jmp 站点均为 0，TSV decoded 0x7d482c 与 raw 2c487d00 均为 0，已初始化数据对齐 dword 命中 0，设施未具名。唯一调用者 0x596274 调用前 edx 最后写入为 0x596260 的 lea edx,[esp+0xb0]，函数内写入计数 0，两站点同属一稳定栈帧 0x595ce0..0x595fa7。
- 免费执行 1941 17 轮、1942 12 轮，均申请 80 轮且无 OVERTIME；主会话规则 D 一次复算 25/25 PASS。卡报 row_count 206 与其自身脚本及主会话复算 245 不一致，已如实记录。
- 看板先归档最早两段到归档；无 gamemd 启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323e/EVIDENCE_R323E.md。
## 第 323 轮 R323F 静态本体收口
- 问题 Q1：PE 结构锚点能否解析 0x7d482c 上层链；Q2：0x595d5f 未定义 edx 是否来自被调体双源约定。
- 免费执行 1944：H2，重定位 0、导出/TLS 空、导入 372 命中 0，五处全局引用仍在三个未命名体，上层链未解析；wait 12 轮、4.47 分，无 OVERTIME。
- 免费执行 1945：H2，0x5acbe0 无入口 edx 读取，两站点仅 vptr 暂存寄存器 eax/edx 不同，未定义 edx 是寄存器分配产物；wait 13 轮、2.03 分，无 OVERTIME。
- 主会话规则 D 一次复算 51/51 PASS；证据 _r323f/EVIDENCE_R323F.md，并先归档最早两段。
- 无 gamemd 启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。
## 第 323 轮 R323G 静态本体收口
- 两问：0x87cb98/0x87cb9c 的命名初始化写入链能否解析 0x7d482c 上层触发；0x7ed94c 派生虚表槽读取是否一致且 vfunc[2] 0x5acbe0 能否绑定设施。判词 H2/H1（订正）。
- 规则 D：owner 全局精确操作数引用 4/4、写入 0；唯一 0x7ed94c vptr 写 0x595cf4 经 slot +8 原始 e0cb5a00 指向 0x5acbe0，仅虚分派无直接 E8；PE 0x82bb0c 字符串 rmcache\*.mmp 与 RandomMap 绑定 RandomMap 缓存枚举，0x5acbe0 体为 reserve/grow 非 clear/reset/destructor。
- 免费执行 1947 26 轮 3.50 分、1948 24 轮 4.65 分，均申请 80 轮且无 OVERTIME；1948 对尾部 80 轮指令提出异议并如实记录。主会话规则 D 42/42 PASS。
- 看板先归档最早两段到归档；无 gamemd 启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323g/EVIDENCE_R323G.md。
## 第 323 轮 R323H 静态本体收口
- 两问：除 0x595ce0 外是否还有 rmcache 同族字符串消费者或 0x7ed94c 派生虚表消费者；低位 owner 区 0x87cb90 至 0x87cb97 能否连接 0x7d482c 设施。判词 H1（订正）/H2。
- 规则 D：字符串族精确起点 0x82bb0c/0x82bb1c/0x82bb24/0x82bb44/0x82bb50 在 8 个严格 ret 界体命中，唯一 vptr 写仍是 0x595cf4；低区精确解码引用、写入与 LE32 指针工件均为 0。
- 免费执行 1950 wait 10 轮 7.90 分、1951 wait 26 轮 3.72 分，均申请 80 轮且无 OVERTIME；主会话规则 D 69/69 PASS，卡 A 体边界显示错误已订正。
- 看板先归档最早两段；无 gamemd 启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323h/EVIDENCE_R323H.md。

## 第 323 轮 R323I 静态本体收口
- 两问：七个新 rmcache 体是否写候选 DynamicVectorClass vptr 并做 provenance-linked 槽分派；低位全局写入是否在同一 ret 界体流入 0x87cba0/0x87cba4 设施。判词 H2/H2。
- 卡 A：1884 个候选 vptr，七体内 decoded/raw 命中均 0；五条间接 call 仅在第一体且全 NOT_LINKED。卡 B：18 行精确引用，低全局与设施严格体完全相离，BODIES_WITH_BOTH=0，13/13 控制 PASS。
- 免费执行 1953 wait 34 轮 14.68 分带 OVERTIME、1954 wait 8 轮 2.23 分无 OVERTIME；主会话规则 D 28/28 PASS。证据 _r323i/EVIDENCE_R323I.md；无启动、无整段 detail、无动态、无门禁/FACT_INDEX 改动、无孤儿。

## 第 323 轮 R323J 静态本体收口
- 两问：两个 nearby-anchor 类是否有精确虚表安装或 vfunc 分派点；四个精确入口体是否有可区分字段级语义。判词 H1/H2。
- 卡 A：精确 decoded 与 raw 命中同为 3，均落在虚表写：0x5956cb 写 0x7ed8e4，0x5c1024 与 0x5c1067 写 0x7ee258；精确 vfunc 引用与 E8/E9 入边全为 0，四个 nearby 锚点是 ret 且只标 NEARBY_ONLY。
- 卡 B：四体分别 0x597760/0x5979f4、0x597a30/0x597cf1、0x597d60/0x597f31、0x5c10d0/0x5c10eb，vptr 命中、间接 call/jmp、精确入边均为 0，无稳定字段级签名。
- 免费执行 1956 18 轮 6.7 分、1957 27 轮 7.1 分，均申请 80 轮且均按 1 分钟等待预算标记 OVERTIME；主会话规则 D 85/85 PASS，订正卡 A NEG_B 把真实分支目标 0x5c13cb 误列为假地址的问题。
- 证据 _r323j/EVIDENCE_R323J.md；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。

## 第 323 轮 R323K 静态本体收口
- 两问：三个精确虚表安装点是否有 E8/E9 入边或可命名构造路径；三个 MapSeedClass vfunc 体是否有可区分直接调用集。判词 H1（有限）/H1。
- 卡 A：三安装点 decoded、编码 E8/E9 入边、raw LE32 全为 0（扫描 E8 68245、E9 3293 行）；strict 体 0x595674-0x59570b / 0x5c1004-0x5c102d / 0x5c1030-0x5c1087 各含一处 self-referential vtable_va 命名锚点，H1 仅据此，不证构造路径。
- 卡 B：三体 ret 界 0x5979f4 / 0x597cf1 / 0x597f31，调用集两两不同（对称差 8/11/7），dominant 0x5275c0 x16、0x5276d0 x16、0x40e320/0x7c8d20 并列 x2；+32 边界扩展集合不变。卡面把前两体 helper 写反，执行员据字节订正。
- 免费执行 1959 10 轮 5.95 分、1960 15 轮 3.02 分，均申请 80 轮且无 OVERTIME；主会话规则 D 53/53 PASS。
- 证据 _r323k/EVIDENCE_R323K.md；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。

## 第 323 轮 R323L 静态本体收口
- 两问：三个 MapSeedClass vfunc 体是否有字节级参数形态与 helper 字段差异；三个虚表安装体是否可由非虚表调用集和锚点区分。判词 H1/H1。
- 卡 A：三体行数 185/185/120，E8 直接调用 25/25/14；helper 精确调用点 0x5275c0 x16、0x5276d0 x16、0x40e320 x2、0x7c8d20 x2；参数形态、栈偏移与 helper 首字段偏移两两不同。
- 卡 B：安装体行数 55/24/34，调用集对称差 5/8/3；0x5956ec push 0x82ba48 对应 D:\ra2mdpost\MapGen.cpp，B/C 栈偏移为 0x8/0xc 与 0xc/0x14。
- 免费执行 1962 wait 28 轮 7.40 分、1963 wait 8 轮 1.78 分，均申请 80 轮且无 OVERTIME；主会话规则 D 27/27 PASS。
- 证据 _r323l/EVIDENCE_R323L.md；先归档最早两段；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。
## 第 323 轮 R323M 静态本体收口
- 两问：三个 MultiplayerBattleTeam vfunc 体是否字节级可区分；三个 MapSeedClass vfunc 体除四个主导 helper 外的剩余 callee 是否有共享与独有区分。判词 H1/H1。
- 卡 A：三体严格 ret 界 0x5c10d0 至 0x5c10eb、0x5c1090 至 0x5c109f、0x5c10b0 至 0x5c10bf，行数 11/6/6，E8 目标 0x5d8c80 加 0x7c8b3d、0x5d8c90、0x5d8cb0，栈偏移 +8/+4/+4；卡面父类 vfunc 笔误 0x5c8c90/0x5c8cb0 由 symbols.json 更正为 0x5d8c90/0x5d8cb0。
- 卡 B：MapSeedClass 三体 E8 调用 25/25/14，排除四 helper 后剩余 14 目标（共享 8、独有 6），入口 16 字节前缀 13 种，首栈偏移 7 种，vfunc 命名命中 0；负控 B 假设假地址 0x599999 实为有效行，执行员如实报 FAIL。
- 免费执行 1965 wait 23 轮 2.83 分、1966 wait 11 轮 2.72 分，均申请 80 轮且无 OVERTIME；主会话规则 D 58/58 PASS。
- 证据 _r323m/EVIDENCE_R323M.md；先归档最早两段；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。

## 第 323 轮 R323N 静态本体收口
- 两问：六个单 body 独有 MapSeedClass 直接 callee 是否字节级可区分；三个 MultiplayerBattleTeam vfunc 与两个安装点是否有编码 E8/E9 或原始 LE32 字面入边。判词 H1/H2。
- 卡 A：六体严格 ret 界行数 21/80/14/42/31/17，首栈偏移 0x18/0x1c/无/0xc/0xc/0x8，入边参数装载形态 6 种，vfunc 命名命中 0；rel32 零分歧。
- 卡 B：五目标编码 E8/E9 入边与原始字面操作数引用全部为 0，全表 71538 条 E8/E9 解码与 PE 复核零分歧；三 vfunc 具名、两安装点不具名。
- 免费执行 #1968 wait 37 轮 5.33 分、#1969 wait 14 轮 2.72 分，均申请 80 轮且无 OVERTIME；主会话规则 D 68/68 PASS。卡 A 报告 0x7c91d0 有两处入边，已按真实数据记录；卡 B 执行员自修 rel32 字节序后 mismatch 归零。证据 _r323n/EVIDENCE_R323N.md；先归档最早两段；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。
## 第 323 轮 R323P 静态本体收口
- 两问：0x528e00 与 0x7c91d0 的首个 ret 是否终止线性例程；0x7ee258 的 LE32 写入与安装点邻域是否存在寄存器间接分派点。判词 H1/H2。
- 0x528e00 首 ret 0x528ec4，后有 ret 0x528ef9 与 4 个 E8；0x7c91d0 首 ret 0x7c9229，后有 ret 0x7c9258、0x7c92cd 与 21 个内部跳转。256 字节窗口重复 8 字节 gram 分别为 2 与 1，严格体内均为 0。
- 0x7ee258 操作数与 LE32 命中均仅 0x5c1024、0x5c1067 两处 mov dword ptr [esi], 0x7ee258；邻域 124 行，call 全为 e8，唯一 jmp 为 eb02，寄存器间接点 0，静态路径不成立。
- 免费执行 1971 18 轮 4.52 分、1972 19 轮 3.95 分，均申请 80 轮且无 OVERTIME；主会话规则 D 41/41 PASS。执行员 1971 原样控制 2/5 并如实报告三项卡片前提偏差，复算逐项确认。
- 看板当前 251 行未达归档阈值；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323p/EVIDENCE_R323P.md。
## 第 323 轮 R323Q 静态本体收口
- 两问：0x528e00 与 0x7c91d0 首 ret 后的 E8 调用和内部跳转是否共享尾块；0x5c0000 至 0x5c2000 内已知虚表写入邻域是否有寄存器间接分派点。判词 H2/H1。
- 0x528e00 首 ret 0x528ec4 后 4 个 E8 目标为 0x528e00、0x7b5440 两次、0x7b7140，rel32 与 PE 字节零分歧；0x7c91d0 首 ret 0x7c9229 后无 E8、17 个严格内部跳转、13 个不同目标，调用集与跳转集交集及跨体包含均为 0。R323P 的 21 跳为不同口径。
- 954 个已知虚表中 18 个在 0x5c0000 至 0x5c2000 有 42 个 LE32 store site，10 个邻域有严格寄存器间接 call 或 jmp；0x7ee258 仍为 0，仅有裸相对 jmp eb02，说明 R323P 的零间接是该类特有而非普遍现象。
- 免费执行 1974 25 轮 4.98 分无 OVERTIME，1975 26 轮 13.68 分有 OVERTIME，均申请 80 轮；主会话规则 D 41/42 PASS，唯一 FAIL 为卡片 NEG_A 前提 0x528e01 实为真实行，执行员如实报告。
- 看板 257 行未达归档阈值；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323q/EVIDENCE_R323Q.md。
## 第 323 轮 R323R 静态本体收口
- 两问：0x7c91d0 首 ret 后 13 个跳转目标是否与 0x7c9258、0x7c92cd 构成同一弱连通控制流分量；0x5c0000 至 0x5c2000 内有间接点的十个虚表其 store 与间接点是否同基址且同严格体。判词 H2/H2。
- 卡 A：窗口 112 行、三处 ret、17 个首 ret 后跳转、13 个不同目标；跳转图 112 节点 28 边 84 分量，两个后续 ret 均为单点分量且与所有跳转目标不同分量，前向顺序到达不构成连通证据。
- 卡 B：10 虚表 30 个 store、15 个间接点、32 个邻域配对，零配对同时满足同基址与同严格体；0x7e1668 store esp 对间接 edx、0x7ee27c store edi 对间接 eax 为典型，静态不支持构造-分派路径。
- 免费执行 1977 14 轮 2.33 分无 OVERTIME，1978 30 轮 9.38 分有 OVERTIME，均申请 80 轮；主会话规则 D 37/37 PASS，正控字节订正后全过。
- 已先归档最早两段至 BOARD_ARCHIVE；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323r/EVIDENCE_R323R.md。
## 第 323 轮 R323S 静态本体收口
- 两问：0x7c91d0 首 ret 后 13 个跳转目标在条件跳转取双边的有向语义下能否到达 0x7c9258、0x7c92cd；邻近间接点的十个虚表是否存在同一严格体内 mov/lea 显式别名。判词 H1/H1 与 H2B。
- 卡 A：窗口 112 行、132 条有向边、13 个目标；26 个目标-返回对中 23 个可达，12 个目标到达 0x7c9258、11 个到达 0x7c92cd，仅 0x7c92c6 不到 0x7c9258；R323R 弱分量 H2 保留为不同统计口径。
- 卡 B：18 个有 LE32 store 的虚表分为 10 个有严格间接点与 8 个零间接点；32 个配对中 9 个在同一严格体有显式别名，如 0x5c0651 esp/edx 与 0x5c1677 esi/eax；8 个零间接虚表的编码 E8/E9 入边为 0。
- 免费执行 1980 18 轮 3.35 分无 OVERTIME、1981 15 轮 3.38 分无 OVERTIME，均申请 80 轮；主会话独立复算 112/13/23/32/9/0 完全一致，控制 6/6 PASS。
- 已先归档最早两段至 BOARD_ARCHIVE；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323s/EVIDENCE_R323S.md。
## 第 323 轮 R324T 静态本体收口
- 两问：R323S 九个 alias 配对是否为真实 store_base 到 indirect_base 的寄存器重命名分派路径；0x7c91d0 窗口 23 个可达目标-返回对最短路径是否必须走条件跳转取边。判词 H2/H1。
- 卡 A：0x005c0651 是 memory store，0x005c0666 和 0x005c079e 是 edx 到 edi 反向寄存器移动，0x005c1677 是 memory load；九个配对 genuine 计数 0，R323S alias 仅同体偶然共现。
- 卡 B：112 行、17 跳、13 目标、132 边、26 对中 23 可达；7 对最短路径零 taken conditional 边，属布局驱动，其余 16 对必须取至少一条条件边。
- 免费执行 1983 17 轮 2.75 分、1984 21 轮 2.32 分，均申请 80 轮无 OVERTIME；主会话 Capstone 独立复算 0/26/23/7 一致，控制各 4/4 PASS。
- 无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r324t/EVIDENCE_R324T.md。
## 第 323 轮 R326V 静态本体收口
- 两问：0x7c9232 至 0x7c9258 路径三个谓词寄存器是否有窗口内前驱写入；160 个外部 vtable store 是否有同体目的槽到间接基址装载。判词 H1/H1。
- 卡 A：0x3000 字节前驱 3910 行，三个最近写入为 0x7c920b shr ecx,2、0x7c9234 inc edi、0x7c9235 dec ecx，均 arith-on-reg；582 个引用字节锚点零失败。
- 卡 B：160 store 分 44 目的操作数、85 ret 体；16 个同体精确装载，其中 9 个 store 在 load 之前，如 0x58e16c 到 0x58e24f 到 0x58e25c；近似未命中 2956，300 个引用锚点零失败。
- 免费执行 1989 13 轮 2.93 分、1990 15 轮 5.12 分，均申请 80 轮且无 OVERTIME；主会话独立复算全控 PASS，严格顺序复算 9。
- 看板 253 行未达归档阈值；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r326v/EVIDENCE_R326V.md。

## R323 / R327W - strict vtable span classification
- 主攻静态：16 个 R326V exact dest-to-base 匹配按地址顺序重分，9 strict / 7 loose。strict 四个不同 span 通过全部静态检验（0x59aa1f->0x59aaa2->0x59aaaf/0x59ac02，0x70960d->0x7096d7->0x7096e4/0x70975d），五个被无条件跳转或同槽覆盖击败。loose 七个全部 PRIOR_OTHER，零 PRIOR_VTABLE。
- 免费执行卡 1992/1993 各 30 轮、无 OVERTIME；主会话脚本复算 27 个 PE 锚点、1392706 行、两个哈希、16/9/7 计数全部 PASS，修正三处 lead 解析脚本错误后重跑。
- 产物 _r327w/EVIDENCE_R327W.md、lead_verify.py、lead_verify.out；未启动 gamemd.exe、未做整段 detail 扫描、未改门禁或 FACT_INDEX。## R323 / VPTR provenance and this-convention audit
- 本轮两问：0x59aa1f/0x70960d 的 0x7e4e78 store 是否可回溯到构造路径；四个存活间接调用是否使用 this-in-ecx 派发。判词 H1/H1。
- 卡 A：0x70960d 所在体入口到 store 无跳转，精确槽写、0x477be0 构造器调用与 lea ecx 对象指针成立，判 ENTRY_PATH_VPTR；0x59aa1f 体有三条前置跳转但不跳过 store，严格判 TEMPORARY_LOCAL。
- 卡 B：0x59aaaf、0x59ac02、0x7096e4、0x70975d 均有近邻 ecx 设置，edx 仅作 [edx+8] 或 [edx+0x3c8] 调用基址，无参数化使用，四处 THIS_DISPATCH。
- 免费执行卡 1996/1997 各申请 80 轮，实际 15/14 轮、4.55/2.90 分、无 OVERTIME；主会话独立复算全部通过并修正五处解析缺陷。
- 产物 _r323/EVIDENCE_R323_VPTR_THIS.md、_r323/lead/ruleD_recompute.py；证据文件零 CR/零反引号；未启动 gamemd.exe、未做整段 detail 扫描、未改门禁或 FACT_INDEX。
## R323S2 / 静态本体：虚表槽位与构造器同族写入
- 两问：0x7e4e78 是否可命名为具体 RTTI 类且 +8、+0x3c8 调用可定位；0x477be0 与另外两处 0x7e4e78 store 是否构成基类先写、派生类后写的静态同族证据。判词 H1/H1。
- PE 0x7e4e78 七槽与 symbols.json 的 ?$DynamicVectorClass@H 精确一致，+8 目标为 0x477e10、vfunc 索引 2；+0x3c8 对 0x7e4e78 与 0x7e4db8 均 OUT_OF_RANGE，不主张运行期目标。
- 0x477be0 在 0x477bf8 写 0x7e4db8，先于 0x477c0e 与 0x477c27 两个 ret；0x4779d9..0x477a65 与 0x477dab..0x477e0a 两体均有 ecx-to-esi 与先 0x7e4db8 后 0x7e4e78 的写入。
- 免费执行卡 1999 20 轮 3.57 分、2000 12 轮 2.73 分，均申请 80 轮且无 OVERTIME；主会话流式规则 D 复算全部 PASS。
- 看板 200+7=207 行，无需归档；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323/EVIDENCE_R323S2.md。
## R323S3 / 静态本体：双 store 路径与剩余构造器同族核验
- 两问：0x66a9d6 与 0x66af05 的 0x7e4e78 store 是否互斥分支；0x4887b1/0x5c14e1/0x5c150b/0x6f43d1 是否具构造器同族配对写入。判词 H2/H2。
- 卡 A 复算：共同 ret 体 0x6691ce..0x66b8ee，两 store 之间 38 个 diverting branches 全部在 0x66af05 前重汇合，0 个逃逸；同体 dword ptr [ebx] 写四处，静态地址序为 0x66a9d6、0x66a9dc、0x66af05、0x66af0b。
- 卡 B 复算：四个剩余 store 均有干净 ret 边界，但先 0x7e4db8 后 0x7e4e78 配对写入为 0；全表 0x7e4db8 命中 101、0x7e4e78 命中 26；0x7e4e78 七槽与 symbols.json 的 ?$DynamicVectorClass@H 精确一致。
- 严格体校正：0x477be0 自身 ret 界内只有 0x7e4db8 写入、无 0x7e4e78 写入；0x4779d9 与 0x477dab 保持配对模式。
- 免费执行卡 2002 69 轮 9.52 分带 OVERTIME、2003 12 轮 4.18 分无超时，均申请 80 轮；主会话规则 D 流式复算 18 项全 PASS。
- 看板 199+6=205 行，无需归档；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323/EVIDENCE_R323S3.md。
## R323S4 / 静态本体：0x477be0 直接被调用体与共同体调用点槽位
- 两问：0x477be0 缺失的 0x7e4e78 是否来自直接被调用体；0x66a9d6/0x66af05 共同体的调用点及两组配对写入是单槽两阶段还是两对象槽。判词 H2/H2。
- 卡 A 复算：0x477be0 严格 ret 体 0x477be0..0x477c0e 零直接调用，只有 0x477bf8 的 0x7e4db8；分支尾 0x477c15 调用 0x7c8e17，该体零 vtable store；对照 0x4779d9/0x477dab 在严格体内联写 0x7e4e78。
- 卡 B 复算：两调用点 0x52d132/0x668f56 均到 0x6691e0；四处写入基址 EBX 来自 ESP，调用者 this 与压入参数不同；父槽偏移 ESI+0x6cc 与 ESI+0x734；0x7e4e78 与 0x7e4dd8 映射不同符号类。
- 免费执行卡 2005 38 轮 5.88 分、2006 16 轮 3.82 分，均申请 80 轮且无 OVERTIME；主会话规则 D 流式复算 24/24 PASS。
- 看板 206+5=211 行，无需归档；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323/EVIDENCE_R323S4.md。
## R323T / 静态本体：父槽 vptr 调用对等与下游 ret 闭包
- 两问：0x6cc 与 0x734 父槽是否有各自 vptr 初始化对等；0x477be0 下游直接 E8 闭包是否补写 0x7e4e78。判词经规则 D 纠正为 H1/H2。
- 卡 A 纠正：0x665fe8 与 0x66607d 为两个不同 call 0x477be0，分别紧邻 0x665ff9 的 ESI+0x6cc 与 0x66608e 的 ESI+0x734 写入，均在父体 0x665647..0x667a26；执行卡 H2 口径过窄，主会话复算 24/24 PASS 后改判 H1。
- 卡 B 维持：执行卡与审计卡的直接 E8 可达闭包均无 0x7e4e78 store、无同基址配对；主会话规则 D 32/32 PASS。
- 免费执行卡 2008 38 轮 7.83 分、2009 20 轮 7.00 分，审计卡 2010 18 轮 4.27 分，均申请 80 轮且无 OVERTIME。
- 看板 212+5=217 行，无需归档；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323/EVIDENCE_R323T.md。
