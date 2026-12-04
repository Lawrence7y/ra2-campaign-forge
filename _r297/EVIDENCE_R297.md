# R297 静态本体证据 — 回调槽 0xb782c8 写者枚举、分发器调用点与 S3 回路 ABI 依赖

## 0 本轮问题与判据

R296 留下一个 ABI 依赖：S3 回路 0x7d3394-0x7d33e9 内 0x7d06e8 的 call eax 取自全局槽 0xb782c8，静态不可解析，结论依赖该回调保持 ebx。

Q1：槽 0xb782c8 的全部写入点能否从静态语料枚举，写者及其直接 callee 是否 ebx-clean？H1 单一写入点、写者 ebx-clean；H2 多写者或写者破坏 ebx。
Q2：S3 回路所有调用（含直接调用与间接调用）能否静态证明不破坏 ebx？H1 直接调用部分可证，且正控能检测非零 ebx 写；H2 不能。
Q3（主会话追加）：Card A 的推理是否成立，即写者函数 ebx-clean 是否蕴含被安装回调 ebx-clean？

判据：全 TSV 单次流式扫描得到 0xb782c8 与 0x7e1278 的全部引用集合、写者函数窗口、三个 dispatcher caller、S3 回路 30 条指令的 ebx 写计数、PE 字节锚点及 +1 负控、正控循环 0x4072ea-0x407300 的 ebx 写计数。

语料：insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e（1392706 行）；gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase 0x400000，.text RVA 0x1000 文件偏移 0x1000（即 fileoff = VA - 0x400000）。全程仅流式 TSV 与有界 PE seek；未启动 gamemd.exe，未对整段 .text 开 detail 反汇编，无孤儿进程。

## 1 执行卡与审计

| 卡 | 任务号 | 模型 | 实际轮次 | 交付物 | 结论 |
|---|---|---|---|---|---|
| A | 1557 | work/cn:hy4flash-free | 22 轮 / 190 秒（申请 80，无 OVERTIME） | _r297/cardA/{evidence.py,result.txt,SUMMARY_A.md} | 槽唯一写者 0x7d06d2，写者函数与两个直接 callee ebx-clean，H1 |
| B | 1558 | work/cn:hy4flash-free | 24 轮 / 367 秒（申请 80，无 OVERTIME） | _r297/cardB/{evidence.py,result.txt,SUMMARY_B.md} | S3 回路 30 指令 0 ebx 写，直接 callee 部分 H1，间接调用未解析 |
| 审计 | 1559 | work/cn:deepseek-v4.1-flash | 41 轮 / 656 秒（申请 50 分钟预算，标记 OVERTIME） | wait 回收文本与 _r297/audS297R22/{AUD_S297R22.txt,aud.py} | P2 INVALID，P7 UNRESOLVED，IAT 命名与 PE 锚点勘误 |

result.txt sha256：A=60c4a58cc2ed27d2d65fbeddaffba33516a518473c30cd96bc934a29ee9c1fe6，B=6fe70de7c767067202538de47edf168017ee3563aaa831d3574dac99a25ebca1（两者与 SUMMARY 中记载一致）。审计产物 AUD_S297R22.txt sha256 01b712cc34fea4de，aud.py sha256 62519373982f08da。

## 2 Q1：槽 0xb782c8 只有一处写入，写者函数 ebx-clean

全 TSV 中 0xb782c8 恰好 4 条引用，全部集中在 0x7d06ca-0x7d06e8：

- 0x7d06ca mov esi,[0xb782c8]：保存旧值
- 0x7d06d2 mov [0xb782c8],eax：唯一写入
- 0x7d06e2 mov eax,[0xb782c8]：getter
- 0x7d06e8 mov eax,[0xb782c8]：dispatcher 入口

写者函数 0x7d06be-0x7d06e1：push esi；push 9；call 0x7cd9f5；mov eax,[esp+0xc]；保存旧槽值到 esi；写槽；call 0x7cda56；pop esi；ret。该函数与两个直接 callee（0x7cd9f5 前 37 条指令、0x7cda56 前 7 条指令）均无 ebx 写。PE 锚点：0x7d06d2=a3c882b700e87ad3ffff598bc6595ec3（+1 负控 c882b700...），0x7d06f5=ffd085c05974046a0158c333c0c3568b（+1 负控 d085c059...），均匹配。

PE 0x7cda56 的 16 字节实测为 558bec8b4508ff3485a8c28700ff15ec，与 result.txt 一致。SUMMARY_B.md 写作 558bec8b4508ff3485a8c28700008d 系手写摘要笔误，不影响 result.txt 证据链，记为此处勘误。

## 3 Q2：S3 回路直接调用部分成立，存在两处未解析间接调用

Card B 枚举 S3 回路 0x7d3394-0x7d33e9 恰 30 条指令，ebx 写 0，调用 5 次：

- 0x7d33a5 call 0x7cd9f5：直接，callee 入口段 37 指令 0 ebx 写
- 0x7d33ab call 0x7cfb13：直接，callee 入口段 256 指令 18 ebx 写，但 0x7cfb24 push ebx 早于全部写，窗口内有 9 处恢复候选且无 ret，不做逐 ret 完全证明
- 0x7d33b4 call 0x7cda56：直接，callee 入口段 7 指令 0 ebx 写
- 0x7d33c9 call dword ptr [0x7e1278]：间接，Card B 未解析
- 0x7d33df call 0x7d06e8：直接，callee 入口段 11 指令 0 ebx 写

正控 0x4072ea-0x407300：12 指令闭环，0x4072f0 mov ebx,[esi+8]，同方法检测到 1 次 ebx 写。方法对回路内 ebx 写敏感。PE 锚点四处实测均匹配（0x7cd9f5=558bec8b450856833c85a8c28700008d，0x7cfb13=558bec83ec14a1948bb7008b15988bb7，0x7cda56=558bec8b4508ff3485a8c28700ff15ec，0x7d06e8=a1c882b70085c0740fff742404ffd085）。

主会话独立扫描 slot 0x7e1278 得 6 处引用，全部为 call/jmp 间接，无 TSV 内写入。审计员 1559 通过 PE 导入目录将其命名为 KERNEL32!HeapAlloc，主会话用 pefile 复算确认：desc KERNEL32.dll name HeapAlloc，IAT VA 0x7e1278 落在 .rdata（RVA 0x3e1000，PtrRaw 0x3e1000，fileoff=VA-0x400000）。因此 0x7d33c9 实际调用 HeapAlloc(hHeap=[0xb78b9c], size=8, esi)，而非不可知间接调用。

7c94b3 call [0x7e1278]；7cf78c call [0x7e1278]；7cfe78 call [0x7e1278]；7d0ffa call [0x7e1278]；7d33c9 call [0x7e1278]；7dce68 jmp [0x7e1278]。IAT 槽无写入点符合导入表语义，其目标由 PE 导入目录静态命名，不需要运行期值。

## 4 Q3：Card A 推理的逻辑边界（主会话判定）

Card A 的结论 H1 依赖一个不成立的前提：写者函数与直接 callee ebx-clean 并不约束被写入槽的运行时值。写入值来自 [esp+0xc] 的调用者实参，不是静态地址；间接调用 0x7d06f5 call eax 的真实目标未静态枚举。因此 R296 的 ABI 依赖对 0xb782c8 回调部分仍为 UNRESOLVED。Card A 正确证明了写者集合唯一与写者函数 ebx-clean，但其关于回调 ebx 保持的推论 INVALID。审计员 1559 独立判定 P2 INVALID，主会话规则 D 复算确认（_r297/audit_recompute_out.txt，sha256 0be0cb83845e0c81fddf24e76257668365e0fa7fc4696ae08c5deb87da7668ad）。审计员同时指出 Card A 把 0x7d0681..0x7d06e1 称作函数体不准确：0x7d067c..0x7d0680 是 pop edi/esi/ebx; leave; ret 的前函数尾声，0x7d0681..0x7d06bc 是 15 个 push -k; jmp 0x7d06bb 的薄壳，真实 setter 入口是 0x7d06be。主会话逐行复算确认。

## 5 dispatcher 调用点（主会话独立复算）

TSV 中 call 0x7d06e8 恰好 3 处：0x7c9461（S1 函数）、0x7d1063（S2 函数）、0x7d33df（S3 函数）。这说明 R296 的 ABI 依赖覆盖全部三个比较点，而非 S3 独有。0x7d06be 的静态引用在 TSV 中仅 1 处即其自身的 push esi 解码行，无调用者，推断通过表或间接调用注册，不在本轮静态枚举范围内。

主会话规则 D 复算输出：_r297/lead_recompute_out.txt，sha256 806e1e5952cf0dce82ae0bb7f98360a394f76226a5e095612e89053006fa4a6a；审计复算输出：_r297/audit_recompute_out.txt，sha256 0be0cb83845e0c81fddf24e76257668365e0fa7fc4696ae08c5deb87da7668ad。

## 6 未取得与边界

- 0xb782c8 运行期安装的回调地址及 0x7d06f5 call eax 的落点：静态不可枚举，归 win-main 动态取证
- 0x7e1278 已由 PE 导入目录命名为 KERNEL32!HeapAlloc，不再是未解项；运行期 hHeap 与分配结果归 win-main 动态取证
- 0x7cfb13 逐 ret 的 EBX 保存恢复：审计员发现 0x7cfe19 pop ebx 在 0x7cfe1b ret 之前，主会话复算确认 0x7cfb24 push ebx 与 0x7cfe19 pop ebx 配对，18 次 ebx 写均在 push 之后、pop 之前；Card B 因 256 指令窗口止于 0x7cfde7 未覆盖 pop，属窗口边界保守，不是方法错误
- 写者函数 0x7d06be 的调用者：TSV 无直接引用，需表驱动或间接分析
- .detour 段（0x793000 起 0x3000 字节）在 insn.tsv 中 0 行解码（最大已解码地址 0x7e038c），装载期是否改写槽位无法从本语料判定，归 win-main 动态取证
- setter 0x7d06be 全镜像 0 处直接调用/立即数引用，注册者可能在可见镜像外，静态不可枚举
- 镜像内槽 0xb782c8 初值为 0，且唯一写者的调用者不可见，因此 S2/S3 循环 ebx 安全在可见镜像内为空真；一旦镜像外有写者装入回调，ebx 存活性取决于该回调
- 未新增 FACT_INDEX 条目，未改门禁；证据按证据标准落 _r297/ 供后续版本目录与指针流程使用
