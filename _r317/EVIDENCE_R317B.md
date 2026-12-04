# R317 静态本体证据收口（第二轮，task 1917/1918/1919/1920）

## 待回答问题与区分判据

1. Q1（Card A）：0x87cb98/0x87cb9c/0x87cba4 是否有代码内立即数写者，使 12 字节记录阈值可静态配置。判据：全 TSV 精确操作数 token 读写分类 + PE 节区 raw/virtual 定性 + 原始 LE32 命中验证。
2. Q2（Card B）：回调 setter 0x7d06be 是否可经静态间接路由到达，0x7d1063/0x7d33df 是否为其安装包装。判据：E8/E9 与 raw LE32 物化计数 + 两个包装体的严格 ret 界定与门控全局。
3. Q3（Card C）：三处 0x140 分配是否属同一对象类型与同一调用路径。判据：严格 ret 界定函数体、入口直接调用者、push 后立即调用目标与页内其他 push 立即数。

## 实测结论

- Q1：H2。0x87cb98/0x87cb9c/0x87cba4 精确操作数命中分别为 4/4/3，全部是 mov 读取，写入 0 处。伪邻位 0x87cb99/0x87cb9d/0x87cba5 精确命中均 0。三地址 RVA 分别为 0x47cb98/0x47cb9c/0x47cba4，落在 .data raw-backed 区，文件偏移同 RVA。原始 LE32 命中 4/4/3，均位于 0x7d4b11 等位移字节内部，capstone 验证零指令起点、零 TSV 行起点。
- Q2：H2。0x7d06be 直接 E8/E9 xref 0、raw LE32 命中 0。0x7d1063 与 0x7d33df 体首分别 e880f6ffff / e804d3ffff 直接调用 thunk 0x7d06e8；门控在调用点之前的 0x7d1059 与 0x7d33d5，均 cmp dword ptr [0xb782c4], 0。0xb782c8 精确命中 4 次，唯一写 0x7d06d2 a3c882b700，伪邻位 0xb782c5/0xb782c9 均 0。
- Q3：H1。三处 push 0x140 字节均为 6840010000，分别后接 0x595d11/0x595d7d/0x595de0 的 E8 调用 0x7c8e17；中间仅有栈/寄存器设置（0x595d09 mov dword ptr [esp+0x2c], 0）。三者同处严格 ret 界定体 [0x595cd3, 0x595fa7)，257 行解码指令，恰有 3 次 push 0x140，另一个 push 立即数为 0x82bb0c。体入口 0x595ce0 唯一直接调用者 0x596274。0x7c8e17 的 E8 调用总数 2832，E9 为 0；伪目标 0x7c8e18/0x7c8e16 零 xref。

## 关键行

| 地址 | 字节 | 指令 | 含义 |
|---|---|---|---|
| 0x7d4b0f | 8b0d98cb8700 | mov ecx, dword ptr [0x87cb98] | A 全局读 |
| 0x7d4b15 | a19ccb8700 | mov eax, dword ptr [0x87cb9c] | A 全局读 |
| 0x7d48de | 8b0da4cb8700 | mov ecx, dword ptr [0x87cba4] | A 全局读 |
| 0x7d06be | 56 | push esi | setter 体首，零 xref |
| 0x7d06d2 | a3c882b700 | mov dword ptr [0xb782c8], eax | 槽唯一写 |
| 0x7d1063 | e880f6ffff | call 0x7d06e8 | 兄弟消费者 |
| 0x7d33df | e804d3ffff | call 0x7d06e8 | 兄弟消费者 |
| 0x595d04 | 6840010000 | push 0x140 | 第一处固定尺寸 |
| 0x595d11 | e801312300 | call 0x7c8e17 | A tail |
| 0x595cd2 | c3 | ret | body 前界 |
| 0x595fa7 | c3 | ret | body 后界 |

## 子代理与复算

- 免费执行 1917（R317C_RECORDLIFE，magpie-anthropic/work/cn:hy4flash-free，申请 80 轮）：40 轮、317 秒、5.28 分，无 OVERTIME，判 H2，交付 cardA/evidence.py、result.txt、SUMMARY_A.md。
- 免费执行 1918（R317C_INSTALLER，同模型，申请 80 轮）：17 轮、224 秒、3.73 分，无 OVERTIME，判 H2，交付 cardB/evidence.py、result.txt、SUMMARY_B.md。
- 免费执行 1919（R317C_A140CALLERS，同模型，申请 80 轮）：19 轮、254 秒、4.23 分，无 OVERTIME，判 H1，交付 cardC/evidence.py、result.txt、SUMMARY_C.md。
- 免费审计 1920（R317_AUDIT，同模型，申请 80 轮）：10 轮、281 秒、4.68 分，无 OVERTIME，三卡均 AGREE（6/6、6/6、9/9），控制 5/5 PASS，交付 audit/audit.py、result.txt、AUDIT.md。
- 主会话规则 D 脚本 _r317/lead/ruleD.py 单遍流式 TSV 独立复算 SHA、行数、PE 节区、token、读写分类、raw LE32、E8/E9、门控、ret 界定体与全部正负控制，33 项 PASS、0 FAIL；初次运行发现主会话脚本自身 8 处节区偏移与 xref 口径缺陷，修正后复算通过，执行卡与审计结论未变。

## 纪律

静态只读；未启动 gamemd.exe；未对整段 .text 开启 md.detail=True；未写动态值；未改门禁、FACT_INDEX 或既有仓库文件；收口时确认无孤儿进程。
