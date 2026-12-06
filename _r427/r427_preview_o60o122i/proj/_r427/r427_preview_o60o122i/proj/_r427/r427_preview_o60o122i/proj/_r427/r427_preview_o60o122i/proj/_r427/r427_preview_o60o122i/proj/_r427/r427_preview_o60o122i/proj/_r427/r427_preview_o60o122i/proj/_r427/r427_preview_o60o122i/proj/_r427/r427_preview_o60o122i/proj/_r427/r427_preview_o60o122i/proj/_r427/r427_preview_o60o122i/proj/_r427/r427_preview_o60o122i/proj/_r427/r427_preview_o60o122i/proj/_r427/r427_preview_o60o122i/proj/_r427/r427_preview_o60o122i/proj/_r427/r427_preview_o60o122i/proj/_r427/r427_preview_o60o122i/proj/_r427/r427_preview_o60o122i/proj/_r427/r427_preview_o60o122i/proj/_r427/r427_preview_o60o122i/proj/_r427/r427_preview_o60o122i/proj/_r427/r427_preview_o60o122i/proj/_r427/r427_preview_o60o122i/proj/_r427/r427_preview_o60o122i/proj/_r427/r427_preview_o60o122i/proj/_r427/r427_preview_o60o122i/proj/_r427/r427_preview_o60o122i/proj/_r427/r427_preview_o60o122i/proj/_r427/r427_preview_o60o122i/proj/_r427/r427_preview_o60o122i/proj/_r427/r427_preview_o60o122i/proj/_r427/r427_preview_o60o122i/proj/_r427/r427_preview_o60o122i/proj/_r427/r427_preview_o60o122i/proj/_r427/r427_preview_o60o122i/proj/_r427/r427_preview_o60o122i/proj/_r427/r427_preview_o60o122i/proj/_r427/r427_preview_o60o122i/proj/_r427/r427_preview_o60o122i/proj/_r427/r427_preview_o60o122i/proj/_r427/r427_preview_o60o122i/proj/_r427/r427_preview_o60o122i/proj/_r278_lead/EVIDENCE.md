# R278 证据索引（gamemd.exe 静态本体 · SidebarClass 单例 0x87f7e8 + 网格元素矩形语义 + 可见行数闭式）

开局问题：R281 遗留「原点数组 0x880d4c / 0x880d50 的写入者、长度与初值」。
判别观察：① 若为独立全局数组，须有对这两个绝对地址的写站点且长度 >4；② 若为某对象第 0 条记录的字段，则 0x87f7e8+0x1544+0x20 应精确落在 0x880d4c 且写站点呈「基址寄存器 + 0xf94 步进」形态；③ 若 0x87f7e8 是单例，则 0x6a4e60 的 this 必等于它。

## 脚本（全部带正反控）
| 脚本 | 作用 | 结果 |
|---|---|---|
| m01_singleton.py | 单例链四层 ecx / 记录几何 / 元素索引链 / 可见行数除数 / 渲染器常量 | 98 PASS / 0 FAIL（b6f0c9a6e8a14ca8） |
| m02_gridelem.py | 元素类 RTTI / 0x6a4dc0 静态构造 240 元素 / 命中测试字段 / 渲染 60 列 | 40 PASS / 0 FAIL（8a53de50edc3c23f） |
| m03_origin.py | rec+0x20/+0x24 写者与四记录同值 / 0xb0b4f4 与 0xb0b4f8 生产式 | 33 PASS / 0 FAIL（709a578abc31173b） |
| m04_rectreaders.py | 槽 32 命中测试与 0x4e15c0 重叠测试读宽高 / 记录 +0x54 计数 | 24 PASS / 0 FAIL（bbb06b728b6720bf） |
| m05_nform.py | N 闭式（[0x886f94] 相消）/ 0x45 恒等式正反控 | 28 PASS / 0 FAIL（a9af5002bd054c44） |
| cardA.py / cardA.txt | 执行卡 A：0x87f7e8..0x884b7c 操作数普查 4733 站点 / 99 唯一偏移 | 12 PASS / 0 FAIL |
| cardB.py / cardB.txt | 执行卡 B：填充两层上界 / 0xb07e80 的 27 处命中分布 | 38 PASS / 0 FAIL |
| audit/auditC.py / auditC.txt | 跨家族只读审计 | CONFIRMED 10 / REFUTED 0 / UNDETERMINED 1 |

## 关键数字（全部实测）
- 0x87f7e8 + 0x1544 = 0x880d2c（记录 0）；步长 0xf94；4 条尾 = 0x884b7c = 0x87f7e8 + 0x5394。
- 记录 0 的 +0x20 = 0x880d4c、+0x24 = 0x880d50；两地址在全 .text 操作数命中各 1 处且均为读，0 处写。
- 单例链：0x40d190 → 0x40d195 call 0x5bda40 → 0x5bda43 call 0x692290 → 0x692293 call 0x6cfe20 → 0x6cfe2b call 0x6a4e60；三段调用点之间 ecx 写者各 0。
- 虚表 0x7f3058：RTTI .?AVSidebarClass@@、numBase 8。
- 0xb07e80 静态构造：240 元素 × 0x38 = 0x3480；构造指针登记 .data 初始化表 0x814b00。
- 元素类 0x7f2fcc：.?AVSelectClass@StripClass@SidebarClass@@、numBase 4、34 槽。
- 命中测试 0x4e13f0 = 元素虚表槽 32，全镜像 20 处引用。
- 元素 +0x14 = 0x3c = 60（宽）、+0x18 = 0x30 = 48（高）。
- 填充下标 = 60·r + 2·v + i，每记录写 2N 个元素；渲染遍历 60 列。
- 0xb0b4f8 = [0x886f94] + 0x45（两条分支同值）⇒ N = ([0x886f9c] − 0x4c − e)/50，e = 0x1a 或 0x12。

## 交付备注
- 三张子代理卡的 dispatch 输出被 `tail -3` 截断，任务号与实测轮次未落盘；三卡产物（cardA/cardB/auditC）均已在盘上完整收尾，结论由主会话复算。
