# R266 卡 A 执行报告（hy4flash-free）

输入文件：/home/t628/projects/ra2-campaign-forge/_r265/work_A/full_text.asm
输入规模：69543320 字节，1401556 行
输入 sha256：5935356b2914d90baeaeb0d8ea5198961976118526b37d341ab72f06d4046c70
完整证据：_r266/work_A/census_A.txt
扫描脚本：_r266/work_A/census_A.py

结论先行：

- 8 个表中对象各有且仅有 1 个 0x401000 构造站点；第 9 个对象 0x87e1b8 有 0 个构造站点，但有 3 次 mov ecx,0x87e1b8，均不构成 mov ecx,imm 后接 call 0x401000。
- 卡面称为 8 个连续 mov ecx,imm + call 的描述与反汇编原文不一致。实际布局是 mov ecx,A；c7 05 写槽 B；call 0x401000。也就是说写入槽的 B 与正在构造的 A 是错位交错的。
- 槽序不是地址序的恒等映射。按对象地址升序的槽索引序列是 0,4,7,3,2,1,5,6。
- 槽 i 与槽 i+4 成对假设只得到部分支持：混排统计中 (i,i+4) 命中 12 次，其它配对 60 次；如果剔除两个读全 8 槽的函数，命中只剩来自 0x720590 的 (2,6) 和 0x75230a、0x752af5 的 (1,5)，不是完整 4 对结构。
- 0x1000 平移对象地址的 ctor 反控为全 0；但平移槽地址的反控失败，因为 0x87f73c..0x87f758 本身就是其它真实全局变量区域，出现 9 个写点，不能作为空白反控。
- 结构位移只能证明对象至少 0x54 字节，不证明 0x78 字节；0x78 与已见位移兼容。

## 1 九个对象的 ctor 站点普查

扫描口径：mov ecx,imm 后两条指令内出现 call 0x401000 即计为构造站点。采用该口径是因为 objdump 把一个 10 字节 c7 05 写槽指令拆成两行，且 8 组站点中除第一组外都在 mov ecx,imm 与 call 0x401000 之间插入了一条 c7 05。

- 0x87e1b8：ctor_sites=0，unique=no，call_target_hits=0，mov_ecx_hits=3
- 0x87e2c0：ctor_sites=1，unique=yes，call_target_hits=0，mov_ecx_hits=1
    mov 0x406b1f，字节 b9 c0 e2 87 00，mov ecx,0x87e2c0
    call 0x406b24，字节 e8 d7 a4 ff ff，call 0x401000
- 0x87e340：ctor_sites=1，unique=yes，call_target_hits=0，mov_ecx_hits=1
    mov 0x406b65，字节 b9 40 e3 87 00，mov ecx,0x87e340
    call 0x406b74，字节 e8 87 a4 ff ff，call 0x401000
- 0x87e3c0：ctor_sites=1，unique=yes，call_target_hits=0，mov_ecx_hits=1
    mov 0x406ba1，字节 b9 c0 e3 87 00，mov ecx,0x87e3c0
    call 0x406bb0，字节 e8 4b a4 ff ff，call 0x401000
- 0x87e450：ctor_sites=1，unique=yes，call_target_hits=0，mov_ecx_hits=1
    mov 0x406b51，字节 b9 50 e4 87 00，mov ecx,0x87e450
    call 0x406b60，字节 e8 9b a4 ff ff，call 0x401000
- 0x87e4e0：ctor_sites=1，unique=yes，call_target_hits=0，mov_ecx_hits=1
    mov 0x406b29，字节 b9 e0 e4 87 00，mov ecx,0x87e4e0
    call 0x406b38，字节 e8 c3 a4 ff ff，call 0x401000
- 0x87e578：ctor_sites=1，unique=yes，call_target_hits=0，mov_ecx_hits=1
    mov 0x406b3d，字节 b9 78 e5 87 00，mov ecx,0x87e578
    call 0x406b4c，字节 e8 af a4 ff ff，call 0x401000
- 0x87e5f8：ctor_sites=1，unique=yes，call_target_hits=0，mov_ecx_hits=1
    mov 0x406b8d，字节 b9 f8 e5 87 00，mov ecx,0x87e5f8
    call 0x406b9c，字节 e8 5f a4 ff ff，call 0x401000
- 0x87e6a0：ctor_sites=1，unique=yes，call_target_hits=0，mov_ecx_hits=1
    mov 0x406b79，字节 b9 a0 e6 87 00，mov ecx,0x87e6a0
    call 0x406b88，字节 e8 73 a4 ff ff，call 0x401000

所有 9 个对象作为 call 目标地址出现次数均为 0。

## 2 八个槽的全部读写点聚合

按槽聚合总数：

| 槽索引 | 槽地址 | 总引用点 | 读点 | 写点 | mov ecx/edx,DWORD PTR ds:... 装载 | 其它读形态 |
|---:|---|---:|---:|---:|---:|---:|
| 0 | 0x87e73c | 6 | 4 | 2 | 4 | 0 |
| 1 | 0x87e740 | 10 | 9 | 1 | 9 | 0 |
| 2 | 0x87e744 | 9 | 8 | 1 | 8 | 0 |
| 3 | 0x87e748 | 9 | 8 | 1 | 7 | 1，0x405b91 mov eax,ds:0x87e748 |
| 4 | 0x87e74c | 5 | 4 | 1 | 4 | 0 |
| 5 | 0x87e750 | 16 | 15 | 1 | 15 | 0 |
| 6 | 0x87e754 | 6 | 5 | 1 | 5 | 0 |
| 7 | 0x87e758 | 31 | 30 | 1 | 29 | 1，0x40571e mov eax,ds:0x87e758 |
| 合计 |  | 92 | 83 | 9 | 81 | 2 |

写点核验结果：total_write_points=9，missing_expected_writes=none，unexpected_write_points=1。

八个期望的 c7 05 写点全部存在：

| 地址 | 原始字节 | 写入 | 助记符要点 |
|---|---|---|---|
| 0x406b2e | c7 05 3c e7 87 00 c0 e2 87 00 | slot 0 = 0x87e2c0 | mov DWORD PTR ds:0x87e73c,0x87e2c0 |
| 0x406b42 | c7 05 44 e7 87 00 e0 e4 87 00 | slot 2 = 0x87e4e0 | mov DWORD PTR ds:0x87e744,0x87e4e0 |
| 0x406b56 | c7 05 40 e7 87 00 78 e5 87 00 | slot 1 = 0x87e578 | mov DWORD PTR ds:0x87e740,0x87e578 |
| 0x406b6a | c7 05 48 e7 87 00 50 e4 87 00 | slot 3 = 0x87e450 | mov DWORD PTR ds:0x87e748,0x87e450 |
| 0x406b7e | c7 05 4c e7 87 00 40 e3 87 00 | slot 4 = 0x87e340 | mov DWORD PTR ds:0x87e74c,0x87e340 |
| 0x406b92 | c7 05 54 e7 87 00 a0 e6 87 00 | slot 6 = 0x87e6a0 | mov DWORD PTR ds:0x87e754,0x87e6a0 |
| 0x406ba6 | c7 05 50 e7 87 00 f8 e5 87 00 | slot 5 = 0x87e5f8 | mov DWORD PTR ds:0x87e750,0x87e5f8 |
| 0x406bb7 | c7 05 58 e7 87 00 c0 e3 87 00 | slot 7 = 0x87e3c0 | mov DWORD PTR ds:0x87e758,0x87e3c0 |

额外写点：0x406c4c，字节 a3 3c e7 87 00，助记符 mov ds:0x87e73c,eax。它不是对象指针写入，不计入对象置换表。census_A.txt 中该行显示 src_imm=0x2 是脚本从 eax 的前序立即数继承的显示值，不能解释为写入对象地址；修正置换表过滤后 write_value_conflicts=0。

## 3 置换表

地址到槽索引：

- 0x87e2c0 -> 0
- 0x87e340 -> 4
- 0x87e3c0 -> 7
- 0x87e450 -> 3
- 0x87e4e0 -> 2
- 0x87e578 -> 1
- 0x87e5f8 -> 5
- 0x87e6a0 -> 6

槽索引到地址：

- 0 -> 0x87e2c0
- 1 -> 0x87e578
- 2 -> 0x87e4e0
- 3 -> 0x87e450
- 4 -> 0x87e340
- 5 -> 0x87e5f8
- 6 -> 0x87e6a0
- 7 -> 0x87e3c0

按地址升序的槽索引序列：0,4,7,3,2,1,5,6
write_value_conflicts=0
identity=no

明确回答：不是恒等映射，是一个非平凡置换。

## 4 读者函数聚合

函数入口规则：该站点之前最近的、以上一条 ret 或 90/cc 填充结束之后的第一条指令作为函数入口；90/cc 填充字节重置入口状态。jmp 结尾不作为入口边界，因为卡面规则只指定 ret 或 90/cc 填充。

各槽读者函数入口：

- slot 0，reader_functions=2：0x4095b0, 0x40a9a0
- slot 1，reader_functions=7：0x4095b0, 0x40a9a0, 0x5fa590, 0x5fa620, 0x5fb160, 0x75230a, 0x752af5
- slot 2，reader_functions=6：0x4095b0, 0x40a9a0, 0x5fa4a0, 0x5fa620, 0x5fb160, 0x720590
- slot 3，reader_functions=6：0x405b8a, 0x4095b0, 0x40a9a0, 0x5fa510, 0x5fa620, 0x5fb160
- slot 4，reader_functions=2：0x4095b0, 0x40a9a0
- slot 5，reader_functions=10：0x4095b0, 0x40a9a0, 0x5bed40, 0x5befa7, 0x5bf180, 0x5bf450, 0x5bf530, 0x5bf580, 0x75230a, 0x752af5
- slot 6，reader_functions=3：0x4095b0, 0x40a9a0, 0x720590
- slot 7，reader_functions=18：0x405639, 0x405b8a, 0x4095b0, 0x40a9a0, 0x5bed40, 0x5befa7, 0x5bf180, 0x5bf450, 0x5bf530, 0x5bf580, 0x683eb0, 0x683fb0, 0x6851f0, 0x685670, 0x685dc0, 0x686570, 0x69bab0, 0x69bb40

每个函数读取的槽索引集合：

- 0x405639：7
- 0x405b8a：3,7
- 0x4095b0：0,1,2,3,4,5,6,7
- 0x40a9a0：0,1,2,3,4,5,6,7
- 0x5bed40：5,7
- 0x5befa7：5,7
- 0x5bf180：5,7
- 0x5bf450：5,7
- 0x5bf530：5,7
- 0x5bf580：5,7
- 0x5fa4a0：2
- 0x5fa510：3
- 0x5fa590：1
- 0x5fa620：1,2,3
- 0x5fb160：1,2,3
- 0x683eb0：7
- 0x683fb0：7
- 0x6851f0：7
- 0x685670：7
- 0x685dc0：7
- 0x686570：7
- 0x69bab0：7
- 0x69bb40：7
- 0x720590：2,6
- 0x75230a：1,5
- 0x752af5：1,5

## 5 假设检验：槽 i 与槽 i+4 成对

functions_with_two_or_more_distinct_slots=14

含两个或以上不同槽装载的函数及其槽对：

- 0x405b8a：槽 3,7，对 3,7
- 0x4095b0：槽 0 至 7，产生 28 个无序对
- 0x40a9a0：槽 0 至 7，产生 28 个无序对
- 0x5bed40：槽 5,7，对 5,7
- 0x5befa7：槽 5,7，对 5,7
- 0x5bf180：槽 5,7，对 5,7
- 0x5bf450：槽 5,7，对 5,7
- 0x5bf530：槽 5,7，对 5,7
- 0x5bf580：槽 5,7，对 5,7
- 0x5fa620：槽 1,2,3，对 1,2；1,3；2,3
- 0x5fb160：槽 1,2,3，对 1,2；1,3；2,3
- 0x720590：槽 2,6，对 2,6
- 0x75230a：槽 1,5，对 1,5
- 0x752af5：槽 1,5，对 1,5

hit_pair_count_i_i_plus_4=12
hit_functions_i_i_plus_4=6
hit_function_entries=0x405b8a, 0x4095b0, 0x40a9a0, 0x720590, 0x75230a, 0x752af5
other_pair_count=60

全部无序对直方图：

| 对 | 次数 | 类别 |
|---|---:|---|
| 0,1 | 2 | OTHER |
| 0,2 | 2 | OTHER |
| 0,3 | 2 | OTHER |
| 0,4 | 2 | HIT |
| 0,5 | 2 | OTHER |
| 0,6 | 2 | OTHER |
| 0,7 | 2 | OTHER |
| 1,2 | 4 | OTHER |
| 1,3 | 4 | OTHER |
| 1,4 | 2 | OTHER |
| 1,5 | 4 | HIT |
| 1,6 | 2 | OTHER |
| 1,7 | 2 | OTHER |
| 2,3 | 4 | OTHER |
| 2,4 | 2 | OTHER |
| 2,5 | 2 | OTHER |
| 2,6 | 3 | HIT |
| 2,7 | 2 | OTHER |
| 3,4 | 2 | OTHER |
| 3,5 | 2 | OTHER |
| 3,6 | 2 | OTHER |
| 3,7 | 3 | HIT |
| 4,5 | 2 | OTHER |
| 4,6 | 2 | OTHER |
| 4,7 | 2 | OTHER |
| 5,6 | 2 | OTHER |
| 5,7 | 8 | OTHER |
| 6,7 | 2 | OTHER |

随机非槽地址反控：

- seed=2662，范围 0x87e600..0x87e8fc，候选 184 个，取 8 个。
- 取到的地址：0x87e64c, 0x87e668, 0x87e678, 0x87e718, 0x87e7e8, 0x87e810, 0x87e814, 0x87e8d4
- pair_ctrl_mentions_all_text=15
- pair_ctrl_functions_in_slot_reader_batch=0
- pair_ctrl_functions_with_two_or_more=0
- pair_ctrl_i_i_plus_4_hits=0
- pair_ctrl_other_pair_hits=0

解释：该随机反控没有落在同一批槽读者函数中的双地址共现，因此没有给出非零随机基线；它只能说明这 8 个非槽地址没有复现槽 readers 的成对共现。

## 6 结构尺寸与字段位移

census_A.txt 的自动位移表只识别带十六进制立即位移的 [reg+disp] 形式，漏掉了无位移 [reg] 的 0x0 情况。以下集合按 census_A.txt 原始逐指令 listing 加入 0x0 后给出。

- 0x407100 写入字段位移：{0x0, 0x8, 0xc, 0x10, 0x14, 0x18, 0x1c}
- 0x407100 读取字段位移：{0x0}
- 0x4071a0 写入字段位移：{0xc, 0x10, 0x14}
- 0x4071a0 读取字段位移：对象字段无；自动生成表把 [esp+0x8] 显示成 0x8，但那是栈参数，不是对象字段
- 0x4071c0 读取字段位移：{0x0, 0x4, 0x8}
- 0x4071c0 写入字段位移：{0x0, 0x4}
- 0x401170 读取字段位移：{0x0, 0x28, 0x50}
- 0x401170 写入字段位移：{0x0, 0x28, 0x50}

census_A.txt 自动汇总数字：

- 0x407100 write_disp=0x8,0xc,0x10,0x14,0x18,0x1c，read_disp 空
- 0x4071a0 write_disp=0xc,0x10,0x14，read_disp=0x8
- 0x4071c0 write_disp=0x4，read_disp=0x4,0x8
- 0x401170 write_disp=0x28,0x50，read_disp=0x28,0x50
- max_nonnegative_disp=0x50
- endpoint_lower_bound=0x54
- 0x78_supported=yes

解释：在 0x401170 可见对 +0x28 和 +0x50 的 dword 读改写，结合 0x401000 中 lea edi,[esi+0x28] 与 lea ebx,[esi+0x50]，三子缓冲步长 0x28 成立。最高对象字段访问为 +0x50 的 dword，因此对象尺寸下界是 0x54。0x78 大于 0x54，与已见位移兼容，但位移本身没有触及 +0x74..0x77，所以不能证明对象恰为 0x78。census_A.txt 中的 0x78_supported=yes 只应读作兼容，不应读作证明。

## 7 反控

对象地址整体加 0x1000 的 ctor 反控：

- 0x87f2c0 ctor_sites=0，call_target_hits=0，mov_ecx_hits=0
- 0x87f4e0 ctor_sites=0，call_target_hits=0，mov_ecx_hits=0
- 0x87f578 ctor_sites=0，call_target_hits=0，mov_ecx_hits=0
- 0x87f450 ctor_sites=0，call_target_hits=0，mov_ecx_hits=0
- 0x87f340 ctor_sites=0，call_target_hits=0，mov_ecx_hits=0
- 0x87f6a0 ctor_sites=0，call_target_hits=0，mov_ecx_hits=0
- 0x87f5f8 ctor_sites=0，call_target_hits=0，mov_ecx_hits=0
- 0x87f3c0 ctor_sites=0，call_target_hits=0，mov_ecx_hits=0

随机 .text 内 4 字节对齐地址 ctor 反控：

- 0x448794 ctor_sites=0，call_target_hits=0，mov_ecx_hits=0
- 0x467cf0 ctor_sites=0，call_target_hits=0，mov_ecx_hits=0
- 0x5c9678 ctor_sites=0，call_target_hits=0，mov_ecx_hits=0
- 0x62bd80 ctor_sites=0，call_target_hits=0，mov_ecx_hits=0
- 0x6b4c70 ctor_sites=0，call_target_hits=0，mov_ecx_hits=0
- 0x6bb030 ctor_sites=0，call_target_hits=0，mov_ecx_hits=0
- 0x6f48c8 ctor_sites=0，call_target_hits=0，mov_ecx_hits=0
- 0x7de3ec ctor_sites=0，call_target_hits=0，mov_ecx_hits=0

槽地址整体加 0x1000 的反控失败，未取得空白基线：

- shifted_slot_mentions=22
- shifted_slot_write_points=9
- 0x40c720 mov ds:0x87f744,eax
- 0x40c765 mov DWORD PTR ds:0x87f740,0x0
- 0x40c774 mov ds:0x87f73c,eax
- 0x40c7a7 mov ds:0x87f754,eax
- 0x40c7ac mov ds:0x87f758,eax
- 0x40c7bd mov DWORD PTR ds:0x87f750,0x7e18bc
- 0x40c7e8 mov DWORD PTR ds:0x87f750,0x7e18dc
- 0x40c807 mov DWORD PTR ds:0x87f754,ebx
- 0x40c813 mov DWORD PTR ds:0x87f758,ebx

解释：0x87f73c..0x87f758 本身是程序正在使用的其它全局变量地址，故该反控不能期望为 0。ctor 平移反控与随机 .text 地址反控均为 0，槽平移反控不能作为有效反控。

## 自抓的错与修正

1. 初版把 objdump 的纯字节续行当作新指令，且正则只接受 8 位十六进制地址，而输入文件使用 6 位地址，导致只找到 1 个 ctor 站点。修正为合并纯字节续行到上一条指令，并把地址正则放宽到 6 至 8 位后，8 个表对象全部得到唯一站点。
2. 初版严格要求 mov ecx,imm 紧邻 call 0x401000，与真实布局冲突。修正为两条指令内匹配，并明确记录 c7 05 写槽指令插在中间的事实。
3. 初版把 a3 写槽点的 eax 前序立即数 0x2 当成写入对象指针，导致 write_value_conflicts=1。把置换表限定为 8 个 c7 05 对象写入后，write_value_conflicts=0；0x406c4c 仍作为第 9 个写点保留在引用统计里。
4. 自动位移统计漏掉 [ecx] 与 [esi] 这类无立即位移的 0x0 字段，因此 census_A.txt 的 write_disp/read_disp 汇总少列 0x0。本报告按原始 listing 补上 0x0。
5. 卡面要求的槽地址加 0x1000 反控期望为 0，但实测为 22 次引用和 9 个写点。已如实记录为反控失败，不把它改写成成功。
