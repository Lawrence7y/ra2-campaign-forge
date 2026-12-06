# R238-AUDIT 只读复核结论（角色=audit / 家族=deepseek）

目标镜像：ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
符号表：out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
复算脚本：_r238_r17/audit/audit.py（只读 dword/字节读，无 capstone 全量反汇编，无写入）
扫描范围：仅 .rdata raw [0x7e1000,0x812000) 与 .data raw [0x812000,0x87e000)，步长 4 字节

## 逐条判定

A1 TRUE 1214 COL / 954 TD；全部 1214 条落在 .rdata（.data 命中 0），最大 COL 地址 0x80efb0 < .rdata vsz 末 0x811074 — 谓词按字面 dword(col+0xc) 本身以 .?A 开头 时命中数为 0（字段是 type_info 对象指针），必须解一层：dword(col+0xc) 指向对象、其 +8 才是 .?A 名字串；按解引用后的谓词，镜像内总数恰为 1214/954。

A2 TRUE 1214/1214 条 COL 的 col+0x10 都是合法 CHD（num 1..64 且 BCA 落在 .rdata/.data）；chd+0x10 == col 的成立数 954（不是 1214），且这 954 条恰为每个 TD 的唯一主 COL，260 条次 COL 全部不成立；按字面 dword(chd)+0x10 计算恒为 0，因为所有 CHD 的 dword(chd)=0。

A3 PARTIAL 两种分支对全部 1214 条 COL 都成立（bad=0），pad 从不为 0（最小 4，最大 8，pad==0 计数 0）；但分支条数 240 与 714 是以 954 个去重 CHD 为分母统计的（240+714=954），以 1214 条 COL 为分母时为 393 与 821（393+821=1214）。分子数字对、分母口径与 声称"对全部 1214 条"不符。

A4 TRUE 954/954；每个 TD 恰有一条 dword(col+4)==0 的 COL，该 COL 地址恒等于 chd+0x10（954/954，无 TD 缺失唯一主 COL）。字段位置更正：dword(col+8) 在全部 1214 条 COL 上恒为 0，因此可作 mdisp 判据的是 col+4 槽（与 A14 用的同一槽），按 BCD 惯例的 +8 槽无法选主。

A5 TRUE 954/954；每个 TD 的全部 COL 记录的 (chd, bca, num) 三元组完全一致，无例外。

A6 TRUE 单 COL 的 TD 860 个、多 COL 的 TD 94 个；nCOL 直方图实测 1:860, 2:10, 3:6, 4:76, 5:1, 7:1，与声称逐项一致（860+10+6+76+1+1=954）。

A7 PARTIAL (bca - 该 TD 最小 COL 地址) 能被 0x18 整除：94/94 成立；但"其自身 COL 记录全部位于其 BCA 数组之前"为 0/94——主 COL（col+4==0）位于 chd+0x10，即 BCA 之后（max COL > bca 的 TD 为 94/94）。只有 260 条非主 COL 全部在 bca 之前（94/94 成立）。

A8 TRUE 94/94 无空洞：从最小 COL 地址按 0x18 走到 bca，每个槽位要么是该 TD 的 COL 要么是 BCD 形态记录；形态 94/94 恒为 若干个 C 后跟若干个 B；主 COL 94/94 不在该段内且落在 CHD 之后。附注：13 种 (C 数,B 数) 组合中有 10 个 TD 的段内 B 数为 0（全 C 段，B 数可为 0，不影响 C*B* 恒成立）。

A9 TRUE 单 COL 的 TD 共 1669 个 BCA 槽，其中 1489 个目标地址数值上小于其自身主 COL（与声称 1489/1669 逐字相符），且 0/1669 落在自身 block 内（另 180 个高于主 COL 但在 block 外）。全镜像 1214 条 TD 共 2615 个 BCA 槽，仅 129 个指向引用者自身 block 内；1002 个不同 BCA 目标中 304 个被 2 个及以上 TD 共享，跨 TD 共享占主体。

A10 TRUE 全镜像去重后 BCA 目标 1002 个，排序后最小地址间距恰为 0x18，间距 <0x18 的对数 0，故不存在两地址被解释为同一条 0x18 记录不同起点；1002/1002 个目标均能通过 BCD 谓词解析。

A11 TRUE symbols.json 的 classes 字典 988 项，同时带非空 vtable_va 与 col_va 的恰 954 项，其余 34 项两个字段都没有；954 个枚举 TD 与这 954 项一一对应（TD 集合交集 954，额外 0）。

A12 TRUE 954/954；候选为"该 TD 任一 COL 地址在镜像中所有 4 字节对齐字面存储位置"，vt = 存储位置 + 4，取 vt 处连续指向 .text 的 dword 最长者，最长长度无并列（tie=0），逐 TD 与 symbols.json 的 vtable_va 完全相符。候选位置数为 1 的 TD 854 个，2..7 的 22 个，15/41 的各 1 个。

A13 TRUE 954/954；col_va 恒等于该 TD 全部 COL 记录中地址最小的一条。对 94 个多 COL 的 TD，该最小值是 bca 之下第一条非主 COL，而不是 chd+0x10 处的主 COL（多 COL 中 min==chd+0x10 的为 0 个，单 COL 中为 860 个）。

A14 TRUE 88/954；dword(vtable_va - 4) 与 col_va 不相等的恰 88 条，这 88 条的 dword(vt-4) 全部是同一 TD 的另一条 COL 记录（88/88）。按 col+4 槽读 mdisp：为 0 的 82 条、为 4 的 6 条、其他 0 条；若按 BCD 惯例的 col+8 槽读，则为 0 的 88 条，与声称的 82/6 不符，故 82/6 这一分布只有在 mdisp = 记录 +4 槽时才复现。

## 统计

TRUE 12 / PARTIAL 2（A3、A7）/ FALSE 0 / UNDECIDABLE 0

## 最小可复算命令

    python3 /home/t628/projects/ra2-campaign-forge/_r238_r17/audit/audit.py

脚本依赖 _r237_r17/lib.py 的 dword/bytes_at/sec_of/in_image/DATA，全部判定在 3 秒内输出，末尾打印 A1..A14 每条判定与数字；脚本本身不做任何写入。

单点复算示例（无需脚本、直接验证 A11 与 A1 上界）：

    python3 -c "import json;d=json.load(open('/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json'))['classes'];print(len(d),sum(1 for e in d.values() if e.get('vtable_va') and e.get('col_va')))"

## 口径备注（不构成改进建议，仅记录与本次判定绑定的读法）

1. COL 记录 0x18 字节，谓词使用 dword(col)=0 且 dword(col+0xc) 解引用后 +8 为 .?A 串 且 col+0x10 为 CHD（num 1..64、BCA 在 .rdata/.data 内），与 1214/954 唯一边界一致；按纯字面串比较命中 0 条。
2. 主/次 COL 的判别字段为记录 +4 槽（+8 槽恒 0），A4 与 A14 均在 +4 槽口径下复现声称数字。
3. A3 的分支计数仅在"去重 CHD（954）"口径下等于 240/714。
4. 未做写入：gamemd.exe 与 symbols.json 的 sha256 与复核开始时一致，未触碰 R14_COMMON / LEAD_LOCK / LEDGER / STATUS_BOARD / BOARD_ARCHIVE。
