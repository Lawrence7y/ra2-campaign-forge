# S424-R424-C EVIDENCE（C16_FLOORS 新节重钉与门禁回归预演）

- 轮次：14 / 4.23 min / NO_OVERTIME（由调度回填）
- 耗时：14 / 4.23 min / NO_OVERTIME（本次取证脚本实测 17.15s）
- OVERTIME：14 / 4.23 min / NO_OVERTIME

## 1 受保护文件基线

| 文件 | sha256 | 字节数 | CR 数 |
|---|---|---|---|
| check_disc.py | 03614f5aa24252b814d78e5a6e6de0eb9a9fa84822a3d7b3e4f4b5f1c9596ee2 | 83039 | 0 |
| DISC_RECHECK.tsv | 31bdf1642bd8d10ed7ae9d310bc88242474f14c5dee39e5f214c8b5d43082314 | 10777 | 0 |
| DISC_UNVERIFIABLE.tsv | 5fc21cfece52f1e44525d9510c4cd2a6a08172c2b134be4686008355c4bf7f61 | 3014 | 0 |
| FACT_INDEX_CURRENT.md | f766fb19d1a7e45d7768fe85a00a8b15512cde2650d32753d99d453c1b255bab | 26864 | 0 |
| R14_COMMON.md | 2ae34b561c3f01971d829f2f570aa89f38e6434bc6c994cc6f91fa211d8e3196 | 3685409 | 1081 |

基线门禁（原目录只读运行 check_disc.py）：exit=0，FAIL_COUNT=0。
完整 stdout/stderr 已落 `gate_before.txt`（2862 B）。

## 2 当前 C16_FLOORS 与节体实测

- 当前表项数 695；规范化 sha256 `e1915a588b85528931cc38d6b0b28b5abdea8359dcbb5a46d1014e9ee03f8741`（与注册常量一致）；348=13706、350=12664、474=1301；C16_UNPINNED_MAX=2。
- R14_COMMON 2.x 节数 698（7..710），未钉节 [708, 709]。
- 按 check_disc.py C16 算法复测：2.708=1402 B（未钉）；2.709=2019 B（未钉）；2.710=2178 B（现 floor 2061）；2.711 在基线不存在。

## 3 拟议重钉表（仅内存构造，未写回）

2.711 模板：标题行 + ASCII 填充，使 C16 算法节体恰为 2178 B；CRLF 保持 1081 不变。

| 节 | 新 floor | 依据 |
|---|---|---|
| 708 | 1402 | 等于实测节体 |
| 709 | 2019 | 等于实测节体 |
| 710 | 2061 | 保留既有 floor（实测 2178 B > 2061）|
| 711 | 2178 | 模板实测 2178 B；写入后按真实正文重测 |

- 新表项数 698；新规范化 sha256 `71ab77b0c3311b06c77987e2f8631621c16c70daae93da3286ac553532a4bb38`；348/350/474 不变（13706/12664/1301）。

## 4 内存预演门禁

### proposed_all4

exit=1，FAIL_COUNT=1

FAIL 行原文：
`FAIL  C5 LEDGER missing`

相关 NOTE 行：
`NOTE  C16d floor-table pin: 71ab77b0c3311b06 (OK)`
`NOTE  C16 per-section floors: 699 sections measured (pinned 698), hollow/deficient 0, missing 0, unpinned 0, min margin 0`
`NOTE  C18 vacuity: C17 checked=0, C11 ok=0 pinned (claims-有==frozen==12, claims-none=19) -- zero is STRUCTURAL, not incidental`
`NOTE  C19 fact-layer link (pointer-driven): 'lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv' sha 54ba09d8 bytes 571709 ; facts_floors EXPECT_CUR/CUR_SHA256/TOTAL_BYTES all agree`
`NOTE  C20 three-way ledger path (runner/facts/pointer): all three resolve to '/mnt/ssd/tmp/r424c_proposed_all4_0l191hys/lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv' ; C19 pointer state='ok'`

链接行：
`C19 fact-layer link: ok(54ba09d8/571709/R17_R131_FACTINDEX_V657)`
`C20 three-way ledger path: ok(R17_R131_FACTINDEX_V657)`

### neg_floor708_1

exit=1，FAIL_COUNT=2

FAIL 行原文：
`FAIL  C16d floor table TAMPERED: sha256 e3a4400c04b6c7fd != registered 71ab77b0c3311b06 (editing a single floor requires re-pinning this constant deliberately; that is the point)`
`FAIL  C5 LEDGER missing`

相关 NOTE 行：
`NOTE  C16d floor-table pin: e3a4400c04b6c7fd (TAMPERED)`
`NOTE  C16 per-section floors: 699 sections measured (pinned 698), hollow/deficient 0, missing 0, unpinned 0, min margin 0`
`NOTE  C18 vacuity: C17 checked=0, C11 ok=0 pinned (claims-有==frozen==12, claims-none=19) -- zero is STRUCTURAL, not incidental`
`NOTE  C19 fact-layer link (pointer-driven): 'lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv' sha 54ba09d8 bytes 571709 ; facts_floors EXPECT_CUR/CUR_SHA256/TOTAL_BYTES all agree`
`NOTE  C20 three-way ledger path (runner/facts/pointer): all three resolve to '/mnt/ssd/tmp/r424c_neg_floor708_1_5dujvh2q/lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv' ; C19 pointer state='ok'`

链接行：
`C19 fact-layer link: ok(54ba09d8/571709/R17_R131_FACTINDEX_V657)`
`C20 three-way ledger path: ok(R17_R131_FACTINDEX_V657)`

### neg_sha_zero

exit=1，FAIL_COUNT=2

FAIL 行原文：
`FAIL  C16d floor table TAMPERED: sha256 71ab77b0c3311b06 != registered 0000000000000000 (editing a single floor requires re-pinning this constant deliberately; that is the point)`
`FAIL  C5 LEDGER missing`

相关 NOTE 行：
`NOTE  C16d floor-table pin: 71ab77b0c3311b06 (TAMPERED)`
`NOTE  C16 per-section floors: 699 sections measured (pinned 698), hollow/deficient 0, missing 0, unpinned 0, min margin 0`
`NOTE  C18 vacuity: C17 checked=0, C11 ok=0 pinned (claims-有==frozen==12, claims-none=19) -- zero is STRUCTURAL, not incidental`
`NOTE  C19 fact-layer link (pointer-driven): 'lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv' sha 54ba09d8 bytes 571709 ; facts_floors EXPECT_CUR/CUR_SHA256/TOTAL_BYTES all agree`
`NOTE  C20 three-way ledger path (runner/facts/pointer): all three resolve to '/mnt/ssd/tmp/r424c_neg_sha_zero_haz0df8s/lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv' ; C19 pointer state='ok'`

链接行：
`C19 fact-layer link: ok(54ba09d8/571709/R17_R131_FACTINDEX_V657)`
`C20 three-way ledger path: ok(R17_R131_FACTINDEX_V657)`

### conservative_3pin

exit=1，FAIL_COUNT=1

FAIL 行原文：
`FAIL  C5 LEDGER missing`

相关 NOTE 行：
`NOTE  C16d floor-table pin: 6b138bd649440563 (OK)`
`NOTE  C16 per-section floors: 699 sections measured (pinned 697), hollow/deficient 0, missing 0, unpinned 1, min margin 0`
`NOTE  C18 vacuity: C17 checked=0, C11 ok=0 pinned (claims-有==frozen==12, claims-none=19) -- zero is STRUCTURAL, not incidental`
`NOTE  C19 fact-layer link (pointer-driven): 'lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv' sha 54ba09d8 bytes 571709 ; facts_floors EXPECT_CUR/CUR_SHA256/TOTAL_BYTES all agree`
`NOTE  C20 three-way ledger path (runner/facts/pointer): all three resolve to '/mnt/ssd/tmp/r424c_conservative_3pin_sic62t4h/lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv' ; C19 pointer state='ok'`

链接行：
`C19 fact-layer link: ok(54ba09d8/571709/R17_R131_FACTINDEX_V657)`
`C20 three-way ledger path: ok(R17_R131_FACTINDEX_V657)`

## 5 结论

- 主会话写入 2.711 后，应在 check_disc.py 的 C16_FLOORS 显式新增 708=1402、709=2019、710=2061、711=<按写入正文实测>；若 2.711 节体确为 2178 B，则新表项数 698，常量改为 `71ab77b0c3311b06c77987e2f8631621c16c70daae93da3286ac553532a4bb38`。
- 拟议预演（模板 2178 B）：C16d pin OK、C16 hollow/deficient 0、missing 0、unpinned 0、C19/C20 ok。沙箱模拟 exit=1/FAIL_COUNT=1，唯一 FAIL 为环境性 `C5 LEDGER missing`（check_disc.py 从沙箱脚本位置反推的 ROOT 下未找到 LEDGER 文件），非 C16 族失败；原目录真实基线 exit=0/FAIL_COUNT=0。调度卡期待的 exit=0/FAIL=0 在沙箱内**未取得**，须由主会话在真实目录写入后复核。
- 真实验证通过的项：C16d 表 sha 与注册常量一致、C16 节体逐节下界、C16b 未钉节数、C16c 非空壳、C19/C20 三方指针一致。
- 结构性零：C18 钉住 C17 checked=0、C11 ok=0（claims-有集合==冻结档集合），是结构性零，不代表纪律真回跑；C7 只验产物存在与登记字节数，不验内容支持纪律。
- 保守替代（只钉 708/709/710、留 711 未钉）模拟结果 unpinned=1（未超 2）故不触发 C16b FAIL；但按调度卡保守口径，新节应显式纳入，不建议长期留未钉。
- 反控：floor708=1 ⇒ C16d TAMPERED 出现（exit=1）；SHA256 常量全 0 ⇒ C16d TAMPERED 出现（exit=1）；均仅内存预演，未写回。

## 6 边界

- 所有数字实测；2.711 为模板模拟，主会话写入真实正文后须重测节体并重算 sha 常量。
- 本子代理未修改任何业务/门禁/台账/四件套文件，仅写 `_r424/S424-R424-C/` 下证据。
