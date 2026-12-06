# S421-R421-B　门禁业务项 C7/C11/C20 现态一次取证

- 任务编号：S421-R421-B（角色 worker，家族 hy4，provider magpie-anthropic，model work/cn:hy4flash-free）
- 实际轮次：12（调度结果：任务2386，无 OVERTIME）
- 耗时：取证脚本一次命令实测 3.282 s；完整会话墙钟由主会话回填
- 是否 OVERTIME：无 OVERTIME（调度结果 overtime_note 为空）
- 取证方式：t628 静态只读；一条 python3 命令完成全部取证；check_disc.py 只读运行一次（PYTHONDONTWRITEBYTECODE=1）
- 写入范围：仅 _r421/S421-R421-B/gate_before.txt 与 EVIDENCE.md；未修改 R14_COMMON/LEAD_LOCK/LEDGER/STATUS_BOARD/BOARD_ARCHIVE 及任何业务/门禁文件

## 一次取证完整摘要（与 stdout 逐字一致）

```text
=== S421-R421-B 一次取证 | t628 静态只读 ===
ROOT=/home/t628/projects/ra2-campaign-forge
R14=/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14

=== A. 文件 sha256 / 字节数自检 ===
check_disc.py: exists=True bytes=83024 sha256=e65a85bf6953832ed9847373a28ce47466d0a475c53c9b7ae32b11c5d3f7f01d
DISC_RECHECK.tsv: exists=True bytes=10777 sha256=31bdf1642bd8d10ed7ae9d310bc88242474f14c5dee39e5f214c8b5d43082314
R14_COMMON.md: exists=True bytes=3679807 sha256=6a8e0a3d1bcae7986f0a37c4a263418a82961d86baa94c22a64e94e1fba75538
FACT_INDEX_CURRENT.md: exists=True bytes=26864 sha256=f766fb19d1a7e45d7768fe85a00a8b15512cde2650d32753d99d453c1b255bab
DISC_UNVERIFIABLE.tsv: exists=True bytes=3014 sha256=5fc21cfece52f1e44525d9510c4cd2a6a08172c2b134be4686008355c4bf7f61

=== B. py_compile 只读自检（内置 compile，不落 __pycache__）===
py_compile(compile() readonly): OK

=== 1. 门禁现态（gate_before.txt 已落盘）===
exit_code=0 stdout_lines=32 stderr_lines=0 elapsed=3.282s
FAIL_count=0
FAIL 列表全文:
C7/C11/C16/C16b/C17/C18/C19/C20 状态摘要行（门禁 stdout 原文）:
    NOTE  C11b loadable-registry: declared=12 rows, gap(claims-none, can never FAIL)=12 ids=[3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]
    NOTE  C11 frozen-class registry loaded: 12 ids [1, 2, 5, 6, 7, 8, 9, 10, 18, 20, 24, 25] ; sha256=5fc21cfece52f1e4 OK
    NOTE  C11 col7 machine-check: ok=0 fail=0 frozen-unverifiable=12 claims-none=19
    NOTE  C16 per-section floors: 695 sections measured (pinned 694), hollow/deficient 0, missing 0, unpinned 0, min margin 0
    NOTE  C18 vacuity: C17 checked=0, C11 ok=0 pinned (claims-有==frozen==12, claims-none=19) -- zero is STRUCTURAL, not incidental
    NOTE  C17 self-produced-line anachrony: checked=0 impossible=0 (pinned 0), reused-at={}, pin=e3b0c44298fc1c14
    NOTE  C19 fact-layer link (pointer-driven): 'lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv' sha 54ba09d8 bytes 571709 ; facts_floors EXPECT_CUR/CUR_SHA256/TOTAL_BYTES all agree
    NOTE  C20 three-way ledger path (runner/facts/pointer): all three resolve to '/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv' ; C19 pointer state='ok'
  C7 live-checks passed 31 ; none-skipped 0 ; shape census bytes==0, exists=0, grep==24, grepcount==3, none=0, rows==4
  C19 fact-layer link: ok(54ba09d8/571709/R17_R131_FACTINDEX_V657)
  C20 three-way ledger path: ok(R17_R131_FACTINDEX_V657)
    BOUNDARY: C7 verifies product file exists AND its recorded byte count ;

DISC_RECHECK: header=1 data_rows=31 ids=[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 31, 32, 33]

=== 2. C7 三条死分支（exists / bytes= / none）自然真实行现态 ===
实测形态普查: grep==24, grepcount==3, rows==4
  exists: NOT_FOUND (0 行；active 文档行 R14_COMMON.md §2.159 L12969/L12973: A档=0、exists/none 自然条件 0 命中；非冻结摘帽)
  bytes=: NOT_FOUND (0 行；active 文档行 R14_COMMON.md §2.159 L12969/L12973: A档=0、exists/none 自然条件 0 命中；非冻结摘帽)
  none: NOT_FOUND (0 行；active 文档行 R14_COMMON.md §2.159 L12969/L12973: A档=0、exists/none 自然条件 0 命中；非冻结摘帽)
  active-doc anchor '| A | 观测 >= 2 且字节恒定': L12969
  active-doc anchor 'A 档为空': L12957, L12973
  active-doc anchor 'exists` 与 `none` 的自然条件': L12973

=== 3. C11 十二 landable id 逐条现态 ===
frozen set (DISC_UNVERIFIABLE.tsv): [1, 2, 5, 6, 7, 8, 9, 10, 18, 20, 24, 25] count=12
  id=3: claims=无 frozen=False FAIL=False verifiable=(ok=False, detail='R1 line_count_for_discipline_3=0 (must be 1; product ha') state=claims-none(never-FAIL; verifiable_expr_ok)
  id=4: claims=无 frozen=False FAIL=False verifiable=(ok=False, detail='R1 line_count_for_discipline_4=0 (must be 1; product ha') state=claims-none(never-FAIL; verifiable_expr_ok)
  id=11: claims=无 frozen=False FAIL=False verifiable=(ok=False, detail='R1 line_count_for_discipline_11=0 (must be 1; product h') state=claims-none(never-FAIL; verifiable_expr_ok)
  id=12: claims=无 frozen=False FAIL=False verifiable=(ok=False, detail='R1 line_count_for_discipline_12=0 (must be 1; product h') state=claims-none(never-FAIL; verifiable_expr_ok)
  id=13: claims=无 frozen=False FAIL=False verifiable=(ok=False, detail='R1 line_count_for_discipline_13=0 (must be 1; product h') state=claims-none(never-FAIL; verifiable_expr_ok)
  id=14: claims=无 frozen=False FAIL=False verifiable=(ok=False, detail='R1 line_count_for_discipline_14=0 (must be 1; product h') state=claims-none(never-FAIL; verifiable_expr_ok)
  id=15: claims=无 frozen=False FAIL=False verifiable=(ok=False, detail='R1 line_count_for_discipline_15=0 (must be 1; product h') state=claims-none(never-FAIL; verifiable_expr_ok)
  id=17: claims=无 frozen=False FAIL=False verifiable=(ok=False, detail='R1 line_count_for_discipline_17=0 (must be 1; product h') state=claims-none(never-FAIL; verifiable_expr_ok)
  id=22: claims=无 frozen=False FAIL=False verifiable=(ok=False, detail='R1 line_count_for_discipline_22=0 (must be 1; product h') state=claims-none(never-FAIL; verifiable_expr_ok)
  id=26: claims=无 frozen=False FAIL=False verifiable=(ok=False, detail='R1 line_count_for_discipline_26=0 (must be 1; product h') state=claims-none(never-FAIL; verifiable_expr_ok)
  id=27: claims=无 frozen=False FAIL=False verifiable=(ok=False, detail='R1 line_count_for_discipline_27=0 (must be 1; product h') state=claims-none(never-FAIL; verifiable_expr_ok)
  id=28: claims=无 frozen=False FAIL=False verifiable=(ok=False, detail='R1 line_count_for_discipline_28=0 (must be 1; product h') state=claims-none(never-FAIL; verifiable_expr_ok)
  十二 id 中判 FAIL 的: [] (count=0)
  与 R137「5 FAIL=3/4/22/27/28」差异: R14_COMMON L6238/L6685 原文仍写 FAIL；现态 5 id 全为 claims-none/never-FAIL，C11 col7 fail=0 -> 过期描述

=== 4. C20 指针一致性（realpath/inode/sha/bytes/dir）===
  decl: sha256=54ba09d84e44136f661a5d904a11ddd864629cd3302176f8bff8621babd0c1ef bytes=571709 dir=R17_R131_FACTINDEX_V657 relpath=lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv
  actual: realpath=/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv inode=2885281 sha256=54ba09d84e44136f661a5d904a11ddd864629cd3302176f8bff8621babd0c1ef bytes=571709 dir=R17_R131_FACTINDEX_V657
  MATCH=True (sha_eq=True, bytes_eq=True, dir_eq=True)

=== 5. 正反控（同命令输出）===
  PC1 指针文件自身 sha256 可复算: f766fb19d1a7e45d7768fe85a00a8b15512cde2650d32753d99d453c1b255bab
  PC2 gate C19: C19 fact-layer link: ok(54ba09d8/571709/R17_R131_FACTINDEX_V657)
  PC2 gate C20: C20 three-way ledger path: ok(R17_R131_FACTINDEX_V657)
  PC2 C19/C20 ok 判定: True
  NC1 id 999999: NOT_FOUND
  NC2 不存在路径: exists=False realpath=/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/NO_SUCH_DIR_V999999/FACT_INDEX.tsv -> 不存在判定
  NC3 错 sha 前缀: decl_prefix='54ba09d8' wrong_prefix='00000000' mismatch=True

=== 6. 结论表 ===
  当前门禁现态: exit=0 FAIL=0 ; C11 ok=0/fail=0/frozen=12/claims-none=19(C18 pin) ; C7 三死分支仍 0 行
  过期描述: R137「C11 5 FAIL(3/4/22/27/28)」(R14_COMMON L6238/L6685) 与现态 fail=0 不符; R418「C11 ok=0/fail=0」为现态真值
  仍缺证据: C7 自然真实行(A档空, NOT_FOUND); C11 十二 id 真判据未接入(claims-none 永不 FAIL); C20「哪份是当前版」盲区(R182 已登记)
  未修改任何业务/门禁/台账/四件套文件；仅写 gate_before.txt 与 EVIDENCE.md
```
