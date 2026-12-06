# S467-R467-B 可复算摘要（HY4-free 只读治理）

复算：在 `lead/next_re_20261117_r14` 下用一条 python3 heredoc 完成全部取证（文件 sha/字节/行数、C16 AST 解析与 sha 校验、按 gate 同规则切节实测、A/B 回算、C 维护探针、内存反控、三方案表），输出写入 `_r467/cardB_evidence.txt`；本文件同步写出。未修改任何代码/常量/台账/四件套。

## 实测要点
- C16_FLOORS 条目 741，id 7..754，表内缺号 [194, 195, 274, 275, 276, 277, 582]；规范化 sha 与钉一致=True。
- 正文节 742，未钉 []，已钉缺失 []；actual min/max/中位=331/68518/2409.5 B。
- margin min=0，=0 节数=721，negative=0。
- A1 正控误报 356/742；砍半/清空检出 708/742、742/742；删节直接 0/741。
- A2 正控误报 488/742；砍半/清空检出 699/742、742/742；删节直接 0/741。
- B 窗口最多 2 未钉节（当前 0）；1 行正文即过 C16c；批量重钉可把 1 行空壳合法化。
- C 砍半/清空检出 736/742、742/742；删节 741/741 由缺失集 FAIL；单 floor 改动必改 64hex 741/741。近 20 轮 floor 新增+整表重钉精确次数：取不到（原始探针见证据全文）。

## 三方案对照
| 候选 | 防清空 | 防删节 | 防悄悄改 floor | 维护成本 | 判定 |
|---|---|---|---|---|---|
| A1 floor(n)=上一节实测 | 砍半 708/742、清空 742/742；正控误报 356/742 | 直接 0/741；仅连带 742/742 | 缩前节 <=386 B 即静默降后节 floor，无 64hex | 0/轮 | 不合格 |
| A2 floor(n)=floor(n-1)+25 | 砍半 699/742、清空 742/742；正控误报 488/742 | 直接 0/741；仅连带 742/742 | delta 改 1 即静默降 floor 最多 741 B，无 64hex | 0/轮 | 不合格 |
| B 每 3-5 轮批量重钉 | 已钉节同 C（736/742）；窗口内未钉节仅受 1 行正文约束 | 已钉节同 C（741/741）；未钉节无 floor 缺失检测 | 改 floor 仍须改 64hex；但可把窗口期 2 个 1 行空壳批量钉成合法 | 1 次/3-5 轮 | 有窗口面，不推荐 |
| C 现状 | 砍半 736/742、清空 742/742 | 741/741 由缺失集 FAIL | 741/741 单 floor 改动必改 64hex | 逐轮手工，近 20 轮精确次数取不到 | 推荐维持 |

**推荐：维持 C。** 判据：候选若让①清空/砍半或②删节不再 FAIL，或让③可在不改 64 hex 钉下得逞，即不合格。A1/A2 在②失去 C16 独立缺失集、在③无 64hex 钉且正控已大面积误报；B 把免检节从当前 0 扩到 2 并提供空壳合法化路径；C 唯一代价是逐轮手工维护，能力缺口为零。

## 轮次记录
卡面自报 80 轮；re-tool 可执行文件=/usr/local/bin/re-tool，权威轮数需由主会话运行记录读取，本卡未另起命令核验。OVERTIME=否。本卡未启动后台进程，临时文件 0（反控全在内存），收口无孤儿。

## 关键证据行（原文摘录，完整版见 cardB_evidence.txt）
- [1] C16 TABLE: entries=741 id_range=7..754 pin=53ec92364310cc16fd4f3ca3e5302ad281b6a7cdbd30baa9bcddce1050466fb5 recomputed=53ec92364310cc16fd4f3ca3e5302ad281b6a7cdbd30baa9bcddce1050466fb5 pin_ok=True new_min=0 unpin_max=2
- [2] SECTION MEASURE: sections=742 unique=741 body_id_range=7..754 unpinned=[] pinned_missing=[]
- margin=actual-floor min=0 max=1717 median=0.0 zero_count=721 negative_count=0 floor==actual_count=721
- A1 floor(n)=prior-actual: clean FALSE FAIL=356/742 ; halved detected=708/742 ; cleared=742/742 ; delete direct=0/741 (no independent pin) ; delete collateral FAIL=742/742 (successor false FAIL=355)
- A2 floor(n)=floor(n-1)+delta: clean FALSE FAIL=488/742 ; halved=699/742 ; cleared=742/742 ; delete direct=0/741 ; collateral FAIL=742/742 (successor=488)
- CURRENT C: halved=736/742 ; cleared=742/742 ; delete=741/741 by missing-set
- B: 3-5 rounds x 1 section/round => up to 5 new sections, C16_UNPINNED_MAX=2 caps exempt at 2
- B window surface: up to 2 unpinned sections accepted with >=1 body line (no byte floor); deleting an unpinned section triggers no C16 missing; re-pinning makes clear-to-heading legal after sha update.
- RECOMMENDATION: 维持 C。A1/A2 使②删节不再由 C16 直接 FAIL，且③可在无 64hex 钉变更下得逞；B 把免检节从当前 0 扩到 2 并提供空壳合法化路径；C 的唯一代价是逐轮手工维护，能力缺口为零。
