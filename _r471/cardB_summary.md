# S471-R471-B 可复算摘要（HY4-free 只读复核：C11 十二个永不 FAIL id）

## 0 范围与纪律

- 只读：未修改 check_disc.py / 任何门禁常量 / R14_COMMON.md / DISC_RECHECK.tsv / DISC_UNVERIFIABLE.tsv / FACT_INDEX.tsv / 四件套 / 任何 EXE。产物仅写 `_r471/cardB_evidence.txt` 与 `cardB_summary.md`。

- 取证：**一条 python3 命令**（本采集器）一次完成检索+统计+sha+现态门禁+正反控+隐藏依赖；正反控以 `io.open` 拦截把单个产物读取换成内存文本，原地 exec 真实 check_disc.py 源码，不落盘。

- HASH_STABLE_ALL=True（5 个只读文件取证前后 sha256 一致）。


## 1 现态门禁

- `python3 check_disc.py` rc=0, FAIL=0, C16 unpinned=1, elapsed=3.36s；12 个 id 逐项 FAIL_hits 全为 0。

- 关键 NOTE：C11b declared=12 gap=12 ids=[3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]；C11 ok=0 fail=0 frozen-unverifiable=12 claims-none=19；C18 vacuity zero is STRUCTURAL。


## 2 十二 id 与判据

- 十二 id 自 `C11_LANDABLE`(:357) 反推 = [3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]；`C11B_PIN_GAP`(:361)=[3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]；C11_FROZEN=[1, 2, 5, 6, 7, 8, 9, 10, 18, 20, 24, 25]，与十二 id 交集为空 ⇒ 冻结豁免不适用。

- 全部 col7 以「无」开头 ⇒ 走 claims-none 分支(:405-442)；R128(产物含本纪律自述行) 与 R129(校验式不再成立) 是仅有的两道可 FAIL 判据，均为负向触发。


## 3 正反控

- 正控 A（产物尾追加一条自然自述行）真 FAIL：12/12；正控 B（产物清空）真 FAIL：12/12；反控（现态合规产物）无 id FAIL：12/12。

- 例：FAIL  C11 id 3 claims-none but its product carries 1 self-description line(s) for this discipline (R128)


## 4 隐藏依赖

- C18_VACUOUS={'c17_checked': 0, 'c11_ok': 0, 'claims_you_rows': 12, 'frozen_rows': 12, 'claims_none_rows': 19}；C11_LANDABLE=[3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]；C11B_PIN_GAP=[3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]；C12 仅查冻结行（十二 id 非冻结）；C16 UNPINNED_MAX=2 unpinned=1。摘帽需同步重钉 C11B_PIN_GAP + C18_VACUOUS（含 _c18_you==C11_FROZEN 结构判据）+ C17 pin；C12/C16 无需改。


## 5 三选一结论

- **H1 否证**：无针对十二 id 的硬编码跳过表；唯一豁免集 C11_FROZEN 与十二 id 无交集。

- **H2 支持（有保留）**：永不 FAIL 来自 col7=无 + 当前产物无自述行且判据仍成立；R128/R129 仍具分辨力（正反控 12/12 可真 FAIL），非结构性不可能。

- **H3 部分支持**：R137 五 FAIL 叙述已过期（3/4/22/27/28 经 R129 撤回声称后现态 rc=0 无 FAIL）；但 H3 不解释另 7 条。

- R464/R465/R468 说法均被现态复算支持；R137 五 FAIL 已过期。


## 6 轮次/后台

- 后台进程：本卡取证命令自身单次前台运行，未启动常驻后台；唯一一次误触发的全库 `rg`（工具 ID bdrzin2oz）已按精确 task ID 终止（非 pkill/kill$(pgrep)）；收口无孤儿。

- 轮次：卡面自报 80 轮；本代理实际工具调用约 29 次（Read 5 + Bash 14 + Write 2 + Edit 6 + TaskStop/ToolSearch 等），其中核心取证为 1 条 python3 命令 + 1 次 R129 定点复核。re-tool 未提供子代理级权威轮次计数器（`get_goal` 仅返回 CR 不变量，`compact_context` 为写入口），故此处为本代理自计，调度侧权威记录可能不同。OVERTIME：否。

