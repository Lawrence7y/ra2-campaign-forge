# S417-R417-B　C16_FLOORS 表现态重钉与 gate 回归独立取证 · EVIDENCE

任务编号：S417-R417-B（执行员 hy4flash-free）。全程只读：未修改 `check_disc.py`、`R17_LEAD_BASELINE/`、`lead/` 任何文件；仅写入本目录 `_r417/S417-R417-B/`。未启动 gamemd.exe。

## 1. 当前表 sha 与常量（正控，可复算）

- 文件：`lead/next_re_20261117_r14/check_disc.py`，字节数 **78648**，文件 sha256 `5bec8916326bc873dec3afdbec02ccc769294ba1585a137691964ca8ff62e153`。
- 表条目数 **403**；`348 = 13708`、`350 = 12676`；`416..581` 缺 **166** 项，`583..693` 缺 **111** 项，共缺 **277** 项。
- 规范化串（`'\n'.join('%d:%d'%(k,d[k]) for k in sorted(d))`）算得 sha256 **73e67ae6616d9bb864081268b8227342316a7a84f1da7ce9cfb50fca6291b56d**；常量 `C16_FLOORS_SHA256` 同为 **73e67ae6616d9bb864081268b8227342316a7a84f1da7ce9cfb50fca6291b56d**。
- **MATCH = True**：当前表与钉 sha 自洽，表本身未被篡改。
- 反控：随机 id `999999` 不在表中（False）；备份扫描 `348=13706 OR 350=12664` 结果显式 **NOT_FOUND**（未猜测）。

## 2. 348/350 来源裁定

- 事实来源清晰：`R14_COMMON.md` 中 2.348 正文实测 **13706 B**、2.350 正文实测 **12664 B**（用与门禁同算法 `len('\n'.join(body).encode('utf-8'))` 复算，sections_total=691）。这正是 R416 摘要里期望重钉的值。
- 当前表中 `348=13708`、`350=12676` 比真实正文大 **2**；门禁据此判 FAIL：`C16 section(s) hollowed out: [(348, 13706, 13708), (350, 12664, 12676)]`。
- 结论：13706/12664 是**当前正文的实测字节数**，不是任何历史 check_disc.py 备份中的旧表值；扫描 `R17_LEAD_BASELINE` 与 `_r80.._r417` 的 `check_disc.py` 副本共 1427 个候选 / 198 个可解析表，**未见**任何含 `348=13706` 或 `350=12664` 的表（NOT_FOUND）。因此 H2（当前文件被篡改、真实历史值为 13706/12664）**不成立**。
- 依据：`COMPACT_STATE.md`（`lead/next_re_20261117_r14/` 与其 `_real/` 备份）多轮（R412..R416 摘要）反复出现同一条下轮待办「显式重钉 C16_FLOORS 348→13706、350→12664 并追加 416..581 与 583..693 共 277 节，同步 C16_FLOORS_SHA256 与 DISC_RECHECK 中 check_disc.py 字节数」——该待办被逐轮复制但**从未落地执行**。当前文件仍是旧表（13708/12676），sha 常量也与旧表一致。

## 3. 277 节 floor 可用性

- 需追加的 277 节（416..581 共 166，583..693 共 111；582 按卡面要求排除）**在当前 `R14_COMMON.md` 中全部存在**（present_on_disk=277，missing=0）。
- 用门禁同口径算法可**机械取得**每节 floor（正文字节数）：样例 `416=1140`、`417=1035`、`418=1012`、`581=1282`、`583=469`、`693=2130`。
- 历史 check_disc.py 备份/脚本中没有这份 277 节 floor 表（备份扫描 `any_416_693_coverage=0`，`full_277=NOT_FOUND`）⇒ **FOUND（磁盘 R14_COMMON.md 正文可机械重算）；NOT_FOUND（历史 floor 表快照）**。按 R416 待办，正确做法是从当前正文机械重算后显式重钉并同步 sha，**禁止预估**。

## 4. gate 现态（只读运行）

- 运行：`cd lead/next_re_20261117_r14 && python3 check_disc.py`，stdout/stderr 完整落 `gate_run.txt`（3051 B，sha256 `87d74e401f1edc1ee843b89dbbff4180290d8bf3722de67e2a2b72416bf2ecc9`）。
- **exit 1，2 FAIL**：
  1. `C16 section(s) hollowed out: [(348, 13706, 13708), (350, 12664, 12676)]` —— 因现表 floor 比正文实测高 2 B。
  2. `C16b unpinned sections 287 > 2 (ids [416, 417, 418, 419, ...])` —— 277 节未钉（287 未钉节含其他少量节），超过 `C16_UNPINNED_MAX=2`。
- PASS/OK 摘录：`C16d floor-table pin: 73e67ae6616d9bb8 (OK)`；`C16 per-section floors: 691 measured (pinned 403), hollow/deficient 2, missing 0, unpinned 287, min margin -12`；C19/C20 三项 ok。

## 5. H1/H2/H3 结论

- **H1 成立**：348/350 预期值来自当前 `R14_COMMON.md` 正文实测（13706/12664），而当前 check_disc.py 从未按 R416 待办重钉，仍保留旧表 13708/12676；待办在多轮 COMPACT_STATE.md 中被复制但未执行。
- **H2 否证**：未找到任何历史表快照含 13706/12664，当前表 sha 与常量完全自洽（正控 MATCH），无「被篡改」证据。
- **H3 不需要**：证据充分，可机械裁定。

## 6. 仍缺证据 / 边界

- 未在任何历史 `check_disc.py` 备份中找到含 348=13706/350=12664 或 416..693 的表快照（NOT_FOUND）——不影响裁定，因为 13706/12664 已由当前正文实测证实，277 节 floor 可从当前正文机械重算。
- 本卡不修改任何文件；「追加 277 节 + 同步 sha + 同步 DISC_RECHECK 字节数」属于后续 lead 执行动作，本卡仅确认其可行性。
- 后台初次扫描因 repo 级 `**` 递归 glob 超时，已按精确 PID 3798390 发送 SIGTERM 终止；收口 `ps` 确认无本卡孤儿进程（`python3 -` 仅余 harness 自有 PID 3575276）。
