import sys
sys.path.insert(0,'_r263')
from w1_append import append
N1 = """

**台账升级（本轮收口期，四件套之后）.** F58 追加本节 ①-⑨ 组后升 **V629**（sha 3620aead20fc9e76… / **426044 B** / 63 行 / CR=0）；FACT_INDEX_CURRENT 指针同步（sha 3639642a → e29db4f8，字节数 12802 → 13165，行数说明由「64（1 表头 + 62 数据行 + 1 空行）」订正为「63（1 表头 + 62 数据行）」—— 实测 V628 末尾无空行行）。`_r160/facts_floors.py` 五点重钉（EXPECT_CUR → V629、CUR_SHA256、TOTAL_BYTES、FLOORS['F58'] 2208/469 → **17117/6742**、EVID/EVIDB['F58'] 260 → **1236 B / 52 项**），D7 全局计数 367/257/43/16 → **374/264/43/16**（只增不减），MASTER_SHA256 85c419bb → **dc95f513**；`_r161/gate_runner.py` 的 LEDGER 由 V628 → V629（此前 C20 会因两门指向不同版本而 FAIL，实测确实 FAIL，重钉后 exit 0）。三处订正各按 wx 备份 + 旧 sha 断言 + 回读校验执行；**自抓错**：首次把 D7 的 ITEMS/UNIQ 按「全 62 行」算成 441/325（错，门禁只统计 EVID 表里列出的 fid），实测门禁口径 374/264 后才收敛。
"""
N2 = """

**台账升级（收口期）.** F58 → V629（426044 B / sha 3620aead）；facts_floors 五点重钉（EXPECT_CUR/CUR_SHA256/TOTAL_BYTES/FLOORS['F58'] 17117+6742/EVID['F58'] 1236 B/52 项）+ D7 374/264/43/16 + MASTER dc95f513；gate_runner LEDGER → V629。此前 C20 实测 FAIL（两门指向 V628/V629 不同版本），重钉后 check_disc exit 0 / facts_floors exit 0 / gate_runner exit 0（G1/G2/G3 全 ok，G3e 由 297 节重算一致）。
"""
N3 = """

**⑫ 台账升级（收口期）.** F58 追加本节 ①-⑨ 后升 **V629**（sha 3620aead20fc9e76… / **426044 B** / 63 行 / CR=0）；FACT_INDEX_CURRENT 指针同步（12802 → 13165 B，并把「64（1 表头+62 数据行+1 空行）」订正为「63（1 表头+62 数据行）」，实测 V628 末尾无空行行）；facts_floors 五点重钉（EXPECT_CUR / CUR_SHA256 / TOTAL_BYTES / FLOORS['F58'] 2208+469 → **17117+6742** / EVID+EVIDB['F58'] 260 → **1236 B / 52 项**）+ D7 367/257 → **374/264**（lost 43/16 不变）+ MASTER 85c419bb → **dc95f513**；gate_runner LEDGER V628 → V629。**中途 C20 实测 FAIL**（gate_runner 与 facts_floors/指针 指不同版本，2 条 FAIL），重钉 runner 后 exit 0。终态：check_disc exit 0（C19 ok(3620aead/426044/V629)、C20 三路 ok、C16 297 节全钉 unpinned 0）；facts_floors exit 0（D0–D10）；gate_runner exit 0（G3c 3620aead / G3d 426044 / G3e 10174cf2 / G3f dc95f513）。**自抓错**：D7 全局计数首版按「全 62 行」算成 441/325（错——门禁只统计 EVID 表列出的 fid），实测 374/264 后收敛。
"""
append('lead/next_re_20261117_r14/R14_COMMON.md', N1, 1081, 'r2309b')
append('lead/GOAL_THREE_TARGETS_20261018.md', N2, 337, 's1360b')
append('lead/next_re_20261117_r14/STATUS_BOARD.md', N3, 0, 'board263b')
