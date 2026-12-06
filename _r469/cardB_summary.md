# S469-R469-B HY4-free 只读复核：C16 新增 757 节最小重钉面

## 结论
V1：只新增 C16_FLOORS 键与重钉 C16_FLOORS_SHA256 即可合法通过 C16，既有节一个未降；无需改 C15_FLOOR/C16_NEW_MIN/C16_UNPINNED_MAX。正控 rc=0 / FAIL=0 / unpinned=0 实证。

重要修正（推翻卡面前提）：卡面称「新增 §2.757 后若不显式重钉会触发 C16_UNPINNED_MAX 门禁」不成立——反控实测 rc=0 / FAIL=0 / unpinned=1，因 C16_UNPINNED_MAX=2（允许 2 节未钉）。单节新增不重钉不会 FAIL；重钉属治理选择而非门禁硬约束。V1 仍成立，但判定依据是「重钉方案可行且不放宽既有节」，不是「不重钉会 FAIL」。

## 关键实测
- 四件套 CR：R14_COMMON=1081、看板=0（LF 263 行）、归档=2952、LEAD_LOCK=137；台账 CR=337。全部与基准一致。
- check_disc.py：83749 B / CR=0 / sha256=86a283c53a5e81e6fe098815fc504082cc46be1c5b366c8c2e030d70025136bd。
- C16 表：743 键，首尾键 7..756；按源码规范化公式复算 sha=bacfb6d93802284c4192803e48e9a6e7c2b641d3ad0bbd0f00fa7bc09f49dfc7，与 pin 一致。
- §2.756 现态：canonical 1886 B / gate EOF 公式 1887 B，pin=756:1886，通过。
- 占位模板长度区间：短 118 B / 长 423 B（canonical 分别 117 / 422 B，均无反引号）；采用长模板。
- 门禁：现态 rc=0 FAIL=0；只加节反控 rc=0 FAIL=0；加 floor+重钉 sha 正控 rc=0 FAIL=0。

## 最小重钉清单（数字来自占位模板；正式写节后必须按同一公式复测替换）
1. C16_FLOORS 新增键：757:F（F=正式 §2.757 正文从 `## 2.757` 标题行起至文末/下一标题前的 UTF-8 字节数，排除末尾 LF，与 756:1886 同口径）。本卡占位长模板实测 F=422，对应 sha=cd02fc12347ba85b61b8347e6da0380f66adc10ffe10dce63e584b7b02ba980c；正式正文不同则两个值都要重算。
2. C16_FLOORS_SHA256 更新为正式表规范化串的 sha256（规范化公式：sorted key 的 id:floor 行以 LF 连接取 UTF-8 SHA-256；check_disc.py:1441）。本卡占位值 cd02fc…，仅供方法演示。
3. 禁止操作：降低任何既有 floor、提高 C16_UNPINNED_MAX、降低 C15_FLOOR_BYTES/HEAD、改 C16_NEW_MIN、削弱 C7/C18/C11B 钉。

## 隐藏依赖 / Lead 决定
- 反控若 unpinned 数未超过 C16_UNPINNED_MAX=2，则「必须重钉」不是门禁硬性要求而是治理要求；是否仍强制重钉由 Lead 显式决定。
- 节号与正文由主会话按看板归档后流程写入，本卡未改仓库任何文件。

## 轮次与收口
- 本子代理卡面自报：约 13 次工具调用（含 1 次只读 recon 被自动转后台并用精确 TaskStop 终止）；申请预算 80 轮，未 OVERTIME。
- re-tool 权威轮次未取得（本卡无 re-tool 回执）；以主会话记账为准。
- 后台进程：无主动启动的后台任务；唯一自动转后台的 `find` recon 已精确停止，收口无孤儿。
- 临时副本目录 /tmp/r469_cardB_* 已 shutil.rmtree 删除（证据 SECTION 4 记录 removed=True）。
- 仓库改动：仅写 _r469/cardB_summary.md 与 _r469/cardB_evidence.txt；未改任何门禁判据、常量、四件套或台账。
