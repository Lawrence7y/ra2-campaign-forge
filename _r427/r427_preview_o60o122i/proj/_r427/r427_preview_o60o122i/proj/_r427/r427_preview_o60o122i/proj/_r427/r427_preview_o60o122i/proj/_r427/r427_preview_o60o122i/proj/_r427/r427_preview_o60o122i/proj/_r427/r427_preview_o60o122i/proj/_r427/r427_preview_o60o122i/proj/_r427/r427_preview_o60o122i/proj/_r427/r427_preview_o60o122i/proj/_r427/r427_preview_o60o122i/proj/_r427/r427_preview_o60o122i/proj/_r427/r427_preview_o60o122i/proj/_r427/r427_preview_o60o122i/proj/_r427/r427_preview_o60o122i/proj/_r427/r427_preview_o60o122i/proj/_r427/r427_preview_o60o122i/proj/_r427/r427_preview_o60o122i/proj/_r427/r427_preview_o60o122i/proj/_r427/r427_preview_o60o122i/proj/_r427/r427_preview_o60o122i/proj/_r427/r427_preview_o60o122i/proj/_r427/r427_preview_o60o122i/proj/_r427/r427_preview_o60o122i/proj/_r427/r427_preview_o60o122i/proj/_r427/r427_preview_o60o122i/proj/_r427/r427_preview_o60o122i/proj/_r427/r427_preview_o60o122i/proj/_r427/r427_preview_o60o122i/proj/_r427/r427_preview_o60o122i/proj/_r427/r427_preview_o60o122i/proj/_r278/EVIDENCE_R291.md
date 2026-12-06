# R291（harness 轮次 278）证据索引

全部数字由本目录脚本实测（单命令输出），无预估。二进制 `ra2bench/gamemd.exe` sha256 `73201cc0…f67476`，
反汇编台账 `_r281_lead/insn.tsv`（1392706 行）sha256 `3677ef4c…55bd6e`。

## 开局问题
上一轮定下 ATC/CC 四视图，但「视图 0 槽数上界静态未定」。本轮问题：槽数能否被**物理字节**钉死，而非口径截断？
判别观察：u32(T+4n) 是否为合法 COL。成立 ⇒ 硬边界；为 0 且其后无 COL ⇒ 只能靠同构族一致性，须如实标「无物理边界」。

## 判据（本轮建立，后续可复用）
- TypeDescriptor：+0 dword == 0x7f9594（魔数），+8 起 `.?AV`/`.?AU` 名
- BaseClassDescriptor：+0 pTD / +4 类名长 / **+8 mdisp** / +0xc pdisp / +0x10 vdisp / +0x14 attr
- ClassHierarchyDescriptor：+8 基类数 n / +0xc BaseClassArray
- CompleteObjectLocator：+4 offset / +0xc pTD / +0x10 pCHD
- vtable 判据：`u32(T-4)` 是 COL

全镜像：TD 988 / COL 1214 / 类名 954 / 候选表 1275。

## 主结果（脚本 + 行号定位）
| 结论 | 脚本 | 关键地址 |
|---|---|---|
| ATC 四视图 27/6/1/1，27 为物理上界 | `m22_final.py` A/B | 0x7fb210/1a8/190/178；0x7e206c=0x7fb260(BSurface COL) |
| AC 四视图 24/6/1/1，24 为物理上界 | `m22_final.py` | 0x7fb118/008/ff0/fd8；0x7e1fb0=0x7fb160(INoticeSource COL) |
| CC 27 无物理边界 | `m22_final.py` | 0x7e4a94 = 0x0 |
| CHD mdisp {0,0,0,0,0,4,4,8,12} / {0,0,0,0,4,4,8,12} | `m22_final.py` | 0x7fb200 / 0x7fb108 |
| 接口表 ≠ 视图表（0x4c9150 vs 0x410580/0x410590） | `m22_final.py` | 0x7e1fbc / 0x7e1fb4 / 0x7e1f2c / 0x7e1f24 |
| 三处 INotice vptr 死存储（区间零 call） | `m22_final.py` | 0x410174→0x4101a5；0x4101c2→0x4101dd；0x6e8008→0x6e804c |
| 0x6e8000 是派生构造器（末端覆盖 TaskForceClass 四表） | `m23_recalc_audit.py` | 0x6e807e..0x6e8092 → 0x7f4680/4664/465c/4654 |
| 13 类 (0,27) / 25 类 (0,24)，超集 26 | `m21_fam27.py` | — |
| 位移普查 18937 / 341 组；27 槽分项 11359 | `m22_final.py`、`m23_recalc_audit.py` | — |
| MIX 家族 0x5301a0 + 0x530460（0x5304a0 非入口） | `m18_mixrecalc.py` | 0x53049f = lea ecx,[esp+0x10] 中间字节 |
| 0x7d5408 = strlen→malloc→strcpy，返回堆拷贝串指针 | `m18_mixrecalc.py` | call 35 / jmp 0 |

## 复算与门禁
- `m22_final.py` 45 PASS / 0 FAIL
- `m17_gate.py` 83 PASS / 0 FAIL
- `m23_recalc_audit.py` 8 PASS / 0 FAIL
- `m18_mixrecalc.py` 39 PASS / 0 FAIL（对执行卡 F 逐条独立复算）
- `check_disc.py` exit 0（sections 334、pinned 332、unpinned 2、hollow 0、missing 0）
- 五项 CR：1081 / 337 / 137 / 0 / 2952 全在位

## 自抓缺陷（本轮订正，写入四件套 K/M 节）
1. COL 的 offset 读成属性自身 +4（应为 `u32(u32(c)+4)`）⇒ offset-0 终止词普查首版全空
2. BCD 字段偏移整体错位（mdisp 应 +8）⇒ 九个 mdisp 全读成 0xffffffff
3. 24 族两口径混用（恰四 offset = 25 / 超集 = 26）
4. 位移普查只匹配 `0x` 前缀，漏 capstone 的十进制小位移（disp 4/8 记零，合计少 809）

## 跨家族审计
#1022 deepseek-v4.1-flash / audit（50 轮配额，8 轮 / 229 s）P1..P9 全 CONFIRMED。
三条收窄经主会话 `m23_recalc_audit.py` 复算成立并已采纳：
① 0x6e8000 是派生构造器；② 18937 与 11359 不是同一口径；③ 视图 4 的「6 槽」只对本族成立（全镜像视图 4 槽数集合 {0,5,6,50}）。
