# R209 第二段（2026-11-29）· 交付清单

## 主攻（gamemd.exe 静态本体第二段）
House 值域家族五函数闭环 + House INI 读写对全解 + 两全局数组口径 + E6 口径订正。

| 地址 | 定性 | 体条数 | 跨度 | ret |
|---|---|---|---|---|
| 0x510fb0 | name2id（`<Player @ A..H>` → 0x117b..0x1182） | 244 | [0x510fb0,0x5111d2) | 9× c3 |
| 0x510e10 | id2name（id → 串，len<0x10 预清零） | 56 | [0x510e10,0x510ec4) | 1× ret 4 |
| 0x510ed0 | id2slot（id → 0..7 → 表） | 42 | [0x510ed0,0x510f52) | 2× c3 |
| 0x68c030 | 有界取槽 `[ecx+eax*4+0x1180]` | 9 | [0x68c030,0x68c04d) | 2× ret 4 |
| 0x510f60 | valid8（0x117b..0x1182 成员测试） | 20 | [0x510f60,0x510fa6) | 2× c3 |
| 0x475540 | House INI 读（含 `push 0x1b0` 新建） | 62 | [0x475540,0x475609) | 4× ret 0xc |
| 0x475610 | House INI 写 | 76 | [0x475610,0x4756eb) | 1× ret 0xc |
| 0x510d10 | 静态不可达注册器（SendMessageA CB_ADDSTRING/SETITEMDATA） | 87 | [0x510d10,0x510e05) | 1× c3 |

## 口径订正 E6（本轮最重自错）
`disasm_lite` 遇坏字节返回不前进；「64KB 分块 + `cur += n`」静默丢字节：
全 `.text` 4,063,232 B 只解 **1,150,117** 条（消费率 28.3%，97 处坏字节）→ 逐字节重同步 **1,394,134** 条。
12 目标直接 call 计数上调；字节级 `E8`+rel32 第二口径 15 目标 **0 差异**。

## 判据
- `m43_suite.py`：**30 断言 0 FAIL**（m43.out），含 E6 反控。
- `p25_full.py`：全段重同步扫描 + 双口径对比。
- `p20_resync.py` / `p17_census.py`：call 计数三口径（v1 自错 E9 见 p17/p18 差异）。
- `p29_mk_v610.py` / `p30_repin.py` / `p31_four.py`：FACT_INDEX V610 与四件套落盘（全部 PASS）。

## 跨家族
- exec #629（hy4，24 回合 / 3.85 分 / 无 OVERTIME / 4 反控 / FAILS=0）→ `feeder_out.txt`
- audit #630（deepseek，13 回合 / 5.43 分 / 无 OVERTIME）TRUE 7 / PARTIAL 2 / FALSE 1，采纳 3 条

## 门禁
- `check_disc.py` exit 0（C16 未钉节 1 ≤ 上限 2，本轮不重钉）
- `facts_floors.py` exit 0（D0/D9/D10 全绿）
- `gate_runner.py` exit 0（G1=G2=G3=ok）
