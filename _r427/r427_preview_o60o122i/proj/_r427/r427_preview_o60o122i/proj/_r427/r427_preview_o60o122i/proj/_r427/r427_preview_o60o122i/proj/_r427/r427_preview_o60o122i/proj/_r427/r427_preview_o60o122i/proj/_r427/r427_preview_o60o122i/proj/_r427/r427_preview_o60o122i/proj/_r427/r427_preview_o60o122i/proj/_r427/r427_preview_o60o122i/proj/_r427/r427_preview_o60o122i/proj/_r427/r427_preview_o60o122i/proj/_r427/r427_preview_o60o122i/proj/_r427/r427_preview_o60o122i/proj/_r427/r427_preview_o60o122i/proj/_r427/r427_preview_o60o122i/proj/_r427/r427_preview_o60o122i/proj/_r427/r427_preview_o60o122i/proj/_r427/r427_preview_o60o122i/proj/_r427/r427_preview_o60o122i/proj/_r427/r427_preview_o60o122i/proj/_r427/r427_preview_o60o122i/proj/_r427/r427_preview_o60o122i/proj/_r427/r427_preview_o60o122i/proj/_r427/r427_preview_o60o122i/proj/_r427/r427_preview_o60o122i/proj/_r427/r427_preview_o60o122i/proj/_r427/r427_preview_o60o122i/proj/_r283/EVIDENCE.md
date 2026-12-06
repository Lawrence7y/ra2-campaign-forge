# R283 证据索引

镜像：ra2bench/gamemd.exe  sha256 前16 = 73201cc021497c95  size 4825360  ImageBase 0x400000
段表：.text 0x401000 vsize 0x3df38d raw 0x1000 | .rdata 0x7e1000 | .data 0x812000（文件后备止 0x87e000）

## 主会话脚本（按运行顺序）
| 文件 | 结论 | 控制 |
|---|---|---|
| m01_f402990.py | 0x402990 初探（判据缺陷版） | 4 PASS / 4 FAIL，已被 m02/m03 取代 |
| m02_shared_cleanup.py | 0x402990 唯一入口 0x406dcc e9；无 e8 调用者；无函数指针别名 | 9 PASS / 1 FAIL（P1 判据错） |
| m03_globals_fixed.py | 全段 disasm_lite 155215 条定界；0x815e98 / 0x87de28 / 0x87de2c / 0x87e728 引用普查 | 7 PASS / 0 FAIL |
| m04_owner.py | 0x402940 初始化体、0x402af0 节点构造器、helper 签名 | 4 PASS / 3 FAIL（判据错，m13 修正） |
| m05_tls_obj.py | [0x815e98]=0x87dd88；36 引用 0 写 | 5 PASS / 2 FAIL |
| m06_list.py | 0x815e9c=0x815ea0 自环；0x4073c0 链表头有效性判定 | 2 PASS / 1 FAIL |
| m07_recalc.py | 复算 #1040/#1041 全部数字 | 17 PASS / 1 FAIL（A7 判据错） |
| m08_fix_and_obj.py | 写谓词修正：0x87f668 84 读 + 42 写；0x87f665 42 读 0 写 | 3 PASS / 0 FAIL |
| m09_init_owner.py | 0x40296b 归属 0x402938；0x87de30 静态 0 | 5 PASS / 0 FAIL |
| m10_parent.py | 0x402938 全 22 条；0x87de28 4 写；0x87de2c 2 写 2 读 | 3 PASS / 1 FAIL |
| m11_api.py | 集群调用者普查 | 2 PASS / 1 FAIL |
| m12_registry.py | 0x402940 全 14 条；集群三入口调用者 | 4 PASS / 3 FAIL |
| m13_bss.py | .data 文件后备止 0x87e000；0x87f658/0x87f668 为 BSS | 5 PASS / 2 FAIL |
| **m14_final.py** | **收敛终态** | **16 PASS / 0 FAIL** |
| m15_audit_recalc.py | 审计三处订正复算（间接 call 3+39、ebp=0、体外写） | 10 PASS / 3 FAIL（自身 census 漏检） |
| m16_census2.py | raw-anchored census；0x87f665 体外 3 写、0x87f668 体外 2 写 | 4 PASS / 2 FAIL |
| **m17_vtable.py** | **CommandContainer ctor/dtor + 双 vtable + 42 注册块** | **8 PASS / 0 FAIL** |

## 子代理产物
- A_initcmd.py / A_initcmd.txt（#1040 hy4flash-free/exec，8 轮 129 s，8/8 控制）
- B_initrules.py / B_initrules.txt（#1041 hy4flash-free/exec，14 轮 99 s，8/8 控制）
- ../_r283r/audit10*.py + R283-D-AUDIT_deepseek.txt（#1042 deepseek/audit，24 轮 361 s，10 条全 CONFIRMED）

## 写入脚本
- w1_archive.py 13 PASS / 1 FAIL（W08 判据表述错，实测 board delta == archive delta == 22683，已复核）
- w2_append.py 25 PASS / 0 FAIL
- w3_pin.py 6 PASS / 0 FAIL（C16 新钉 21c19c4c71b0ee80，339 节全钉 unpinned 0）

## 门禁
lead/next_re_20261117_r14/check_disc.py（GATE_VER R166）exit 0。
反控提示：lead/next_re_20261117_r14_real/check_disc.py 是 R102 旧副本（17457 字节），跑它必报 C10/C11 两 FAIL。
