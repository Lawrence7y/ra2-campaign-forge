# R293W 静态本体取证与跨家族审计（2026-12-03）

## 开工问题与区分判据
问一：网格重建器 0x58bdc0 究竟是什么对象，是否给 0x50 字节槽的 +0x38 播种 vptr 或指针？
判据：函数体内首个 c7 立即数写是否命中 RTTI vtable_va，+0x38 写的字节/源寄存器，函数体外调用者写 [0xabed10] 的寄存器是起点还是 cursor。
问二：0x59d510 内含 0x59e2ea 网格槽读的宿主对象静态类属是否可判，+0x38 是网格槽字段还是参数对象字段？
判据：真函数边界内的 this-vptr 立即数写映射 RTTI；0x59e2ea/0x59e2f2 两组基址和后续哨兵判定字节。

## 权威证据（PE raw + TSV + RTTI 三源一致，EXE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476）
1. 0x58bdc0..0x58be15 共 28 条指令，唯一 ret 0x58be15 c3（1 字节）。入口 8bc1 mov eax,ecx；0x58bdc2 33c9 xor ecx,ecx。体内 c7 仅 0x58bdf5 c74040ffffffff（[eax+0x40]=-1，非 RTTI vtable），E8 调用 0。
2. 0x58bdef 894838 = mov [eax+0x38],ecx（清零）；0x58be0e c6404a01 = mov byte [eax+0x4a],1。写入偏移并集 65/80，缺口 0x02..0x0b 与 0x4c..0x4f（其中 0x04..0x07 从未写），所以不是整块 0x4c 清零，而是部分字段播种 + 哨兵写入器。
3. 四个 E8 直接调用者：0x578ea7、0x57a109、0x5856ff、0x585d4e，全部 ct(...)==0x58bdc0。三簇 store：0x578eb2 892d10edab00（ebp 起点）、0x57a114 891d10edab00（ebx 起点）、0x58570a 892d10edab00（ebp 起点），均发生在 add 0x50 与 dim² 循环完成以后，证实 [0xabed10] 持有整块缓冲起点。
4. 0x59d510 真边界：上一 ret 0x59d506 c20c00；0x59e533 c21000 只是成功路径早退（其后 0x59e536 33ff 仍是码流），四条跳转 0x59e3c9/0x59e3fd/0x59e4c6/0x59e508 越过该 ret；真末条 0x59e62f c21000。完整函数体 1077 条（截断口径 1008 条少 69 条）。
5. 完整体内 c7 立即数 12 条全部写 [esp+...]（浮点常量），命中 RTTI vtable 0；对象级 [reg+0x38] 访存 14 处（截断口径只有 8 处，漏 0x59e57c/0x59e581/0x59e588/0x59e5f7/0x59e5fc/0x59e603）；宿主 this 静态类属不可判，CellClass/MapClass/WaypointPathClass 的 vtable 均未写入本函数对象。
6. 0x59e2c2 8b1510edab00 把网格基址加载到 edx；0x59e2d5 imul [0x89c2dc] 与 0x59e2e2 lea*5/0x59e2e5 shl4 组成 idx*0x50；0x59e2ea 8b4c1138 读 [ecx+edx+0x38] 是网格槽字段。0x59e2f2 8b4838 读 [eax+0x38] 是另一对象，eax 来自 0x59e2b7 call 0x578290（队列弹出，0x578290 8b8114010000 = [ecx+0x114]），不是入口 [ebp+8] 参数。
7. 哨兵链：0x59e2f5 3bcf 与 0 比较，0x59e2f9 81f9ffff0000 与 0xffff 比较，0x59e301 8b15180eaa00 读 [0xaa0e18]，0x59e307 895038 写回 [eax+0x38]。954 个 RTTI vtable 最小 0x7e1668，均不在 0..0xffff，故这是小整数哨兵替换不是 vptr 安装。
8. 正控：全表 c7 [reg],vtable_imm 命中 4616 处，例 0x401953 c70668167e00 -> CDFileClass 0x7e1668，证明扫描器有效。负控：0x5f1966 8b4e38（0x5f1960 拥有指针读）与 0x5f15fa 894838（NullModemClass 宿主）均在被审区间外，未混入统计。

## 子代理与复算
- task 1217 hy4flash-free/exec 申请 80 实跑 66 轮 8.95 分钟 [OVERTIME vs 8min]，交付 cardA.py/cardA.txt/summary.json，15 PASS/0 FAIL；函数边界以早退 0x59e533 为末条、+0x38 仅列 8 处，已由主会话订正。
- task 1218 hy4flash-free/exec 申请 80 实跑 26 轮 3.4 分钟无 OVERTIME，交付 cardB.py/cardB.txt/run.log/summary.json，31 PASS/0 FAIL；0x58bdc0 无 vptr 结论成立。
- task 1219 deepseek/audit 申请 50 实跑 38 轮 13.78 分钟 [OVERTIME]，交付 audit.py/audit.txt/summary.json，32 PASS/5 FAIL（FAIL 均为卡面错误期望值），首次指出边界与覆盖缺口；主会话不直接采信。
- task 1220 deepseek/audit 申请 50 实跑 26 轮 5.47 分钟无 OVERTIME，交付 audit2.py/audit2.txt/summary.json，总判定 PASS，四项主结论 CONFIRMED、一项字面覆盖 REFUTED。
- 主会话 _r293/r293w/lead_recalc.py：57 PASS/0 FAIL，逐项复核上述 1..8 条，订正上一 ret 0x58bdbf 与写入偏移并集 65；审计员结论均由主会话复算后采信。

## 结论与边界
成立：0x58bdc0 是无 vptr 的 0x50 槽部分字段初始化器，+0x38 清零且 +0x4a=1；三簇缓冲在写 [0xabed10] 前已由 dim² 次 0x50 步进构造完毕；0x59d510 宿主类静态不可判，+0x38 在网格槽与队列弹出对象上分别出现，0x59e2f2 链路属小整数哨兵替换。
未取得：0x59e2ea 网格槽 +0x38 具名字段类型、队列弹出对象与网格槽共享 +0x38 的动态语义、[0xaa0e18] 运行期值，均须 win-main 动态采样。不投动态项。
