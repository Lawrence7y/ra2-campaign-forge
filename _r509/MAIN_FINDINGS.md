# R509 主会话复算结论

## 调度与卡况
- 两张 HY4-free 执行卡：task 2671（S509-R509-A，请 80 / 实 41 轮 5.08 分，_r509/cardA/ 四件套）、task 2672（S509-R509-B，请 80 / 实 38 轮 6.83 分，_r509/cardB/ 四件套）。wait_subagents 回执均为 succeeded，无 OVERTIME。
- B 卡如实披露同一 forensic.py 运行 5 次（修自身 import 错、POS 键拼写、step-24 编码口径与 judgements 字段），非逐条命令试探取证。

## 主会话独立复算
- 脚本 _r509/main_recompute.py，结果 _r509/main_recompute.json：24/24 PASS。
- 复算方法独立于子代理：disp32 字节锚点全文件扫描、E8 rel32 逐 raw 偏移重叠节映射、定点 capstone detail、pefile 导入表解析、正控/负控（错锚不构成同语义、deadbeef 字面 0）。
- A 卡关键复核：0x87c584 在 .data / file offset 4703620 / u32 初值 0x3f8=1016；disp32 锚点 84c58700 全文件恰 5 处（0x7c9473/0x7cf762/0x7cf778/0x7d0f9a/0x7d339b），唯一写站点 0x7cf778；IAT 0x7e1278=KERNEL32.dll!HeapAlloc；0x7c94a4..0x7c94ad 对齐序列 add esi,0xf / and esi,0xfffffff0 / push esi / push 0 / push [0xb78b9c]；0x7cd9f5 窗口内 push 0x18；0x7c9430 E8 入站 54（纯字节全偏移口径）。
- B 卡关键复核：0x69e7a0 字节 e8dbfdffff 解出 call 0x69e580（this 转发）；0x4aef42 push 0x20 → 0x4aef59 call 0x7c8e17 → 0x4aef5e mov esi,eax → 0x4aef71 call 0x69e740；0x4aef92 c70604217e00 写 [esi]=0x7e2104、0x4aefb6 c70670207e00 写 [esi]=0x7e2070；0x69e7f5/0x69e7f8 两条 lea 合成 base+24*index+8；E8 入站 0x69e580=5 / 0x69e740=13 / 0x69e7e0=54；0xb077bc 的 disp32 bc77b000 全文件 5 处，函数体内三读写点 0x69e5a9 读 / 0x69e6cc 写 / 0x69e706 写；该 VA 位于 .data 虚拟尾部，无文件字节属正确。

## 业务判定（字节层）
- Q1 同池判定：H2 分池成立。两路径共享 0x7c9430→0x7c9442 薄 thunk 与 HeapAlloc IAT 0x7e1278 回退，但 0x7cd9f5 路径 size 固定 0x18（CRITICAL_SECTION）且写回 0x87c2a8 数组，0x7c94b3 路径 size 为 align16(max(n,1)) 动态字节数且 eax 直接返回、无全局写回。0x87c584 是元素数上界（1016），5 处引用与 0x87c2a8 函数集合无交集。
- Q2 对象族判定：0x69e580 返回的是懒建 24 字节步长表基（缓存于 0xb077b4/0xb077b8、键 0xb077bc），非虚表对象；0x69e740 在 0x69e7a0 把自身 this 转发给 0x69e580，二者为同一对象族（H2 分离假设对 580/740 被拒绝）；H1 首槽虚表相等判据不适用（二者都不写偏移 0 虚表）。0x69e7e0 的源表确为 0x69e580 返回表基加 8+24*index，4 个 16 位字段扩成 4 个 dword。
- Q3 esi 来源：0x4aef5e 的 esi 来自 0x4aef59 call 0x7c8e17 的 eax（push 0x20，32 字节分配），非 0x69e740 返回值（后者在 0x4aef7c 存 [esp+0x14]）；0x4aef92/0x4aefb6 写的虚表属第三族对象，与 580/740 族分离。
- 仍缺动态证据（留 win-main）：0xb78b9c 堆句柄、0xb78b8c/94/98 池基址与 bitmap 初值、0x87c584 是否被启动期改写、0x7e2104/0x7e2070 运行期虚表取值、表基缓存身份。

## 边界
- 未改 EXE / FACT_INDEX / check_disc.py / 判据；未启动 gamemd.exe；无整段 detail；无孤儿进程；未追元审计与已判死线。
