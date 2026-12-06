## R377 · 2026-12-06 · 0x7cbed3 回调遍历器与 0x7cbeca 诊断路径分离

- 任务号：2237（HY4-free 申请80/回收17轮，H2，无 OVERTIME）、2236（HY4-free 申请80/回收28轮，OVERTIME 12.67min，因地址平移误用弃用）、2238（HY4-free 申请80/回收10轮，H2，无 OVERTIME）；主会话独立复算 50/50 PASS。
- 结论：两臂调用的 0x7cbed3 是 dword 数组回调遍历器，.data 区间为零开头指针数组而非字符串；字面 0x7cbea8/0x7cbecb 汇聚到 0x7cbeca -> 0x7cda56 的 IAT 间接调用，与 0x7cced3 -> 0x7ccc6a 的诊断格式化族分离。
- 卫生：看板 241 行无需归档，追加后保持 <=300；四件套 CR 保持 1081/337/137/0，归档 CR=2952；未启动 gamemd.exe、无整段 detail、无动态推断、未改门禁/FACT_INDEX、无孤儿取证进程。

## R378 · 2026-12-06 · 回调表入口与 IAT 锁释放链

- 任务 2240/2241（HY4-free，80 申请 / 17 与 9 实耗，harness 23/14，无 OVERTIME）交付：四个回调表指针均精确入口（前导 0xc3 ret、三类首指令形态、零直接 xref，判 H2）；IAT 0x7e11ec 解析为 KERNEL32.dll!LeaveCriticalSection，0x7cda56 用 [eax*4+0x87c2a8] 索引 lock 槽，0x7cbecc 压入索引 0xd 调用，71 个直接调用者经字节 E8 扫描确认，判 H1。
- 主会话 _r378/lead/lead_recompute.py 63/63 PASS，FINAL_VERDICT.md 落盘。CardA 首轮 sweep 控制失步后自修正 25/25 PASS；CardB 自修正控制后 14/14 PASS。
- 四件套 wx 备份 + SHA/CR 断言写入，五项 CR OK(1081/137/337/0/2952)，看板 247→253 行。未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。


## R379 · 2026-12-06 · 回调调用者族分离与有界临界区锁数组

- 任务号：2243（HY4-free 80 申请 / harness 29 轮 / 自报 13，H2，无 OVERTIME）、2244（HY4-free 80 申请 / harness 51 轮 / 自报 19，H1，OVERTIME 15.93min vs 8min）；主会话独立复算 28/28 PASS。
- 结论：0x7cbed3 四调用者分属两函数族，BSS 全局读写在第三族，否定单一 owner（H2）；0x87c2a8 为有界 48 槽临界区指针数组，稀疏预载 + 懒初始化（H1），teardown 上界 0x87c368，71 个 LeaveCriticalSection 直接调用者。
- 次优先门禁复测：check_disc.py 现态 2 FAIL（C16 348/350、C16b 249 未钉节），C11 十二永不 FAIL id 与 C7 三死分支、C20 realpath 一致均确认。
- 卫生：看板追加后 <=300 行；四件套 CR 保持 1081/337/137/0，归档 CR=2952；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。

## R380 · 2026-12-06 · 相邻指针表族分离与 BSS 全局四函数族

- 任务 2246（S380-R380-A，HY4-free 80 申请 / harness 45 轮 / 自报 20，无 OVERTIME）：0x815da4/0x815da8/0x815dbc 由 0x7cbdaf 族两次调用 0x7cbed3 注册，边界 [0x815da8,0x815dbc) 与 [0x815da4,0x812000)；0x815dc0/0x815dd4 由 0x7cbe1c 族两臂以 [0x815dc0,0x815dd0) 与 [0x815dd4,0x815ddc) 注册同一 walker，判 H2 不同族。0x7caed3 不是同一 walker；0x815de8 起为 RTTI/ASCII 区，不在任何注册范围。
- 任务 2247（S380-R380-B，HY4-free 80 申请 / harness 40 轮 / 自报 20，无 OVERTIME）：0xb78bac/0xb78bb0 的 39 个原始 dword 命中全部重同步 detail 解码，落在 0x7cca34/0x7ccb2e/0x7ccf44/0x7ccffc 四个 ret 边界函数组（2/29/1/7 次访问），与四个 walker 调用点零交集，无统一 esi/edi owner，判 H2 共享全局状态。
- 主会话 _r380/lead/lead_recompute.py 68/68 PASS，独立复算控制字节、表 dword、五个唯一 push 点、walker 差异、39 行 detail、四函数起点、17 个 E8 引用计数与 7 项负控。
- 卫生：看板归档 R332/R333 两段后追加本轮；五项 CR 保持 1081/337/137/0/2952，归档 CR 不变；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。

## R381 · 2026-12-06 · walker 注册前对象链与四族参数形状

- 任务 2249（S381-R381-A，HY4-free 80 申请 / harness 8 轮 / 自报 7，无 OVERTIME）：0x7cbdaf 族用 [0x87beb8]/[0x812000] 链压 0x815dbc/0x815da8/0x815da4 并于 0x7cbdc4/0x7cbdd3 调 walker；0x7cbe1c 族用 [0xb78204]/[0xb78bc0]/[0xb78bbc] 链压 0x815dc0/0x815dd4 并于 0x7cbe8b/0x7cbe9c 调同一 walker；无共同对象或字段来源，判 H1 独立链。
- 任务 2250（S381-R381-B，HY4-free 80 申请 / harness 13 轮 / 自报 12，无 OVERTIME）：0x7cca34/0x7ccb2e/0x7ccf44/0x7ccffc 四族为 cdecl 格式说明符处理流水线，BSS 0xb78bac/0xb78bb0 读写为格式状态标志（39 处 detail 确认，6 个直接 E8 引用确认），无函数指针/事件码派发，判 H1。
- 主会话 _r381/lead/lead_recompute.py 24/24 PASS：SHA256、8 组正控字节、5 个唯一 push、4 个 walker 调用、19/20 个 BSS 访问 detail 重同步、四族 E8 引用、负控与产物交叉核验。
- 卫生：看板归档 R334/R335 两段后追加本轮；五项 CR 保持 1081/337/137/0/2952，归档 CR 不变；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。

## R382 · 2026-12-06 · 0x87beb8 静态回调表与 0x87c2a8 索引判据

- 任务 2252（S382-R382-A，HY4-free 80 申请 / harness 3 轮 / 自报 2）未产出证据，按免费卡失败规则退避后同卡重试；任务 2254（harness 19 轮 / 自报 15，无 OVERTIME）交付 H1：0x87beb8 是 .data raw-mapped 静态 dword 表，前三项 0x7c8f46/0x7c8f5d/0x7c8f5d 指向 .text 代码，0x7cbdaf detail 解码为 mov eax,[0x87beb8]/test/je/call eax，随后压 0x815dbc/0x815da8 并调 walker 0x7cbed3。
- 任务 2253（S382-R382-B，HY4-free 80 申请 / harness 47 轮 / 自报 21，无 OVERTIME）交付限定 H2：0x87c368 - 0x87c2a8 = 0xc0 = 48*4，InitializeCriticalSection/LeaveCriticalSection 结构成立；但 71 个消费调用点中 detail 索引 {1,2,3,9,11,13,17,18,19,25,27} 不全在文件映像非零槽 {1,9,13,17} 内，否证“四槽即唯一使用索引”的字面 H1。
- 主会话 _r382/lead/lead_recompute.py.out.json 31/31 PASS：SHA256、段表、9 组正控、负控、Card A 8 dword 与 mov/test/call eax、Card B 48 槽/边界/IAT/71+55 调用点、两卡 verdict 与不变量；0x812000 校正为 0x7cbdce push 而非 cmp。
- 卫生：看板超 260 行时先归档最早两段再追加本轮；五项 CR 保持 1081/337/137/0/2952，归档 CR 不变；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。

## R383 · 2026-12-06 · 0x87beb8 回调入口属性与 0x87c2a8 文件映像外索引溯源

- 任务 2256（S383-R383-A，HY4-free 80 申请 / harness 16 轮 / 自报 15，无 OVERTIME）交付限定 H1：0x7c8f46 在首个 ret 前解码为 call 0x7c8f5e / call 0x7ceaff / mov [0xb781a0],eax / call 0x7ceaaf / fnclex / ret，其首个 callee 0x7c8f5e 写 [0x87c4d4]=0x7ceb82；0x7c8f5d 自身是单条 ret。零格式串 push、零 printf 类调用，判低层 thunk 加空回调，拒绝日志回调 H2 与不可判 H3。
- 任务 2257（S383-R383-B，HY4-free 80 申请 / harness 33 轮 / 自报 22，无 OVERTIME）交付 H1：0x7cda56 的 71 个直接 E8 调用点与 0x7cd9f5 的 55 个调用点全部 detail 验证；立即数索引 {1,2,3,9,11,13,17,18,19,25,27} 的 7 个文件映像外索引全在 [0,47] 内，每个调用点有界窗口均含到 0x7cd9f5 的直接 E8；唯一缩放表达式为 base 0x87c2a8/scale 4/零偏移，判同一惰性初始化种群，拒绝第二表 H2 与不可判 H3。
- 主会话 _r383/lead/lead_recompute.py.out.json 31/31 PASS：SHA256、段表、9 组正控、负控、两入口逐指令和 callee 全局写入、71/55 E8 集合、索引严格相邻验证、7 个额外索引上游初始化器 E8、两卡 verdict 与不变量。复算中修正了主脚本自身段名解析/E8 VA 映射/十进制立即数解析错误，修正后无反例。
- 卫生：看板超 260 行时先归档最早两段再追加本轮；五项 CR 保持 1081/337/137/0/2952，归档 CR 不变；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。

## R384 · 2026-12-06 · 0x7ceaff API 探测与 0x7cda56 残留索引溯源

- 任务 2259（S384-R384-A，HY4-free 80 申请 / harness 20 轮 / 自报 9，无 OVERTIME）判 H1：0x7ceaff 以 push KERNEL32 / call dword [0x7e1240] / push IsProcessorFeaturePresent / push eax / call dword [0x7e1250] / call eax 做 API 解析，两个 IAT 由 PE 导入表解析为 KERNEL32.dll!GetModuleHandleA 与 GetProcAddress；0x7ceaaf 的两个立即数 0x30000/0x10000 是 x87 精度控制 mask/value，经 0x7cbf49 掩码后由 0x7cbf14 执行 wait/fnstcw/fldcw 链，非分配 size 参数；全局读点 0x7cef82 cmp dword [0xb781a0],1 与 0x7ce687/0x7d2597/0x7dd8ea call dword [0x87c4d4] 均 detail 验证。零 .rdata 格式串与 printf 类调用。
- 任务 2260（S384-R384-B，HY4-free 80 申请 / harness 13 轮 / 自报 9，无 OVERTIME）判 H3：71 个 0x7cda56 E8 调用点中 70 个的 96 字节回看窗口无 0x87c2a8/0x87c368 字面；其中 19 个窗口无到 0x7cd9f5 的直接 E8；初始化器 0x7cd9f5 为按索引 cmp/lea 加递归调用，无 48 槽上界常量。有界证据不足以判同一初始化种群，也无第二表字节证据。
- 任务 2261（deepseek 跨家族审计，11 轮，只读）复算确认上述 8 个子项全部 PASS，并独立提出两处措辞更正：FPU 位于 0x7cbf49→0x7cbf14 包装链而非 0x7ceaff 本体；0x30000/0x10000 为精度控制 mask/value 而非 size 参数。主会话 _r384/lead/lead_recompute.py 53/53 PASS，含 0x7cef82 7 字节整指令与 0x7cef83 伪指令对照、0x7c8aaf/0x7c8de1/0x7c940d 重同步、19/70 窗口计数与负控。
- 卫生：五项 CR 保持 1081/337/137/0/2952；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。

## R385 · 2026-12-06 · 0xb781a0 读点守卫与 0x7cda56 残留站点局部 H2

- 任务 2263（S385-R385-A，HY4-free 80 申请 / harness 27 轮 / 自报 18，无 OVERTIME）判限定 H1：0x7cef82 cmp dword [0xb781a0],1 经 0x7cef89 je 守卫 0x7cef8f 直接 call 0x7d86d1；全文件 raw a081b700 两处为 0x7c8f50 写与 0x7cef82 读；0x7ceb20 call eax 由 GetProcAddress(IsProcessorFeaturePresent) 解析，零 .rdata 格式串与 printf 类调用。
- 任务 2264（S385-R385-B，HY4-free 80 申请 / harness 43 轮 / 自报 7，[OVERTIME: 实测 16.02 分 vs 预算 8.0 分]）判 H2 但主会话复算降级为局部 H2：71/55/19 站点计数正确，三处替代基址中 0x80a43d78ffffff00 与 0x836402fc00 分别实为 0x7cdc4a/0x7d4b2c 的 and 指令而非索引表达式，仅 0x7d947c lea ecx,[ebx*4+0xb78a80] 在残留站点 0x7d94b5 前窗成立。
- 主会话 _r385/lead/lead_recompute.py 48/48 PASS，含 0x7cef82/0x7ceb20 逐字节、IAT、19/71/55 计数、BSS 无 raw 与负控。
- 交叉家族审计任务 2265（deepseek 只读 14 轮）判 A1/A2/A4/B1/B2/B4 PASS、A3 QUALIFIED、B3 FAIL，主会话复算采纳。
- 卫生：看板 266 行先归档最早两段至 255 行再追加本轮；五项 CR 保持 1081/337/137/0/2952，归档 CR 不变；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。

## R386 · 2026-12-06 · 0x7d86d1 判 H2 与 0xb78a80 表构造器 writer 改判 H1

- 任务 2267（S386-R386-A，HY4-free 80 申请 / harness 6 轮 / 自报 5，无 OVERTIME）判 H2：0x7d86d1 为 8 指令 21 字节 FPU 包装器（0x7d86e5 ret），唯一 direct call 0x7d7ee0 的传递闭包在 0x7d7f02 ret 且无 probe-chain 引用；守卫窗口 0x87c4f0/0x87c4fa 为 fld xword 读取点属另一常量族。
- 任务 2268（S386-R386-B，HY4-free 80 申请 / harness 15 轮 / 自报 10，无 OVERTIME）原判 H2 被审计 2269（deepseek 26 轮，[OVERTIME: 8.37' vs 8.0']）推翻，主会话复算改判 H1：0x7d3186 mov [0xb78a80],esi 是 0x480 字节表构造器 writer，ebx 为 0x7d93b1 xor→0x7d9452 inc 循环计数器，0x7d947c lea ecx,[ebx*4+0xb78a80] 为 scale4 索引；0x87c2a8 族含 0x7cda38 register-indirect writer。审计 B3/B4 FAIL 被采纳。
- 主会话 _r386/lead/lead_recompute.py 50/50 PASS（含 4 处首版判据错误修正：call 目标非全局、函数按首 ret 截断、fld 内存操作数、C3 窗口扩至 0x7cda80）。
- 卫生：看板 263 行先归档 R341/R342 两段至 252 行再追加本轮；五项 CR 保持 1081/137/337/0/2952，归档 CR=2952；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。

## R387 · 2026-12-06 · 0x7d3186 32记录表构造静态 H1 与 0x87c2a8 初始化器边界 H2

- 任务 2271（S387-R387-A，HY4-free 80 申请/harness 19 轮/自报 19，[OVERTIME: 9.1' vs 8.0']）判静态 H1：0x7d3186 mov [0xb78a80],esi 为 writer，0x7d318c mov [0xb78b80],0x20 为 sentinel，0x7d3196 lea eax,[esi+0x480] 首轮上界，0x7d31af/0x7d31b7 重载重算，0x7d31b4 add esi,0x24 唯一归纳写，0x7d31bc jmp 0x7d319c 回边，0x7d31be 出口；0x480/0x24=32 余 0。0xb78a80 BSS-only，未声明运行时事实。
- 任务 2272（S387-R387-B，HY4-free 80 申请/harness 11 轮/自报 11，无 OVERTIME）判 H2：0x7cd9f5 初始化器 97 字节至 0x7cda55 ret，唯一槽写 0x7cda38 mov [esi],edi，递归 0x7cda26→0x7cd9f5，辅助 0x7cda44→0x7cda56；IAT 0x7e11f4/0x7e11e8/0x7e11ec 解析为 KERNEL32!InitializeCriticalSection/EnterCriticalSection/LeaveCriticalSection；48 槽边界 0x87c368-0x87c2a8=0xc0 在相邻 teardown 0x7cd9ca/0x7cd9d0 的 cmp/jl 中，初始化器内无 48/0x30/0x87c368 比较。
- 审计 2273（HY4-free 只读 5 轮，无 OVERTIME）A1/B1 QUALIFIED（两处卡片正控为 15 字节前缀）、A2/B2/B3 PASS、A3/A4/B4 QUALIFIED；主会话复算确认 ebx 五处写入并接受 A3 限定。_r387/lead/lead_recompute.py 65/65 PASS。
- 卫生：看板 259 行无需归档，追加后 <=300；五项 CR 保持 1081/337/137/0/2952，归档 CR=2952；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
## R388 · 2026-12-06 · 0xb78a80/0x87c2a8 独立两族 H2 与 0x87c2a8 teardown H1
- 任务 2275 S388-R388-A HY4-free 80申请/harness20轮/自报5：H2，179 指令与 68 命中无跨族同指令引用；0x7d94f1 cmp [0x87c2a4],1 只是 B 族标志读取，0x7d951f 写回仍为 A 族槽。
- 任务 2276 S388-R388-B HY4-free 80申请/harness10轮/自报9：H1，teardown 0x7cd989..0x7cd9f4 34 指令，esi 从 0x87c2a8 每轮 +4 至 0x87c368 回边，edi=[0x7e11e4]=KERNEL32!DeleteCriticalSection，尾部四槽 push/call edi 同族，0xc0=48 dwords。
- 主会话 _r388/lead/lead_recompute.json 39/39 PASS；12 处 bytes16 正控、5 个 raw 计数、IAT 4字节 stride、teardown 边界与尾部调用均复算；看板 266 行无需归档，追加后 273 行；五项 CR 全 OK(1081/137/337/0/2952)；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
## R389（2026-12-06）

- 静态主攻两项并复算：任务 2278(Card A，HY4-free 请求80/实际7轮，无OVERTIME)方法误用绝对 dword census 得 H2；任务 2280(Card A2，请求80/实际5轮，无OVERTIME)用 .text 64KB 分块 disasm_lite 重算得 H1，11 个直接 call：0x7d94c4 在 0x7d5647/0x7d9679，0x7d96a8 在 0x7d2a9e/0x7d3101/0x7d7662/0x7d94ad，0x7d9707 在 0x7d2aac/0x7d3148/0x7d570c/0x7d7678/0x7d969a，0x7d9601 零直接调用；A2 与主会话逐项一致。
- 任务 2279(Card B，HY4-free 请求80/实际10轮，无OVERTIME)判 H1：0x87c2a4 四处 raw 命中均为 cmp dword ptr [0x87c2a4],1 的 READ，分属 0x7d5fxx/0x7d94fxx 两族，单一共享 dword 标志，非局部状态字节；未断言运行时值。
- 主会话 _r389/lead/lead_recompute.json 51/51 PASS(13 组 bytes16/raw 计数/flag 分类/11 调用者/IAT 4字节步长/teardown/正负控/符号表)；看板 252 行无需归档，追加后 261 行；五项 CR 全 OK(1081/137/337/0/2952)；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
## R390（2026-12-06）

- 静态主攻两项并复算：任务 2282(Card A，HY4-free 请求80/实际16轮/自报7，无OVERTIME)判 H2，0x7d9679→0x7d94c4(e846feffff,-442) 与 0x7d94ad→0x7d96a8(e8f6010000,+502) 为分离调用者，pre-call 参数装配各自独立，ret 0x7d94c3 精确位于 caller/callee 之间，无共享栈帧。
- 任务 2283(Card B，HY4-free 请求80/实际7轮/自报6，无OVERTIME)判 H2，0x87c2a4 全文件 4 处 raw dword，全 .text 分块扫描 4 个指令命中全为 READ(cmp [0x87c2a4],1)，零静态 WRITE；raw 命中地址=指令起点+2 口径两方一致。
- 主会话 _r390/lead/lead_recompute.json 24/24 PASS、_r390/lead/audit_subagents.json 30/30 PASS；看板 257 行无需归档追加后 262 行；五项 CR 全 OK(1081/137/337/0/2952)；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
## R391（2026-12-06）

- 静态主攻两项+审计并复算：任务 2285(Card A，HY4-free 请求80/实际30轮/自报13，无OVERTIME)判 H2，剩余 9 个 rel32 调用者逐指令有界 decode 全部有 pre-call push/mov 与 caller/callee 间 ret/leave，无共享栈帧。
- 任务 2286(Card B，HY4-free 请求80/实际11轮/自报10，无OVERTIME)判 H2，0x87c2a4 全文件 4 处 raw dword 全为 cmp READ，全 .text 分块扫描 4 命中/0 立即数装载/0 静态间接写。
- 任务 2287(Audit，HY4-free 请求65/实际17轮/自报14，无OVERTIME)：9/9 A + B + 27 控制全 CONFIRMED，0 findings；如实记录 0x7e2aac jo 例外。主会话 146/146 + 75/75 PASS；看板先归档 R347/R348 两段后 248 行，追加后 255 行；五项 CR 全 OK(1081/137/337/0/2952)；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。

## R392（2026-12-06）

- 静态主攻两项并复算：任务 2289(Card A，HY4-free 请求80/实际20轮/自报10，无OVERTIME)卡片正控制错配如实记录，按真实字节判 H2：0x7d94c4/0x7d96a8/0x7d9707 不共享单一 vtable，0x7d96a8 ret 在 0x7d9706、0x7d9716 模式归属 0x7d9707。
- 任务 2290(Card B，HY4-free 请求80/实际11轮/自报5，无OVERTIME)判 H2：0x87c2a4 四处 raw dword 全为 cmp READ，全 .text 64KB 分块 1,150,117 指令中 0 立即数装载/0 写指令。
- 任务 2291(Audit，HY4-free 请求65/实际45轮/自报40/SUMMARY写12，无OVERTIME)：A/B CONFIRMED、13/13 控制 CONFIRMED、0 findings。主会话 35/35 PASS；看板先归档 R349/R350 两段至 239 行，追加后 243 行；CR 全 OK(1081/137/337/0/2952)；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。

## R393（2026-12-06）

- 静态主攻两项并复算：任务 2293(Card A，HY4-free 请求80/实际24轮/自报9，无OVERTIME)判 H1，0xb78a80 三处 0x480 分配链写表槽与计数，36 字节对象 +0/+4/+8 有静态写、+0xc 仅临界区参数；0x87c2a8 独立 4 字节句柄表由 0x7cda38 写入。
- 任务 2294(Card B，HY4-free 请求80/实际16轮/自报8，无OVERTIME)判 H1，三入口 stride=(idxand31)*9*4=36；其 IAT 子项全部 unresolved 被判 DISPUTED。
- 任务 2295(Audit，HY4-free 请求65/实际37轮/自报13，无OVERTIME)：A/B 主结论 CONFIRMED、控制全 CONFIRMED、10 findings 均为 IAT 子项。主会话 59/59 + 11/11 PASS；看板 245 行无需归档，追加后 248 行；CR 全 OK(1081/137/337/0/2952)；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。

## R394（2026-12-06）

- 静态主攻两项并 HY4 审计+主会话复算：任务 2297(Card A，HY4-free 请求80/实际6轮/自报4，无OVERTIME)判 H1 核心，0x7c9430 到 0x7c9442 到 0x7d06e8 的直接边成立，末端 mov eax,[0xb782c8]/call eax 是全局回调 thunk 而非具名分配 API；11 调用者子项被否证(实测54)。
- 任务 2298(Card B，HY4-free 请求80/实际18轮/自报13，无OVERTIME)判 H1 核心，0xb78b80 计数比较加 jae 守卫 0xb78a80 表访问，三处计数写回 0x7d318c/0x7d3210/0x7d9475；扫描数与控制串误抄指控均被否证。
- 任务 2299(Audit，HY4-free 请求65/实际16轮/自报15，无OVERTIME)：A1/A2/A3/B2/B3/B5 CONFIRMED，A4/B1/B4 QUALIFIED；主会话重同步扫描 1,394,300 指令/54 调用者/38+21 引用复算一致，54/54 PASS。看板 251 行无需归档，追加后 255 行；CR 全 OK(1081/137/337/0/2952)；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。

## R395（2026-12-06）

- 静态主攻：0xb782c8 setter 写入 0x7d06d2 a3c882b700 实证；BSS 零填充；直接 thunk 调用者 skipdata 口径 3 处（0x7c9461/0x7d1063/0x7d33df）。任务 2301/2302/2303 分别 34/1/13 harness 轮，2302 标记 OVERTIME（14.95min vs 8min），主会话 25/25 + 6 项审计复核收口。CR OK(1081/137/337/0/2952)；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。

## R396（2026-12-06）

- 静态主攻：0x7d06e8 三处调用者参数实证（0x7c9461 push [esp+4]；0x7d1063/0x7d33df push esi）；setter 0x7d06c1/0x7d06d7 两调用夹住 a3 c8 82 b7 00 写入，IAT 0x7e11e8=Enter/0x7e11ec=Leave，helper 索引 0x87c2a8。任务 2305/2306/2307 分别 5/27/18 harness 轮，2306 OVERTIME（8.65min vs 8min），主会话 26/26+4/4+7/7+13/13 PASS 复算。看板归档最早 2 段后追加 252 行；CR OK(1081/137/337/0/2952)；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。

## R397（2026-12-06）

- 静态主攻：三处 thunk 0x7d06e8 调用参数 H2 分歧源；0xb782c4 guard 与 0xb782c8 callback 相邻独立。任务 2309/2310/2311 分别 52/7/14 harness 轮，均无 OVERTIME；主会话独立复算 17/17 PASS。看板 252 行无需归档，追加后 254 行；CR OK(1081/137/337/0/2952)；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。


## R398（2026-12-06）

- 静态主攻：0x7c9430 wrapper 栈深纠正，0x7c945d [esp+4] 为调用者入参非全局副本；0x7d1040/0x7d3391 共享 16 字节对齐 idiom。任务 2313/2314/2315 分别 4/6/未产出 harness 轮，主会话 A1-A7 复算全 PASS。看板 259 行，CR OK(1081/137/337/0/2952)；未启动游戏、未整段 detail、无孤儿进程。

## R399（2026-12-06）

- 静态主攻：0x7c9430 的 54 个调用者入参来源 H2（register 34 / immediate 18 / caller_stack_slot 1 / global_load 1）；0x7d1040/0x7d3391 对齐后 esi 为长度/计数消费 H1。任务 2317/2318 harness 12/16 轮无 OVERTIME，主会话 34/34 PASS。看板 262 行；CR OK(1081/137/337/0/2952)；未启动游戏、未整段 detail、无孤儿进程。

## R400（2026-12-06）

- 静态主攻：0x12 为 allocator wrapper 长度上界 18 字节（H3）；16 对齐值为 HeapAlloc/HeapReAlloc 的 dwBytes（H1）。任务 2320/2321 harness 21/8 轮，2321 OVERTIME；主会话 29/29 PASS。看板归档 R353/R354 后 260 行；CR OK(1081/137/337/0/2952)；未启动游戏、未整段 detail、无孤儿进程。

## R401（2026-12-06）

- 静态主攻：2323 判 0x12=WAVEFORMATEX 18 字节结构长度 H2（纠正 R400 H3），2324 判 0x12 经对齐为 HeapAlloc dwBytes 字节数 H1（OVERTIME 0.78min）。主会话 34/34 PASS；看板 260 行；CR OK(1081/137/337/0/2952)；未启动游戏、未整段 detail、无孤儿进程。
## R402（2026-12-06）WAVEFORMATEX 返回指针落点与 HeapReAlloc dwBytes 双 H1
- 2326(Card A HY4-free 33轮 OVERTIME 12.83min)：0x408610 约定 ecx=IStream*/edx=WAVE 头/栈 BYTE**；eax=0x7c9430 堆分配 WAVEFORMATEX*；0x407c63 存 [esi+0x9c]；H1。
- 2327(Card B HY4-free 33轮)：HeapReAlloc 0x7e12a4 的 FF15 0x7cfe44/0x7d104d，dwBytes 经 lea+shl 或 16 对齐=字节数；H1。
- 门禁现态 2 FAIL(C16/C16b)，R137 五 FAIL 过期；C11 十二 id 来历核清。主会话四份复核 53 项 PASS；看板先归档 2 段 263→252 行；五项 CR OK。未启动 gamemd、未整段 detail、未改门禁/FACT_INDEX、无孤儿。

## R403（2026-12-06）0x407b61 IStream/vtable 实证与 0x7208dc 释放说纠偏
- 2329(Card A HY4-free 27轮)：0x407c4c IStream*=[esi+0x7c]，0x407c6e call [eax+0x28] 虚调，0x407c63 返回指针存 [esi+0x9c]；H1。
- 2330(Card B HY4-free 40轮)：0x7208dc call 0x7c9380 是 64 位除法辅助非 free；窗口内无 HeapFree、无 [esi+0x9c]；H3，纠正 R402。
- 主会话独立复算 29/29 PASS；看板 256 行无需归档；五项 CR OK；未启动 gamemd、未整段 detail、无孤儿。
## R404（2026-12-06）0x407b61 字段重写与 0x408560 尺寸链
- 2332(Card A HY4-free 21轮/2.32min无OVERTIME)：H3，0x407b61在0x408610前两次分配重写[esi+0x7c](0x407bcd/0x407c0d)，0x407c6e call [eax+0x28]，0x407c63存[esi+0x9c]；143条4写/8读/2分配。
- 2333(Card B HY4-free 63轮/13.52min，[OVERTIME 13.52min vs 8min])：H1，0x408560算edx*1000/[ecx+0x14]，0x7208ce→0x7208dc→fild→fstp [edx+0x284]闭合；主会话纠偏[ecx+0x14]=format+0x2c缓存dword，非WAVEFORMATEX核心字段。
- 主会话复算48/48 PASS，E8扫描0x408560 1处/0x7c9380 6处；看板归档R357/R358两段261→249行；四件套CR OK；未启动gamemd、未整段detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。

## R405（2026-12-06）双 vtable 身份与缓存槽写入来源

- 2335(Card A HY4-free 17轮/4.2min无OVERTIME)：H1，0x7f0904=RawFileClass、0x7e16b0=CCFileClass，两表. rdata 内13/16槽不同、slot 0x28为0x65cf00/0x473ba0，符号表显式命中。
- 2336(Card B HY4-free 47轮/3.75min无OVERTIME)：H2，[ecx+0x14]由0x408610内三处mov [ebx+0x14],eax写入，为WAVEFORMATEX派生整数非指针；fstp前edx由0x7208e1重载。
- 主会话复算84/84 PASS，E8扫描0x408560 1处/0x7c9380 6处；看板253行无需归档；四件套CR OK；未启动gamemd、未整段detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。

## R406（2026-12-06）WAVEFORMATEX 字段写入链与二级指针容器缩放索引

- 2338(Card A HY4-free 31轮/5.13min无OVERTIME)：H1，0x408610 fmt分支esi为18字节WAVEFORMATEX缓冲，[esi+8]落nAvgBytesPerSec偏移槽；0x408795/0x408798/0x4087b6/0x4087c3缓存槽写入与两次覆写链。
- 2339(Card B HY4-free 30轮/3.32min无OVERTIME)：H2+H3，0x7208e1 [ebp]为二级指针容器非vtable对象；esi由0x720833 lea esi,[ebx*4]缩放，0x7208cc add ebp,esi，0x7208ec fstp [edx+0x284]；8b5500全段710处。
- 主会话复算82/82 PASS；看板259行无需归档；四件套CR OK；未启动gamemd、未整段detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。

## R407（2026-12-06）数组下标循环与 sar 条件改写

- 2341(Card A HY4-free 49轮/5.48min无OVERTIME)：H1+H4，0x7207f0内edi=ecx对象自有数组、0x720833 lea esi,[ebx*4]、0x720925/0x720926/0x720928构成下标循环；0x7208c1/0x7208cc/0x7208e1/0x7208ec写链不变。
- 2342(Card B HY4-free 29轮/4.05min无OVERTIME)：H1+H5，0x40876a/0x408789写[ebx+0x10]，0x4087b0 mov ecx,[ebx+4]改写sar条件；894310窗口0/全段18，894314窗口3/全段35。
- 2343(Audit HY4-free 15轮/3.23min无OVERTIME)：现态2 FAIL复测；截断说被主会话否证，自然收缩需显式重钉；本轮不改门禁。主会话复算69/69 PASS；看板归档最早2段后追加260行；四件套CR OK；未启动gamemd、未整段detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
## R408（2026-12-06）0x7207f0 ecx 全局来源与 0x408610 fmt 分支互斥双实证
- 任务2345(Card B，HY4-free 请求80/实际14轮，无OVERTIME)：0x408610 [ebx+0x10] 两写互斥（0x40876a tag=0x11 写2 / 0x408789 tag=1 写 wBits>>3），[ebx+4] 标记常量1/0，cmp ecx,2 恒跳；窗口448B sha 401df222…67db。
- 任务2346(Card A，HY4-free 请求80/实际29轮，无OVERTIME)：0x7207f0 恰3处直接call(0x4795cd/0x52c934/0x530d00)，ecx 来自全局0xa83d10(引用114)，数据引用0/vfunc0；反控0x7207f1命中0。
- 主会话 _r408/lead/lead_recompute.json 关键数字全通过；纠正894314边界32→35、分支点0x408751→0x408758；看板归档R361/R362后追加R408；五项CR OK(1081/137/337/0/2952)。未启动gamemd.exe、未整段detail、未改门禁/FACT_INDEX、无孤儿进程。

## R409（2026-12-06）0xa83d10 BSS 对象本体与 fmt 分支 imul 链双实证

- 任务2348(Card A HY4-free请80/实际44轮，无OVERTIME)：H1，0xa83d10 落 .data BSS（delta 0x271d10 > raw 0x6c000）初值零；b9 10 3d a8 00 字节签名 114/反控 0；三处 0x7207f0 call 的 ecx 均来自该全局。
- 任务2349(Card B HY4-free请80/实际20轮，无OVERTIME)：H2（更正），窗口 0x408610..0x4087df sha 320c5f19...a8577；imul 在 0x40879e/0x4087aa，0x4087b6 为 mov，[ebx+4]=1 触发 sar、=0 不触发，[ebx+0x14] 写 3 处（0x408798/0x4087b6/0x4087c3）。
- 主会话独立复算通过，纠正 disasm_lite 漏报 114→1 与 imul 位置；看板 252 行无需归档；五项CR OK(1081/137/337/0/2952)。未启动gamemd.exe、未整段detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
## R410（2026-12-06）0xa83d10 字段初始化缺位与 0x14 字节率语义双实证

- 任务2351(Card A HY4-free请80/实际36轮，[OVERTIME 19.43' vs 8'])：H2，0xa83d10 的 +0x18/+0x24 静态无写点（lea 0 / reg!=ecx 立即数 0 / 绝对写 0 / ecx 后窗口写 0），正控 b9=114、反控 0。
- 任务2352(Card B HY4-free请80/实际44轮，无OVERTIME)：H1，0x408610 输出 +0x14=bytes/sec；唯一消费者 0x408560 以 RIFF data 字节数/字节率得毫秒；唯一 E8 call 点 0x7208ce，同源链闭合。
- 主会话独立复算通过，纠正 Card A +0x3c 写口径（4 处）不改裁定；看板 257 行无需归档；五项CR OK(1081/137/337/0/2952)。未启动gamemd.exe、未整段detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。

## R411（2026-12-06）静态结论复算与 +0x18 写点订正
- 任务 2354(Card A，HY4-free 请80/实际42轮，6.05min 无OVERTIME)：H2，复算五组结论，订正 0xa83d10+0x18 静态写：0x4e7e77 对齐绝对写 891d283da800（条件清零）1 处，+0x24 绝对写 0；114/反控0/三处+0x14写/唯一0x408560 call/指针校验全部吻合。
- 任务 2355(Card B，HY4-free 请80/实际22轮，2.73min 无OVERTIME)：H1，+0x3c 绝对写 4 处（0x52d9de/0x685231/0x688109/0x68ace9）成立；紧邻调用目标 0x720b20×22/0x720ea0×20/0x721210×16/0x720bb0×7/0x720fd0×6/0x7207f0×2；语义弱化为仅两处可证对象指针写。
- 主会话 _r411/lead/recompute.py 44/44 PASS；看板先归档最早 R363/R364 两段再追加本轮；五项 CR OK(1081/137/337/0/2952)；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。

## R412（2026-12-06）0xa83d10 初始化器与毫秒转秒字段链静态实证
- 任务 2357(Card A，HY4-free 请80/实际34轮，5.00min 无OVERTIME)：H2，0x4e7e30 mov ecx,0xa83d10→0x4e7e35 call 0x720960，初始化器 0x72097f 写 [eax+0x18]、0x72099a 写 [eax+0x24]；条件清零 0x4e7e77 唯一绝对写 891d283da800，寄存器订正为 ebx；+0x18 绝对写恰 1、反控 0xa83d29 命中 0。
- 任务 2358(Card B，HY4-free 请80/实际50轮，5.47min 无OVERTIME)：H1 精修，0x7208ce call 0x408560→0x7208dc call 0x7c9380 内两次 div 1000→0x7208ec fstp [edx+0x284] 存秒浮点；0x720e61 fld 同字段→0x720e67 call 0x7c5f00；全 .text 直接 call 0x408560 仍 1 处。
- 审计 2359(deepseek recheck 7 轮)一致但警示窗口起点对齐/线性 disasm 失步；主会话 _r412/lead/recompute.py 43/43 PASS；看板 256 行无需归档；五项 CR OK(1081/137/337/0/2952)；未启动 gamemd.exe、未整段 detail、未改门禁/FACT_INDEX、无孤儿进程。
## R413（2026-12-06） 0x720960 唯一构造调用与 0x7c5f00 通用 helper 静态定论
- 任务 2361（Card A，HY4-free 请 80/实际 13 轮，3.92min 无 OVERTIME）：H1，0x720960 直接 E8 调用唯一于 0x4e7e35，前序 mov ecx,0xa83d10，0x4e7e58 写 [0xa83d24]=0x7ea584，反控 0x720961=0、0xa83d29=0。
- 任务 2362（Card B，HY4-free 请 80/实际 7 轮，6.37min 无 OVERTIME）：H1，0x7c5f00 直接 E8 调用 2029 处，0x7c9380 六处，0x7c5f01 零处；0x720e61 fld [edx+0x284]→call 0x7c5f00 不能推出 0xa83d10 对象身份。
- 主会话 _r413/lead/recompute.py 36/36 PASS；五项 CR OK（1081/137/337/0/2952），看板先归档最早 R365/R366 两段后追加本轮；未启动游戏、未整段 detail、未改门禁/FACT_INDEX、无孤儿进程。
## R414（2026-12-06）0x7c978a 注册链与 0x7ea584 纯虚表静态定论
- 任务 2364(Card A，HY4-free 请 80/实际 15 轮，2.50min 无 OVERTIME)：H1 atexit 类注册，0x4e7e3f call 0x7c978a 全 .text 336 处直接调用、push 0x4e7e50 唯一，首条 E8 实算目标 0x7c970c（修正卡面文字 0x7c9708）。
- 任务 2365(Card B，HY4-free 请 80/实际 32 轮，3.25min 无 OVERTIME)：H1 纯虚表，0x7ea584 起 23 连续函数槽，64 dword 中 text=51/thunk=9，无 type_info/??_7 标记，错锚 0x7ea585 反控成立。
- 主会话 _r414/lead/recompute.py 46/46 PASS；看板先归档最早两段后追加本轮；五项 CR OK（1081/137/337/0/2952）；未启动游戏、未整段 detail、未改门禁/FACT_INDEX、无孤儿进程。
## R415（2026-12-06）atexit 消费者 LIFO 循环与 0x7ea5c4 虚表入口漂移静态定论
- 任务 2367(Card A HY4-free 请80/实际6轮，3.17min 无OVERTIME)：0x7ea5c4=0x7ea584+0x40 同表尾部子数组入口漂移（7槽重叠、共享终止0x7ea5e0），非独立虚表/多继承；构造窗口唯一 vptr 写点0x4e7e58，卡面POS3实测7槽未达标已如实记录。
- 任务 2368(Card B HY4-free 请80/实际5轮，1.85min 无OVERTIME)：atexit 数组 [0xb78bc0,0xb78bbc) 存在独立降序 LIFO 消费者循环 0x7cbe56-0x7cbe7e（call eax@0x7cbe73、jae@0x7cbe7e）；0x4e7e50 直接E8调用0、LE32仅.text 0x4e7e3b一处。
- 主会话 _r415/lead/recompute.py 50/50 PASS；看板250行无需归档；五项CR OK(1081/137/337/0/2952)；未启动gamemd.exe、未整段detail、未改门禁/FACT_INDEX、无孤儿进程。
## R416（2026-12-06）atexit 退场调用链分离与独立第二虚表 0x7e16b0 静态定论
- 任务2370(Card A HY4-free 请80/实际10轮，2.58min 无OVERTIME)：消费者函数入口0x7cbe1c有4个直接调用者，与注册函数0x7c970c唯一调用者0x7c978e零交集，0x7c970c不直接转入循环。
- 任务2371(Card B HY4-free 请80/实际16轮，3.58min 无OVERTIME)：0x7e16b0为独立完整虚表(17槽/终止0/6处c706写回)，首槽0x4019a0同一构造子依次写0x7e16b0与0x7e1668到同一[esi]；216候选/768写回聚合一致，strict计数94/92不自洽故不采信92/86为精确值。
- 主会话_r416/lead/recompute.py 65/65 PASS；看板254行无需归档；五项CR OK(1081/137/337/0/2952)；未启动gamemd.exe、未整段detail、未改门禁/FACT_INDEX、无孤儿进程。
## R417（2026-12-06）双 vptr 覆盖写裁定与 C16 门禁现态复算
- 任务2373(Card A HY4-free 请80/实际16轮，3.13min 无OVERTIME)：0x4019a0同一[esi]先写0x7e16b0后写0x7e1668为覆盖写，最终vptr=0x7e1668；A/B写回6/7处，0x7cbe1c与两vptr无直接静态引用。
- 任务2374(Card B HY4-free 请80/实际18轮，9.15min 有OVERTIME)：C16表sha自洽但348/350旧值高2字节，gate现态2 FAIL(C16 hollow、C16b unpinned 287>2)；277节floor来源在R14正文可机械取得，本卡只读未改门禁。
- 主会话_r417/lead/recompute.py 46/46 PASS；五项CR OK(1081/137/337/0/2952)；未改check_disc.py/FACT_INDEX、未启动gamemd.exe、未整段detail、无孤儿进程。

## R418（2026-12-06）C11 现态裁定与两虚表语义分离边界
- 任务2376(Card A HY4-free 请80/实际16轮，4.33min 无OVERTIME)：12 个 landable id 全为 claims-none/unverifiable，C11/C17/C18 结构性 0；R137「5 FAIL」过期，gate 现态 2 FAIL 仅 C16/C16b。
- 任务2377(Card B HY4-free 请80/实际5轮，5.50min 无OVERTIME)：0x7e16b0/0x7e1668 各 17 槽、共享 3 槽，写回 6/7 处地址无交集；H2 否证、H1 未证，落 H3。
- 主会话 _r418/lead/recompute.py 34/34 PASS；看板先归档最早 R369/R370 两段再追加本轮；五项 CR OK(1081/137/337/0/2952)；未改门禁/FACT_INDEX、未启动 gamemd.exe、未整段 detail、无孤儿进程。

## R419（2026-12-06）两虚表写回模板上层链收窄与 V658 回退复核
- 任务2379(Card A HY4-free 请80/实际27轮，7.23min 无OVERTIME)：十处 c706 写回点 esi<-ecx；三个 A 组入口首条 call 转入 0x47aa30；0x535a70/0x759510 同一 [esi] 先 0x7e16b0 后 0x7e1668；H1 削弱，H2 获支持但生命周期未闭合。
- 任务2380(Card B HY4-free 请80/实际1轮，15.12min 有OVERTIME)：V658 仅 F01 R294 追加，D7/逐 fid/底数 0 命中；指针仍 V657，gate C19/C20 ok，2 FAIL 仅 C16/C16b；维持 V657 禁止凭目录存在升版。
- 主会话 _r419/lead/recompute.py 98/98 PASS；看板先归档最早 R371/R372 两段再追加本轮；五项 CR OK(1081/137/337/0/2952)；未改门禁/FACT_INDEX、未启动 gamemd.exe、未整段 detail、无孤儿进程。

## R420（2026-12-06）0x47aa30 对象传播与 C16_FLOORS 全量重钉
- 任务2382(Card A HY4-free 请80/实际9轮，1.35min 无OVERTIME)：0x47aa30 写新表后 eax=esi 返回同一 this；13 个调用者无同一函数内先写旧表；三条 +0x14 旧→新覆盖链；H1 无支持、H2 未闭合、H3 保留。
- 任务2383(Card B HY4-free 请80/实际19轮，3.97min 无OVERTIME)：C16_FLOORS 重钉 693 项，348=13706/350=12664/474=1301，sha bfac7c28..17b97cd；模拟门禁 0 FAIL，C19/C20 ok。
- 主会话 _r420/lead/recompute.py 57/57 PASS；看板先归档最早 R371/R372 两段后追加本轮；重钉 check_disc.py 至 83008 字节；五项 CR OK(1081/137/337/0/2952)；未改 FACT_INDEX、未启动 gamemd.exe、未整段 detail、无孤儿进程。

## R421（2026-12-06）0x47aa30 返回值未传播与门禁业务现态
- 任务2385(Card A HY4-free 请80/实际17轮，5.62min 无OVERTIME)：13 调用点 call 前旧/新表写 0/0，call 后 eax 严格使用 0/13；间接 call this 非返回值。H1 不支持、H2 未闭合、H3 保留。
- 任务2386(Card B HY4-free 请80/实际12轮，2.57min 无OVERTIME)：门禁 exit=0/FAIL=0；C7 三死分支 0 行，C11 ok=0/fail=0/frozen=12/claims-none=19，R137 5 FAIL 过期；C20 指针一致 V657。
- 主会话 _r421/lead/recompute.py 68/68 PASS；四件套 wx 备份+sha/CR 断言一次性写入；未改 EXE/门禁/FACT_INDEX、未启动 gamemd.exe、未整段 detail、无孤儿进程。

## R422（2026-12-06）0x47aa30 前提否证与 C11/C7 自然行判据
- 任务2388(Card A HY4-free 请80/实际4轮，2.13min 无OVERTIME)：0x47aa30 唯一 call 0x431b20，写新表后无 [esi] 读；0x43adxx 普通字段初始化，0x47af10 两组 vptr 读+间接调用无静态链接回。H1 部分否证、H2 内部闭合不支持、H3 保留。
- 任务2389(Card B HY4-free 请80/实际10轮，1.62min 无OVERTIME)：门禁 exit=0/FAIL=0 结构性零；C11 十二 id 全有 R1 自然行（7 完整、5 产物级缺），C7 三分支 NOT_FOUND；R137 5 FAIL 过期。仅设计判据，未改表。
- 主会话 _r422/lead/recompute.py 61/61 PASS；看板归档 R373/R374 后追加；EXE/FACT_INDEX 未改，门禁 check_disc.py 按 C16b 重钉 2.710 后 exit=0/FAIL=0，未启动 gamemd.exe、未整段 detail、无孤儿进程。
## R423（2026-12-06）0x431b20 内部闭合否证与 0x47af10 栈对象传播收窄
- 任务2391(Card A HY4-free 请80/实际12轮，1.92min 无OVERTIME)：0x431b20 30 条指令/0x5f 字节，24 写入 0 读取 0 call，0x431b78 旧值 0x7e3a2c 后被 0x47aa3c 新表 0x7e1668 覆盖；全 .text 仅 3 个 E8 调用点，H2 内部闭合排除、H3 保留。
- 任务2392(Card B HY4-free 请80/实际10轮，3.82min 无OVERTIME)：0x47af10 21 个调用点 ecx 全 stack slot、mov ecx,eax 0/21；11 点共现 0x47aa30、8 点同槽、4 点跨 stdcall 不确定、9 点无 ctor；独立构造 0x47a9d0 写同 vptr。
- 任务2393(Card C HY4-free 请80/实际20轮，4.02min 无OVERTIME)：门禁 exit=0/FAIL=0；floors 695 项 sha e1915a588b855289..，节数 698/钉 695/未钉 2；写入 2.710 后 C16b 3>2 触发 FAIL，按纪律重钉 2.710 后 exit=0/FAIL=0；C16d/C19/C20 ok→V657；C11 0/0/12/19、C7 NOT_FOUND 结构性零，R137 5 FAIL 与 R420 拟议 693 均过期。
- 主会话 _r423/lead/recompute.py 66/66 PASS；四件套 wx 备份+sha/CR 断言一次性写入；看板 255→260 行；EXE/FACT_INDEX 未改，门禁 check_disc.py 按 C16b 重钉 2.710 后 exit=0/FAIL=0，未启动 gamemd.exe、未整段 detail、无孤儿进程。
## R424（2026-12-06）独立构造同槽否证与 C16 四节重钉
- 任务2395(Card A HY4-free 请80/实际17轮，3.85min 无OVERTIME)：0x47a9d0 12 条指令/ret 4，写 0x7e1668 后 call 0x47ae10、eax=esi 返回；21 个 0x47af10 点中 7 个窗口候选经绝对栈槽配平 7/7 不同，同槽实例 0。
- 任务2396(Card B HY4-free 请80/实际18轮，2.97min 无OVERTIME)：0x431b20 26 写/26 桶/0 读/0 call，三调用点窗口仅写 0x7e1668；全 .text 7 个新表写、6 个旧表写，错锚全 0。
- 任务2397(Card C HY4-free 请80/实际14轮，4.23min 无OVERTIME)：门禁基线 exit=0/FAIL=0；C16 新增 708=1402/709=2019/710=2061/711=1798 共 698 项，sha a85b6101a3a1cf4f..；写入后 exit=0/FAIL=0、C16d OK/unpinned 0、C19/C20 ok。
- 主会话 _r424/lead/recompute.py 48/48 PASS；四件套字节级备份+sha/CR 断言写入；看板先归档 R375/R376 两段；EXE/FACT_INDEX 未改、未启动 gamemd.exe、未整段 detail、无孤儿进程。
