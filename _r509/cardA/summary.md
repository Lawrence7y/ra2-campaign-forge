# S509-R509-A 取证报告

## 结论摘要

(1) 0x7c94b3 是 KERNEL32!HeapAlloc 的 IAT 调用槽 0x7e1278 的间接调用点。压栈序列自右向左为 push dword ptr [0xb78b9c] (hHeap)、push 0 (dwFlags)、push esi (dwBytes)。esi 来自所在函数 0x7c946e 的入参 n（mov esi, dword ptr [esp+8]，即元素数），经 test esi,esi 为零时钳为 1，再经 add esi,0xf 与 and esi,0xfffffff0 得到 align16(max(n,1))。因此 dwBytes 语义是字节数，来源是入参 n 经上一指令 add/and 的算术变换，不是全局、不是 0x18 常量。hHeap 来自 .data 未初始化尾部（.bss 性质）全局 0xb78b9c，运行期决定。

(2) 0x87c584 位于 .data 节、由原始字节支持（file offset 4703620），初值 8 字节为 f803000000000000，小端 u32 = 0x3f8 = 1016。全 .text 共 5 处引用：0x7c9473、0x7d0f9a、0x7d339b 为 cmp 读（比较元素数 n 是否超过上界），0x7cf762 为 mov eax 读、0x7cf778 为 mov 写回（唯一写站点，位于池维护函数 0x7cf776 内）。语义为小块缓存池的元素数上界，与 0x7c946e 的 cmp esi,[0x87c584] 直达 ja 回退路径联动：n 不超过 1016 走 0x7cfb13 bitmap 缓存快路径，n 超过 1016 或缓存失败走 HeapAlloc 回退。0x87c2a8 引用站点集合为 0x7cd991、0x7cd9fc、0x7cda5c，函数入口为 0x7cd9f5 与 0x7cda56（0x7cd991 的入口检测回退到 0x401000，属定位噪声），与 0x87c584 的五个函数入口交集为空，不存在同函数共址访问。

(3) 同池判定为 H2 分池（共享薄 thunk 但不同分配池）。证据：0x7cd9f5 路径 push 0x18 后 call 0x7c9430，size 是固定常量 0x18（Win32 CRITICAL_SECTION 的 24 字节结构），分配结果经 lea esi,[eax*4+0x87c2a8] 写回临界区指针数组 0x87c2a8+index*4，随后 call 0x7e11f4 KERNEL32!InitializeCriticalSection。0x7c94b3 路径的 size 是 align16(max(n,1)) 动态字节数，结果 eax 经 0x7c94b9 直接返回调用者，不写回 0x87c2a8，也不写回任何显式全局（池基址 0xb78b8c、0xb78b94、0xb78b98 均为运行时初始化的 .bss 型全局）。两路径确实共用同一个 0x7c9430 到 0x7c9442 薄 thunk 分派器和同一个最终 HeapAlloc 回退 IAT 0x7e1278，但 size 来源不同、写回目标不同、目的不同（临界区结构存储对动态请求缓冲），按卡片 H2 判据（size 来源不同或写回不同全局即判分池）归入分池。仍缺动态证据：0xb78b9c 的运行时句柄值、0xb78b8c/94/98 池基址与 bitmap 初值、0x87c584 是否被 0x7cf778 在启动期改写，这些需 win-main 动态采样。

## 正反控自测

正控三项均非零：0x7c94b3 窗口指令数 25；0x87c584 引用站点数 5；0x7c9430 E8 字节入站数 54。负控全部为零：错锚加一加二坏锚数 0；deadbeef 全文件字节命中 0；deadbeef 引用站点 0。正反控全部通过。

## 方法论说明

全局引用检测采用 4 字节小端 VA 编码作字节锚点，再对锚点前后 8 到 12 字节窗口做 detail 反汇编，仅接受 disp 或 imm 精确等于目标 VA 的指令，避免把操作码字节误当地址。纯字节 E8 rel32 扫描对 0x7c9430 得到 54 个候选，其中 6 个经 disasm_lite 确认为真实 call 指令，差值来自跳转表与对齐数据中的伪 E8 字节；两口径的站点集合满足字节集包含 lite 集，0x7c94b3 两口径均为 0。函数入口采用向前最多 4096 字节的 detail 回扫，识别 push ebp/esi/edi/ebx 紧跟 mov reg,[esp+...] 的标准序言，或 ret 后第一条指令边界。
