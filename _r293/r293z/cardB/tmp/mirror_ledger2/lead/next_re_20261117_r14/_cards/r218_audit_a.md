# R218 跨家族只读审计卡（deepseek）

角色：audit。只读取证，禁止修改任何文件，禁止运行 gamemd.exe。
工作目录 /home/t628/projects/ra2-campaign-forge。目标二进制 ra2bench/gamemd.exe
（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476）。

## 方法约束
- python3 + capstone + pefile；可直接 import _r218_r17/lib_r218.py 使用 cfg/stats 等工具。
- 严禁整段 .text 开 md.detail=True 全量 disasm（会 OOM）；用 disasm_lite 或 <=64KB 分块，命中地址再开 detail。
- 命令全部带 timeout，禁止留孤儿进程。
- 一次命令输出全部结论，不要逐条试探。

## 审计目标：24 条断言，逐条判 TRUE / FALSE / DIFF / SKIP
C1  函数 0x7ccffc 的有界 CFG 恰为 241 条指令、719 字节跨度、1 个 ret 在 0x7cd0b3。
C2  0x7ccffc 内 mov dword ptr [0xb78bb0],1 的站点恰 6 个，地址集合 {0x7cd0d2,0x7cd0ed,0x7cd1ae,0x7cd272,0x7cd28d,0x7cd2a8}。
C3  0x7ccffc 内 mov dword ptr [0xb78bb0],0（清标志）恰 1 个，在 0x7cd01f。
C4  0x7ccffc 的唯一两个 call 目标是 0x7c8d20（0x7cd106 与 0x7cd11c 两处）与 0x7ccb2e（0x7cd2c1 一处）。
C5  F5 函数 0x7ccb2e 中 mov dword ptr [0xb78bb0],eax 形态的传播写恰 12 处，地址集合 {0x7ccb7a,0x7ccba5,0x7ccc06,0x7ccc3f,0x7ccc9b,0x7cccb9,0x7cccfc,0x7ccd46,0x7ccd65,0x7cce18,0x7cce76,0x7ccedb}；每处的前一条指令都是 mov eax,dword ptr [0xb78bac]（其中 0x7ccc3f 与 0x7ccd46 处被 push 指令夹在中间，需按 CFG 线性前驱而非相邻字节判定）。
C6  dword 槽 0xb78bb0 全 .text 出现 20 次：写 19 读 1；唯一读是 0x7ccf4b 的 cmp dword ptr [0xb78bb0], eax。
C7  dword 槽 0xb78bac 全 .text 出现 19 次：写 5（0x7ccac8、0x7ccad5、0x7ccc7a、0x7ccd8c、0x7cce9d）、读 14。
C8  函数 0x7ccffc 的 241 条指令里，mov byte ptr [ebp + 0x14], 立即数 形态写点恰 13 个，立即数集合为 {0x42,0x62,0x6d,0x48,0x70,0x41,0x61,0x64,0x59,0x79,0x53,0x4d,0x49}。（注意：这是唯一改写第 5 个实参低位字节的地方；请勿与 0x7cca34 混淆，0x7cca34 体内没有任何写 [ebp+0x14] 的指令。）
C9  字符串 0x7f978c 内容为 "a/p"，0x7f9790 内容为 "am/pm"。
C10 dword [0x87c590] == 0x87c59a；该静态表 256 个 word 中 bit15 置位数为 0。
C11 该静态表 bit7(0x80) 置位的索引恰 22 个，集合等于 {0x30..0x39} ∪ {0x41..0x46} ∪ {0x61..0x66}。
C12 该静态表最大 word 值为 0x84，且 0x41 处为 0x81、0x61 处为 0x82、0x30 处为 0x84、0x20 处为 0x48、索引 0 处为 0x20。
C13 函数 0x7d6aa2 中存在唯一一条在内存写 0x8000 的指令：0x7d6c29 mov word ptr [ecx], 0x8000。
C14 0x7d6c4b mov dword ptr [0x87c590], eax 是该槽在 .text 中的写点之一，且 0x87c590 全 .text 站点数为 68（写 2 读 66）。
C15 函数 0x7ccf44 在 0x7ccf4b 用 cmp dword ptr [0xb78bb0], eax 分派：等于 0 时跳 0x7ccf69，非 0 时顺序落入 0x7ccf56 并 call 0x7ccfb3。
C16 0x7ccf69 起的循环用 push 0xa / pop ebx / idiv ebx 逐位取商，循环条件 cmp ecx,-1 后 jne 0x7ccf80，即恰好写 width 位（含前导 0）。
C17 0x7ccfb3 的循环条件为 test eax,eax 后 jg 0x7ccfc1，即只在商仍大于 0 时继续，故写最少有效位；随后 0x7ccfe9..0x7ccff5 是原地首尾互换的逆序环。
C18 函数 0x7ccf1d 恰 19 条指令、39 字节、1 ret 在 0x7ccf43；其入参次序为 arg1=源串、arg2=游标指针的指针、arg3=剩余数指针（因 0x7ccf23 的 cmp dword ptr [ecx],0 中 ecx 取自 [esp+0xc] 即 arg3）。
C19 全 .text 中 E8 直接调用 0x7ccf1d 的站点恰 1 个：0x7ccf10。
C20 全 .text 中 E8 直接调用 0x7d4ce0 的站点恰 3 个：0x7cce4c、0x7cd2de、0x7d29f1。
C21 0x7cce4c 位于 F5(0x7ccb2e) 体内，且它是 cmp eax,0x5a 的 je 落点（即说明符 'Z'），同时 0x7cce45 处 dec eax 后 jne 0x7ccf18 意味着 'z' 也顺序落入 0x7cce4c。
C22 0x7ccef0 处对 tm+0x8（tm_hour）与 0xb 比较，jg 取 [table+0x9c]、否则取 [table+0x98]，两者都交给 0x7ccf1d 拷贝。
C23 0x7ccd10 起的比较链能覆盖 0x61..0x7a 区间的全部说明符：a b c d j m p w x y z，且 0x7ccd35 的 sub eax,6 使 'j' 被识别。
C24 字符串格式串三件套地址：LC_TIME 结构内 +0xa0、+0xa4、+0xa8 三槽在 F5 中被分别用于 'x' 裸形、'x' 带标志形、'X'；'c' 先展开 +0xa0 或 +0xa4 再补一个空格 0x20 再展开 +0xa8。

## 输出
写 _r218_r17/audit_a/a1.txt：逐条 C1..C24 给 TRUE / FALSE / DIFF / SKIP 与实测值、以及你判定的依据（地址+指令文本）。末尾给汇总行 TOTAL / TRUE / FALSE / DIFF / SKIP。
凡是与你复算不一致的，必须写清你的实测值，不要只说 FALSE。
