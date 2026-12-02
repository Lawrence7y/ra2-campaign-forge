# R253-E2 — 独立取证：1214 个 vtable 的真实槽数上界（不许截断）

## 环境与硬约束
- 目录 /home/t628/projects/ra2-campaign-forge，目标 ra2bench/gamemd.exe（PE32）：
  .text  VA 0x401000 raw 0x1000 VirtualSize 0x3df38d SizeOfRawData 0x3e0000
  .rdata VA 0x7e1000 raw 0x3e1000
  .data  VA 0x812000 raw 0x412000
- 只读；产物只写 _r253_r17/e2/。python3 + capstone + pefile。
- 防 OOM：禁止 md.detail=True、禁止整段 .text 一次性 md.disasm()；用 md.disasm_lite() 分块 <=64KB。命令带 timeout。
- 一次取证：全部检查写进一个脚本，一条命令跑完输出全部结论。

## 背景（不要照抄，要自己算）
一个 MSVC vtable 在 .rdata 里的布局是：[COL 指针][槽0][槽1]...[槽n-1][下一个 vtable 的 COL 指针]。
所以真实槽数 = 从 (V) 开始、连续为 ".text 段内地址" 的 dword 个数，直到第一个非 .text 地址为止。
我第一次跑时把扫描窗口硬编码成 64 个 dword，结果最大值恰好是 64，怀疑被窗口截断。

## 必须产出的 6 项
S1 用你从 PE 段表算出的 .text 真实区间（不是硬编码 0x401000..0x4df38d），对每个 vtable 起点
   无限向后扫描**纯 .text 指针连续段**（不设上限，但一旦遇到非 .text 指针立即停），
   报告 1214 个 vtable 的槽数分布（每个槽数出现多少次），并报告最大值是多少、那个 vtable 的地址。
S2 报告有多少个 vtable 的终止符是合法 COL 指针（即终止位置 w 满足：w 指向一个 .rdata 地址，
   且该地址处第一个 dword 为 0）；有多少个终止符是 0（纯虚/无 vtable）；其余是什么。
S3 对下列 6 个地址给出：起点、槽数、每个槽的值、终止位置、终止值、以及终止值对应的类名
   （若能解析）：0x7f79bc 0x7f7a1c 0x7f7a3c 0x7f7a6c 0x7f7aec 0x7f7b0c。
S4 判定函数 0x7b4170 到底属于哪些 vtable。要求分别用两种窗口报告：
   (a) 不设上限的纯 .text 连续段；(b) 硬编码 24 个 dword。若两者结论不同，如实报告差异。
S5 找出"标量删除析构函数"(scalar deleting destructor)：形如
   push ebx/push esi; mov esi,ecx; ... call <dtor>; test byte ptr [esp+X],1; je L; push esi; call 0x7c8b3d; add esp,4; L: mov eax,esi; pop esi; pop ebx; ret 4
   报告 .text 里有多少个这样的函数，并给出其中 3 个的地址与字节。
S6 用 S5 找到的删除析构里 push 的尺寸，报告其中最大的 5 个尺寸值，并核对 UDPInterfaceClass
   的删除析构是否对应尺寸 0x3f5cc（若不是，说明你找到的是什么）。

## 控制项
C1 正控：随机挑 5 个 vtable，把它的槽值逐个人工核对（打印每个 dword 的原始 4 字节 hex 与其
   在 .text 内的判定依据）。
C2 负控：对 200 个随机 .rdata 地址（不是 vtable 起点）做同样的"纯 .text 连续段"扫描，
   报告有多少个得出了 >=3 的长度（若很多，说明这个判据本身分辨力不足，要如实说）。
C3 一致性：1214 个 vtable 的槽数之和，与"从这些 vtable 起点起、连续 .text 指针 dword 的总个数"
   必须相等；给出两个数。
C4 负控：把每个 vtable 起点 +4 后再扫，槽数必须普遍减 1 或更少；给出平均差。

## 输出
最后打印 SUMMARY：S1..S6 与 C1..C4 逐条一行，全部带数字。不要写散文。
