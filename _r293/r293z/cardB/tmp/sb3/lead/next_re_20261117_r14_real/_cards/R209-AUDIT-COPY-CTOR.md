# R209 跨家族只读审计：三容器拷贝/删除链 + 三类型类构造器分配链 + SideClass slot6/8

你是审计员，只读。禁止读 _r209/ 下任何 x2_copy.json / x3_ctor.json / q2_*.asm / q5.out / q6.out（那是取证方自己的输出）。
请直接从 ra2bench/gamemd.exe 独立复算下面 18 条断言，每条给 TRUE / FALSE / PARTIAL，并给出你自己的实测数字。
凡判 FALSE 的必须给反例地址。口径：全 .text 线性扫描逐字节重同步（disasm_lite 遇坏字节要 cur+=1 再试，
禁止按块长盲进）；函数体用 count=1 递归可达（遇 ret 停，块内 jmp 跟随）。禁止对整段 .text 开 detail=True。

## 断言
A1. 0x512bd0 / 0x512fa0 / 0x513370 三个函数递归体各 42 条、各 2 个 ret 且立即数全为 4（字节 c20400），
   三函数跨度各 108 字节。
A2. 三函数的「抹立即数但保留寄存器名」模板序列完全逐条相同（42 条），且与 0x512dc0（27 条构造器）
   模板不同（差异 > 20 条）。
A3. 三函数第 8 条指令都是 call dword ptr [eax + 0xc]，其中 eax 由 mov eax, dword ptr [esi] 取得（即
   调用 *this 的 vtable slot3）。
A4. 三函数对目标对象的字段写只有 +4（Items）/ +8（Count）/ +0xd（IsAllocated）三个；对源对象只读
   +4（Items）与 +8（Count）；三函数都完全不写 +0x10 / +0x14 / +0x18。
A5. 三函数体内有对 0x7c8e17 的一次直接 call，且 0x7c8e17 体为 6 条、唯一 ret 裸 c3，行为是
   push 1 / push [esp+8] / call 0x7c9442 / pop ecx / pop ecx / ret（即 operator new[] 的 1 参包装）。
A6. 0x7c8b3d 是成对释放函数（operator delete 包装），被 0x512d30 与 0x5134d0 两个 18 条 / 裸 c3 的
   小函数调用；这两个小函数只在 [this+4] 非空且 [this+0xd] 非 0 时释放，然后清 +4 / +8 / +0xd。
A7. 0x513860 / 0x513740 / 0x5137d0 是三个 51 条 / 单 ret 4 / 跨度 0xc8 的「带源对象的拷贝构造器」，
   三者在装完源数据后分别把 vfptr 改写成 0x7eac88 / 0x7eabe8 / 0x7eabc8。
A8. 拷贝构造器装表顺序是：先把 vfptr 装成基类表（0x7eac28 / 0x7eac48 / 0x7eac68），再复制源 Count、
   用 shl eax,2 求字节数、call 0x7c8e17 分配、逐元素复制、最后把 vfptr 改成派生表；装派生表前还会
   复制源 +0x10 与 +0x14 两个 dword。
A9. 装载器 0x511850（体 684 条、区间 [0x511850,0x512165)）对三个容器各做一次「拷贝构造到栈上临时对象 →
   把临时 vfptr 改成 TypeList 表 → 用 0x512bd0 家族赋值回容器 → 回填 +0x10/+0x14/+0x18」的往返，
   三处回填地址分别是 0x511e02、0x511f38、0x51206e。
A10. 上述三处回填里 +0x18 的源是栈上临时对象的 +0x18（不是容器自身字段），三处源表达式分别为
   [esp+0x28]（前两处的基准）与 [esp+0x48]（第三处）；且 0x513860 构造器体内没有任何写 +0x18 的指令。
A11. 0x5116a0（75 条、单裸 c3）是 House 的删除器：它按 +0x184 / +0x168 / +0x14c 三个容器顺序，
   以「Items 非空 且 该容器 +0xd 非 0」为条件 call 0x7c8b3d 释放，然后清 Items / Count / +0xd，
   并把每个容器的 vfptr 改回 0x7eac68 / 0x7eac48 / 0x7eac28。
A12. 0x5116a0 在释放三容器前，先用 call dword ptr [edx+0x10]（edx = [0xa83c98]）把自己从全局向量里摘除，
   摘除后用元素从下标 i+1 起的循环 mov 前移覆盖，并 dec 全局计数 [0xa83ca8]。
A13. 0x41c8b0 / 0x5236a0 / 0x7470d0 三个构造器的递归体条数分别为 78 / 169 / 109，各只有一个 ret 且
   立即数都是 0xc（字节 c20400 之外的 c20c00）。
A14. 三者各装一个 .rdata vfptr，其 RTTI 修饰名分别为 .?AVAircraftTypeClass@@ / .?AVInfantryTypeClass@@ /
   .?AVUnitTypeClass@@（COL 在 vfptr-4、TD 在 COL+0xc、名字串在 TD+8）。
A15. 三个名字解析器到构造器的分配链是：0x41cef0 push 0xe10 → call 0x7c8e17 → mov ecx,eax → call 0x41c8b0；
   0x524cb0 push 0xed0 → 0x5236a0；0x7480d0 push 0xe78 → 0x7470d0。给每条链的两个地址。
A16. 0x41c8b0 / 0x5236a0 / 0x7470d0 的直接调用点各恰好 2 个（第二处都在 0x6c2b51 附近的分配器里）。
A17. 0x6a4930（55 条、单 ret 4）体装 4 个 SideClass vfptr（0x7f2ec0 / 0x7f2ea4 / 0x7f2e9c / 0x7f2e94），
   并在 0x7258d0 之后对全局 0x8b4120 向量执行 call dword ptr [edx+0x10]；静态直接调用点 0 处。
A18. 0x6a48a0（41 条、单 ret 0xc）体内 call 0x410320 后 test eax,eax + jl 早退，命中路径读 [ebx+0xa8]
   后 push 3 个参数再继续；静态直接调用点 0 处。

## 输出纪律
- 一条命令跑完全部 18 条（timeout 900），JSON 写 _r209/audit_copy_ctor.json，stdout 打摘要。
- 最后一行写：断言 18 项 / TRUE n / FALSE m / PARTIAL k。
- 严禁反引号；严禁整段 detail=True；禁止读上述黑名单产物。
