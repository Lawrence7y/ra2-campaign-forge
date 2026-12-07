# S516-R516-A 取证结论

## 基础核验
EXE sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
EXE size = 4825360
ImageBase = 0x400000
0xb077b0 映射到 .data 文件偏移 0x7077b0，raw 可用 = False
正向锚点命中：0x69e1fc = 2，0x69e4bf = 1
错锚命中：加 1 = 0，加 2 = 0，deadbeef = 0

## 全段线性扫描
64KB 分块 disasm_lite 共 62 块，指令 1197627 条，0xb077b0 操作数级命中 0 次，detail 复核 0 条。
两个写点均命中全段扫描：False / False

## 函数体与写点
F1 入口 0x69e180 结束 0x69e20e，指令 56 条，基本块 24 个，写槽指令 0x69e1d4, 0x69e1fc, 0x69e205
F2 入口 0x69e430 结束 0x69e4f8，指令 59 条，基本块 19 个，写槽指令 0x69e4bf

## 到达定义
F1 写点 0x69e1fc 寄存器 ebx 到达定义 1 条，分类 {'constant': 1}，反向闭环一致 = True
  0x69e188  xor ebx, ebx  源=self xor (zero)  类=constant/zero  路径=11  回边=False  跨调用=False
F2 写点 0x69e4bf 寄存器 esi 到达定义 1 条，分类 {'unknown': 1}，反向闭环一致 = True
  0x69e43a  mov esi, ecx  源=reg ecx  类=unknown/function_entry_parameter_via_ecx  路径=36  回边=False  跨调用=True

## 调用者
调用 0x69e180 的直接站点 1 个，调用 0x69e430 的直接站点 1 个，共同调用者 []

## 正反控
正控非零项 8 / 9
负控归零或通过项 8 / 8
分类守恒 F1 = True，F2 = True

## 假设判定
H1_same_object_pointer 支持 = False：no shared object_field_disp reaching definition; write values are not loaded from dynamic object fields
H2_heterogeneous_state 支持 = True：F1 ebx is constant zero from xor at 0x69e188; F2 esi is incoming ecx parameter copied at 0x69e43a; neither is an object field load
H3_common_predecessor_object 支持 = False：no common direct caller and no shared object field offset
H4_static_undecidable 支持 = False：all reaching definitions close statically at fixed point
static_conclusion = The two writes are not the same object-pointer writeback. 0x69e1fc stores the constant zero produced by the function prologue xor ebx,ebx at 0x69e188. 0x69e4bf stores the caller-supplied ecx object pointer copied to esi at 0x69e43a. Both are callee-saved registers, so cdecl calls preserve them and do not introduce object-field redefinitions. Classification supports H2 and rejects H1 and H3. H4 is not needed for these two values because each reaching set closes to a single definition, although dynamicConfirmation is still required for runtime object identity.
dynamic_gap = win-main is still needed to confirm which concrete object the ecx parameter at 0x69e430 points to and whether zeroing the global slot at 0x69e1fc is semantically a list termination rather than an object pointer writeback.

## 结论
0x69e1fc 写入的 ebx 由 0x69e188 的 xor ebx,ebx 决定，是常量零，不是循环携带值，也不是对象字段。0x69e4bf 写入的 esi 由 0x69e43a 的 mov esi,ecx 决定，是函数入口传入的对象指针，不是对象字段再加载。按 cdecl，ebx 与 esi 为 callee-saved，函数内 call 不改变二者；只有 eax/ecx/edx 被 call 破坏。两处写不能归入统一对象字段回写，支持 H2，否定 H1 与 H3。到达定义均静态闭合，H4 在这些写值上不成立；运行时对象身份仍需 win-main 动态确认。

所有取证在本机静态完成，未启动 gamemd.exe，未修改 EXE、FACT_INDEX、check_disc.py 或判据。
