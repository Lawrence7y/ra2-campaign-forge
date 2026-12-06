# S438-R438-A 0x7C93E8 下游释放子调用实参来源静态取证

## 元信息
- 任务编号：S438-R438-A（角色=exec，家族=hy4，provider=magpie-anthropic，model=work/cn:hy4flash-free）
- 执行轮次：13（harness num_turns=13，请 80；无 OVERTIME）
- OVERTIME：无（overtime_note 空）
- 取证方式：t628 纯静态；未启动 gamemd.exe；Capstone 5.0.7 detail=True 仅用于有限区间
- EXE：`ra2bench/gamemd.exe`，大小 4825360 字节
- SHA256 实测：`73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- SHA256 期望：`73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- SHA256 校验：**PASS**
- VA→raw：`raw = VA - 0x400000`（PE `.text` VA=0x401000..0x7E038D，raw=0x1000..0x3E1000；已由 pefile 核验）
- 函数体界定：入口 0x7C93E8 → 首条 ret 0x7C9416（47 字节）；区间上限 0x7C942E 含 ret 后数据
- 实参判定方法：**紧邻 call 之前的连续 push 序列**为实参（遇非 push 即止）；0x40 窗口 push 仅作背景，跨 call 的 push 不重复计入

## 一、正控 / 反控
- 正控1：入口首5字节 `568b742408`（期望 568b742408）；函数体内 4 个 E8 目标 `['0x7cd9f5', '0x7cf7bd', '0x7cf7e8', '0x7cda56']`；首 ret=0x7C9416；出口 C3 无 imm → **PASS**
- 正控2：0x7CD9F5 入口16字节独立读取 `558bec8b450856833c85a8c28700008d` 一致 → **PASS**
- 反控：虚构地址 0x7C93E9 首指令=('mov', 'esi, dword ptr [esp + 8]')（非 `push esi`）→ **PASS**
- 边界声明：调度卡区间 [0x7C93E8,0x7C942E] 反汇编中，ret 0x7C9416 之后 0x7C9419 仍有一个 E8（目标 0x7CDA56），属**不可达字节流**，不计入函数体 4 个子调用

## 二、0x7C93E8 函数体线性反汇编（detail=True，入口→首 ret）
| VA | 字节 | 助记符 | 操作数 |
|---|---|---|---|
| 0x7C93E8 | 56 | push | esi |
| 0x7C93E9 | 8b742408 | mov | esi, dword ptr [esp + 8] |
| 0x7C93ED | 85f6 | test | esi, esi |
| 0x7C93EF | 743d | je | 0x7c942e |
| 0x7C93F1 | 6a09 | push | 9 |
| 0x7C93F3 | e8fd450000 | call | 0x7cd9f5 |
| 0x7C93F8 | 56 | push | esi |
| 0x7C93F9 | e8bf630000 | call | 0x7cf7bd |
| 0x7C93FE | 59 | pop | ecx |
| 0x7C93FF | 85c0 | test | eax, eax |
| 0x7C9401 | 59 | pop | ecx |
| 0x7C9402 | 7413 | je | 0x7c9417 |
| 0x7C9404 | 56 | push | esi |
| 0x7C9405 | 50 | push | eax |
| 0x7C9406 | e8dd630000 | call | 0x7cf7e8 |
| 0x7C940B | 6a09 | push | 9 |
| 0x7C940D | e844460000 | call | 0x7cda56 |
| 0x7C9412 | 83c40c | add | esp, 0xc |
| 0x7C9415 | 5e | pop | esi |
| 0x7C9416 | c3 | ret |  |

## 三、4 个 E8 子调用逐项分析（实参=紧邻连续 push）
### E8 @ 0x7C93F3
- E8 字节 `e8fd450000`；rel32=`0x45FD`(17917)；目标=`0x7CD9F5`
- **紧邻实参**（连续 push，从早到晚）：0x7C93F1 push 9→立即数(esi派生:否)
- 0x40 窗口参数寄存器最后写：esi←0x7C93E9 mov esi, dword ptr [esp + 8]
- 0x40 窗口全部 push（背景，含跨 call 项）：0x7C93E8 push esi, 0x7C93F1 push 9
### E8 @ 0x7C93F9
- E8 字节 `e8bf630000`；rel32=`0x63BF`(25535)；目标=`0x7CF7BD`
- **紧邻实参**（连续 push，从早到晚）：0x7C93F8 push esi→esi相关(esi派生:是)
- 0x40 窗口参数寄存器最后写：esi←0x7C93E9 mov esi, dword ptr [esp + 8]
- 0x40 窗口全部 push（背景，含跨 call 项）：0x7C93E8 push esi, 0x7C93F1 push 9, 0x7C93F8 push esi
### E8 @ 0x7C9406
- E8 字节 `e8dd630000`；rel32=`0x63DD`(25565)；目标=`0x7CF7E8`
- **紧邻实参**（连续 push，从早到晚）：0x7C9404 push esi→esi相关(esi派生:是), 0x7C9405 push eax→eax寄存器(esi派生:否)
- eax 最后来源回溯：0x7C93F9 call 0x7cf7bd
- 0x40 窗口参数寄存器最后写：ecx←0x7C9401 pop ecx, esi←0x7C93E9 mov esi, dword ptr [esp + 8]
- 0x40 窗口全部 push（背景，含跨 call 项）：0x7C93E8 push esi, 0x7C93F1 push 9, 0x7C93F8 push esi, 0x7C9404 push esi, 0x7C9405 push eax
### E8 @ 0x7C940D
- E8 字节 `e844460000`；rel32=`0x4644`(17988)；目标=`0x7CDA56`
- **紧邻实参**（连续 push，从早到晚）：0x7C940B push 9→立即数(esi派生:否)
- 0x40 窗口参数寄存器最后写：ecx←0x7C9401 pop ecx, esi←0x7C93E9 mov esi, dword ptr [esp + 8]
- 0x40 窗口全部 push（背景，含跨 call 项）：0x7C93E8 push esi, 0x7C93F1 push 9, 0x7C93F8 push esi, 0x7C9404 push esi, 0x7C9405 push eax, 0x7C940B push 9
### esi 改写核查
- 全部写 esi 指令：[(8164329, 'mov', 'esi, dword ptr [esp + 8]'), (8164373, 'pop', 'esi')]
- 末个 call VA：0x7C940D；入口之后、末个 call 之前的 esi 重写：无
- 末个 call 后的 `pop esi` @0x7C9415 为出口恢复，不计入调用序列中的改写

## 四、4 个被调函数入口分析（入口16字节 + 0x60 线性扫）
### 0x7CD9F5
- 入口16字节 `558bec8b450856833c85a8c28700008d`
- 窗内首个 ret：0x60 窗内未见 ret
- [esp+4] 读参：否；[ebp+8] 读参：是
- 读 ecx：无
- 写全局：无
- 回写 esi 所指内存：[(8182328, 'mov', 'dword ptr [esi], edi')]
### 0x7CF7BD
- 入口16字节 `a1948bb7008d0c80a1988bb7008d0c88`
- 窗内首个 ret：0x7cf7e7
- [esp+4] 读参：是；[ebp+8] 读参：是
- 读 ecx：[(8189901, 'cmp', 'eax, ecx'), (8189965, 'imul', 'ecx, ecx, 0x204')]
- 写全局：无
- 回写 esi 所指内存：无
### 0x7CF7E8
- 入口16字节 `558bec83ec148b550c8b4d0853568b41`
- 窗内首个 ret：0x60 窗内未见 ret
- [esp+4] 读参：否；[ebp+8] 读参：是
- 读 ecx：[(8189965, 'imul', 'ecx, ecx, 0x204'), (8189985, 'mov', 'dword ptr [ebp - 0x10], ecx'), (8189994, 'mov', 'dword ptr [ebp - 8], ecx'), (8189999, 'sar', 'ecx, 4'), (8190004, 'dec', 'ecx'), (8190006, 'mov', 'dword ptr [ebp + 0xc], ecx'), (8190009, 'cmp', 'ecx, edi'), (8190020, 'cmp', 'ecx, dword ptr [ebx + edx + 8]')]
- 写全局：无
- 回写 esi 所指内存：无
### 0x7CDA56
- 入口16字节 `558bec8b4508ff3485a8c28700ff15ec`
- 窗内首个 ret：0x7cda6a
- [esp+4] 读参：是；[ebp+8] 读参：是
- 读 ecx：无
- 写全局：无
- 回写 esi 所指内存：无

## 五、全文件 E8 字节搜索调用点统计（rel32 起点=E8+1；含数据误匹配局限）
- 0x7CD9F5：命中 55；前12处调用点 (VA, fileoff)=[('0x7c8a99', '0x3c8a99'), ('0x7c8d90', '0x3c8d90'), ('0x7c93f3', '0x3c93f3'), ('0x7c947e', '0x3c947e'), ('0x7c9812', '0x3c9812'), ('0x7cb033', '0x3cb033'), ('0x7cb267', '0x3cb267'), ('0x7cb416', '0x3cb416'), ('0x7cb435', '0x3cb435'), ('0x7cbb90', '0x3cbb90'), ('0x7cbc14', '0x3cbc14'), ('0x7cbec3', '0x3cbec3')]
- 0x7CF7BD：命中 3；前12处调用点 (VA, fileoff)=[('0x7c93f9', '0x3c93f9'), ('0x7d0f88', '0x3d0f88'), ('0x7d108a', '0x3d108a')]
- 0x7CF7E8：命中 3；前12处调用点 (VA, fileoff)=[('0x7c9406', '0x3c9406'), ('0x7d0fd8', '0x3d0fd8'), ('0x7d101c', '0x3d101c')]
- 0x7CDA56：命中 71；前12处调用点 (VA, fileoff)=[('0x7c8aaf', '0x3c8aaf'), ('0x7c8de1', '0x3c8de1'), ('0x7c940d', '0x3c940d'), ('0x7c9419', '0x3c9419'), ('0x7c948d', '0x3c948d'), ('0x7c982f', '0x3c982f'), ('0x7cb050', '0x3cb050'), ('0x7cb2ed', '0x3cb2ed'), ('0x7cb468', '0x3cb468'), ('0x7cb487', '0x3cb487'), ('0x7cbbd1', '0x3cbbd1'), ('0x7cbc26', '0x3cbc26')]
- 合计 132 处

## 六、假设判定
- 每个 call 紧邻实参是否全部 esi 派生：否
- 非 esi 派生实参的 call：['0x7c93f3', '0x7c9406', '0x7c940d']
- 调用序列中 esi 被重写：否
- 正控通过：是；出口无 imm ret：是
- **判定：H2**
- 依据：至少一个子调用实参来自立即数/其他寄存器（非 esi 派生），符合 H2 定义“混合/异族释放” → H2

## 七、局限声明
- 被调函数分析为 0x60 字节线性扫，可能跨函数边界；首个 ret 仅代表窗内第一条 ret。
- 全文件 E8 为字节级搜索，无法区分代码/数据，命中数含潜在数据误匹配；未做整段 detail 反汇编。
- 未对实参做运行期或类型级语义升格，不推断符号名/类名/函数指针语义。
- 所有数值均由本脚本实测产出，无手工填报。
