# R294-B-OBJ-LAYOUT（执行卡 · 只读静态取证）

## 环境
项目根：/home/t628/projects/ra2-campaign-forge
只读语料：_r281_lead/insn.tsv。禁止对 .text 开 capstone detail 全段 disasm。
镜像：ra2bench/gamemd.exe。可复用 _r293/lib293.py（Corpus / Strings / window / fbody / fbody_tbl）。

## 已确立前提（不要重新论证）
1. LoadOptionsClass 虚表 0x7ED2E4，槽 +0x00..+0x1C 依次为 0x55A0D0 / 0x559D60 / 0x559E40 / 0x559EB0 / 0x559ED0 / 0x55A050 / 0x55A070 / 0x55A090。
2. slot1 0x559D60 内含：mov ecx,0xa8b238 -> call 0x69BB40 -> call 0x67E440（LOADING GAME）。
   slot2 0x559E40 内含 call 0x67CEF0（SAVING GAME）。
   slot4 0x559ED0 内含 call 0x67FD20 -> 0x67FD84 call 0x681840，字面量 SAVEGAME.NET。
3. 载入 0x67E440 在 [esp+0x124] 处构造对象（0x67E45A lea ecx,[esp+0x124] / 0x67E461 call 0x680FF0），调用 0x681840 写该对象 +0x3F0，再由 0x6812D0 getter 读出写 [0xa8b238]。
4. 构造器 0x680FF0 体内 0x680FF9 起 insn.tsv 失步（已由 objdump 证实真值为 mov DWORD PTR [eax+0x188],0xFFFFFFFF）。对 0x680FF0 必须用 objdump 窗口取真值，不得用 insn.tsv 该段。

## 本卡唯一待答问题
LoadOptionsClass 对象的构造点、sizeof 与字段表是什么；0x67FD20（SAVEGAME.NET）路径载入成功后为何不写 [0xa8b238]。

## 必做步骤（每命令一次输出全部证据）
1. 用 4 字节小端常量 0x7ED2E4 在镜像中搜索全部出现位置，判定每个位置是否虚表槽（给出 VA 与前后各 2 个 dword），确认虚表实例数。
2. 找 LoadOptionsClass 的构造点：搜索 mov dword ptr [reg], 0x7ed2e4 形式（写入虚表）以及 call 0x680FF0 的全部调用点，报告宿主函数与上下文（构造时所分配的栈/堆对象基址表达式）。
3. 用 objdump 取 0x680FF0..0x681060 真值，列出构造器写入的全部字段偏移与初值；结合 0x6812C0/0x6812D0（+0x3F0）、载入器 0x681840 的 0x64->+0x18C / 0x65->+0x188 / 0x66->+0x3F0 映射，归纳字段表。
4. 用全语料统计 [reg+0x3F0]、[reg+0x18C]、[reg+0x188] 的读写站点是否全部落在 LoadOptionsClass 相关代码；抽查 2 个非相关宿主并用调用链排除（复用 R293 已有结论：0x6F2F7F 等同族更大对象）。
5. 0x67FD20 全过程：取 fbody_tbl(0x67FD20) 与 0x67FD84 附近窗口，说明它构造的对象是否与 0x67E440 相同（比较 [esp+0xNN] 偏移与 call 0x6812D0 是否存在），给出「不写 0xa8b238」的机制解释（例如：该路径只读属性用于显示，不赋值全局）。
6. sizeof 推断：取所有对该对象栈槽的相邻字段使用（lea 基址 + 最大字段偏移），给下界值并说明依据。

## 交付
写 _r294/B_REPORT.md，脚本 _r294/b_*.py，输出 _r294/b_*.txt。脚本自带正反控（>=2 正 + >=2 反）。
所有数字实测，禁止预估。明确区分「实测」与「推断」。
轮末报告实际使用轮次。
