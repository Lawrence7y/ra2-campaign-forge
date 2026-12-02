# R286-A-CMDREGISTRY · 命令对象注册表 0x87f65c / 0x87f668 的填充者与 46 类归属

## 目标
静态测出全局 0x87f65c（命令对象指针数组）与 0x87f668（其计数）这两处地址在整个镜像里的每一处写入，判定：谁把 46 个命令类实例填进 0x87f65c 数组，计数 0x87f668 在何处递增，数组元素下标 i 与命令类（vtable 0x7eb84c / 0x7eb874 及各子类 vtable）的对应关系。禁止动态，禁止启动 gamemd.exe。

## 已确认前提（主会话本轮实测，可直接使用，不要重复验证）
1. 镜像 ra2bench/gamemd.exe，ImageBase 0x400000。段表：.text RVA 0x1000 size 0x3df38d；.rdata 0x3e1000；.data 0x412000；.rsrc 0x77a000；.detour 0x793000。注意 pefile 给出的是 RVA，VA = 0x400000 + RVA。
2. 0x87f65c 的 dword 立即数全镜像出现 54 次，其中 .text 内 51 次；地址分布为 0x40bdd8、0x40be11、0x40be39、0x5321c9、0x532236、0x5322a3 ... 一直到 0x53336f（这一大串 0x532xxx 地址每 0x6d 字节出现一次）、0x533de6、0x533e2e、0x533f62、0x533fb1、0x5fb566、0x5fbe6e、0x6be31e、0x6be33a、0x6be35b。
3. 0x87f668 的 dword 立即数全镜像出现 138 次，.text 内 137 次；同样在 0x532xxx 区间规律重复（0x532185 起每 0x6d 步进），另有 0x40be02、0x533dd8、0x533e22、0x533f51、0x533fa2、0x5fb554、0x5fb5b4、0x5fbe5c、0x5fbea8、0x6be307、0x6be330、0x6be340。
4. 已知读取者：0x533f50（按名字查命令并调槽 8）、0x533d20（建热键表，取 0x87f65c[i] 存进热键记录 +4）、0x5fb320 分发体（0x5fb554 / 0x5fb5b4 读 count，0x5fbe5c / 0x5fbea8 读 count）。
5. 0x532xxx 那一大串是同一模式的重复块，最可能是一组连续的小构造函数/静态初始化器，每个约 0x6d 字节，各写一个数组槽位与计数。需要实测确认块边界与每块写入的槽位下标。

## 具体任务
1. 用 disasm_lite 做分块（<=64KB）线性扫描建立 0x532000..0x533400 区间的完整指令表（存 addr/size/mnemonic/op_str 即可，禁止对整段开 detail）。
2. 判定 0x532xxx 重复块的精确边界：每个块内应出现 0x87f65c 与 0x87f668 各一次，给出每块的首地址、末地址（以 ret 或 nop 填充对齐切割，注意不能停在第一个 ret——用分支可达性 walk）、以及该块写入的槽位下标（若为 lea/mov 常量下标，直接读出；若为寄存器递推，说明来源）。
3. 给出 0x87f65c 数组的全部写入点表（下标 i / 写入的 VA / 是否把 i 与某 vtable 构造地址关联）。
4. 计数 0x87f668 的全部写入点（inc / mov / add 立即数），判定最终值是否为 46，以及是否由这串块累加形成。
5. 若能识别：指出这串块中每块调用的构造函数地址（call 目标）与对应命令类 vtable 地址（.rdata 段内 0x7eb84c / 0x7eb874 及其它）。给出 i -> vtable 的映射表。
6. 反控：
   - 正控：0x533f62 与 0x533f51 两处必须被扫到，分别识别为读 0x87f65c（数组基址）与读 0x87f668（计数）。
   - 正控：0x40be11 与 0x40be02 必须被识别为处于同一初始化函数体内。
   - 反控：块数量与 0x532xxx 区间地址总数必须自洽；若块长不是等距，如实报告实际步长分布，不得强行套 0x6d。

## 输出与交付
- 脚本写 /home/t628/projects/ra2-campaign-forge/_r286/A_cmdregistry.py，输出 _r286/A_cmdregistry.txt
- 一条命令完成：cd /home/t628/projects/ra2-campaign-forge && timeout 600 python3 _r286/A_cmdregistry.py > _r286/A_cmdregistry.txt 2>&1
- 脚本末尾打印 PASS/FAIL 汇总行，正反控全 PASS 才算交付。
- 内存纪律：分块 <=64KB，只用 disasm_lite，命中地址再单点 detail；带 timeout。
- 不得修改 _r286/ 以外的任何文件。

## 交付格式
最终回答给出：脚本与 txt 路径、块边界表（首址/末址/槽位下标/ctor/ vtable）、0x87f65c 写入点全表、0x87f668 写入点全表与最终值、i->vtable 映射、PASS/FAIL 汇总、与前提冲突的实测差异。
