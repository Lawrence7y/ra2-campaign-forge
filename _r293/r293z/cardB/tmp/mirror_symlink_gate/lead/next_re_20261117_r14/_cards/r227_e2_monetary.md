# R227 e2 · LC_MONETARY 0x7d6830 两臂数据流 + 0x7d6a54 语义

工作目录：/home/t628/projects/ra2-campaign-forge
目标二进制：ra2bench/gamemd.exe（PE32，ImageBase 0x400000，.text VA 0x401000 raw 0x1000 rawsz 0x3e0000）。
参考库：_r227_r17/lib_r227.py（已封装 off_of/bytes_at/body/fmt/dis/one/build_endmap，禁止整段 .text 开 detail=True）。

## 已知前提（上一轮实测，作为你核验对象，不是免检事实）
- 0x7d6830 是 LC_MONETARY 类别函数（.data 表项 0x87c4a8 的 fn 字段），63 条指令，2 个 ret。
- 0x7d6838 是 je 0x7d68b0；0x7d686b 与 0x7d68b0 是两臂。守卫槽 0xb782a4 为 BSS（静态 0），运行期由 0x7cdd5a 写入非零 LCID。
- 0x7d683e call 0x7d3374(1,0x30) 分配，只写三处 dword。

## 任务（只读静态取证，禁止运行 gamemd.exe）
1. 复核 0x7d6830 定体：入口首条字节、线性条数、ret 地址集合、最大地址。
2. 两臂各自的数据流：从 0x7d6838 的 je 分叉起，逐条列出两臂写入的每个目的（寄存器->内存地址），
   说明 0x7d68b0 臂与 0x7d686b 臂各自的写集，并判定两者是否互斥、是否有共同后继、共同后继地址。
3. 0x7d6a54 定体：入口、条数、ret 集合、体内所有全局/栈偏移引用、被调者列表，并给出你对它语义的一句判断（只描述可见行为：读了哪些输入、写了哪些输出）。
4. 0x7d6a54 的全部调用点（全 .text E8 直接调用，需用流式 disasm_lite endmap 或原始字节 E8 扫描 + 边界核验），给站点地址与所在宿主函数入口。
5. 断言级自测：写脚本 e2/m1_monetary.py，至少 12 条断言（含正负控），0 FAIL。
6. 全部输出落到 _r227_r17/e2/（脚本 + 输出 + VERDICT.md）。

## 纪律
- 数字先实测再写，禁止预估；不确定写 UNKNOWN 并说明。
- 一次命令输出全部证据。
- 命令带 timeout；禁止整段 .text detail=True；收口确认无孤儿进程。
- 产物中不要出现反引号。
