# R264 A 卡：tan/atan 两个 x87 查表 helper 的调用方家族普查（只读静态）

## 目标（单一工作项，一次交付）
在 t628 本机对 ra2bench/gamemd.exe 做只读静态取证，回答：0x4cad50（角度→tan 查表封装）与 0x4cade0（斜率→atan 查表封装）的每一个 e8 直接调用点，各自属于什么形状的函数，它们读哪些 .data 全局、写哪些 .data 全局，这些函数地址是否被任何指针表（.data/.rdata/.text 内的 dword 数组）引用。

## 必须产出的数字（先实测再填，禁止预估）
1. 0x4cad50 与 0x4cade0 的 e8 直接调用点总数与完整地址清单（写入 json）。
2. 每个调用点所属函数入口地址（用 objdump 文本里 ret/int3 边界推定，并说明推定规则）。给出：不同函数入口数、每个函数内的调用点数分布（1 个/2 个/更多各多少个函数）。
3. 每个调用函数窗口内的全局变量访问：读的 ds:ABS 操作数清单、写的 ds:ABS 操作数清单（mov ds:0x...,reg 或 fstp QWORD PTR ds:0x...）。给出 (read_set, write_set) 分组，列出组数与每组规模最大的前 6 组的代表地址。
4. 这些函数入口地址在 .data/.rdata 反查：以 4 字节小端在 .data 与 .rdata 段内全段直搜，报命中数与命中位置；同时给出负控（随机取同样数量的 .text 地址做同样直搜，报命中数）。
5. 0x7c5f00 的函数入口反汇编前 12 条（判断是否 _ftol / 取整），并给出一条能区分 ftol-截断 与 ftol-四舍五入 的字节级观察（若无法区分，如实写无法区分）。
6. 0x4cad50 自身、0x4cade0 自身入口前 20 条反汇编原文（带地址+字节），确认其入参为 8 字节 double 栈参数。

## 硬约束
- 禁止对整段 .text 开 capstone detail=True；全段扫描用 pefile 直读字节 + struct 解 rel32，或 md.disasm_lite 分块。objdump 文本缓存可直接读 /tmp/text_r262_a.txt（69543359 字节，1,401,556 行），不要再跑 objdump。
- 只用 python3 + pefile + 标准库；脚本放 _cards/_r264/A_trigfam/ 下，产物 json 同目录，报告 REPORT.md 同目录。
- 所有脚本带正反控（例如把目标地址改成相邻错误地址，确认命中数变化）。
- 后台命令带 timeout，结束时确认没有残留进程。
- 一条命令输出全部证据，禁止把同一事实拆成多次单点命令。
- 预算 80 轮，取得可复算结果即交付。

## 交付格式
REPORT.md 里先用 6 行以内写结论，再逐项列数字与命令，最后写未取得项。json 文件名固定 census.json / tables.json / negatives.json。
