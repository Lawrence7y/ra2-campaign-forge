# R215 审计卡 A：setlocale 三分类回调与类别状态槽数组（跨家族只读复核）

## 环境（严格）
- 工作目录 /home/t628/projects/ra2-campaign-forge
- 目标 ra2bench/gamemd.exe（4825360 字节，sha256 前缀 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476）
- 复用助手：sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
- 硬红线：禁止整段 .text 一次开 detail=True；全段扫描只用 X.md_l.disasm_lite 按 <= 64KB 分块；只对命中地址开 detail；脚本 timeout 300。
- 你是只读复核角色：把待验结论写成断言脚本，逐条判 TRUE / FALSE，不得修改任何既有文件。

## 输出
目录 _r215/audit/：a1.py + a1.txt。脚本打印每条结论的 TRUE/FALSE 与实测值，末尾打印 TRUE=n FALSE=m。

## 待验结论（逐条判 TRUE 或 FALSE，必须给出实测值）
C1 0x7d6830 有界 CFG 可达 63 条指令、字节和 203、ret 两条位于 0x7d684f 与 0x7d68fa。
C2 0x7d6624 有界 CFG 可达 125 条指令、字节和 469、ret 一条位于 0x7d67f8。
C3 0x7d60b5 有界 CFG 可达 47 条指令、字节和 145、ret 两条位于 0x7d60d7 与 0x7d6145。
C4 三个回调体内都没有 call dword ptr [IAT] 站点（IAT 站点数均为 0）。
C5 三个回调的首个类别槽读取分别是：0x7d6830 读 [0xb782a4]、0x7d6624 读 [0xb782a8]、0x7d60b5 读 [0xb782ac]。
C6 类别槽数组基址 0xb78298、步长 4；0xb782a0 对应类别号 2、0xb782a4 对应 3、0xb782a8 对应 4、0xb782ac 对应 5。
C7 全 .text 中引用 0xb78298 的指令恰为 3 条，地址分别是 0x7c8d2c、0x7cd697、0x7cddaf；其中只有 0x7cddaf 是 索引 形态（带 edi*4）。
C8 0x7cdd5a 内对类别槽的写入是间接的，写点地址恰为 0x7cde03 与 0x7cde4a 两处，操作数都是 dword ptr [ebx]。
C9 用精确 token 口径（操作数里出现方括号包住的该地址字面）统计 [0xb782a0] 与 [0xb782a4] 的写点，结果都为 0。
C10 0x87d620 的 dword 值等于 0x87d5f0；0x87d5f0/0x87d5f4/0x87d5f8 三个 dword 依次等于 0x87d5e8、0xb78594、0xb78594。
C11 0x87d5e8 处的字节是 0x2e（ASCII 句点），其 C 串形式为单个点号。
C12 0x87c1e0 的 dword 等于 0x87c1e8；0x87c1e8 起连续 7 个 dword 指向的 C 串依次是 Sun / Mon / Tue / Wed / Thu / Fri / Sat。
C13 0xb78594 在 .data 段中落在无文件字节的 BSS 区（把 0xb78594 传给 X.r2o 返回 None）。
C14 0x7d6830 与 0x7d60b5 是同一模板的两个实例：都在入口先用一个 cmp dword ptr [槽], 0 判空跳走，失败分支都以 push 立即数 + push 1 + call 0x7d3374 分配，成功后都调用一个 装载 函数（0x7d6830 调 0x7d68fb，0x7d60b5 调 0x7d6146），装载成功后再调用一个 释放 函数（0x7d6830 调 0x7d6a54，0x7d60b5 调 0x7d6494）与 0x7c93e8，失败分支则把静态模板地址写给一个全局槽并同样释放旧块。
C15 0x7d6624 与上面两个不同：它体内连续三次调用 0x7daf28（站点地址 0x7d6649、0x7d6659、0x7d6669），并且没有调用 0x7d3374。
C16 0x7d68fb 体内调用 0x7daf28 的次数为 15，其中 arg1 立即数压栈值为 1 的站点有 7 处、为 0 的有 8 处。
C17 0x7d6146 体内调用 0x7daf28 的次数为 43。
C18 0x7d3374 是分配器包装：第二参是元素个数，第三参是元素大小，两者相乘后向上按 16 字节对齐，然后 与 [0x87c584] 比较，小于等于时走 0x7cfb13，大于时走 HeapAlloc（IAT 0x7e1278）。
C19 0x7c9430 只有 6 条指令，先把 [0xb782c4] 压栈，再压入自己的第一参，然后调 0x7c9442。
C20 被 0x7d6830 与 0x7d60b5 当作 释放 函数调用的 0x7d6a54 与 0x7d6494 都不是 0x7c93e8 的别名（地址不同），且都在体内多次调用 0x7c93e8。

## 纪律
- 每条结论独立判 TRUE / FALSE，不许因为某条为 FALSE 就跳过后续条目。
- 数字全部实测，禁止照抄卡面数字作为答案；卡面数字只是待验对象。
- 一条命令跑完，a1.txt 纯文本、每行 <= 200 字符、全文不得出现反引号。
- 末尾列出 与卡面不符 的条目（若无写 none）。
