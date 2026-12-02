# R238-AUDIT 只读复核：MSVC RTTI 池布局 + symbols.json 选表规则（14 条声称）

## 环境
- 工作目录：/home/t628/projects/ra2-campaign-forge
- 目标：ra2bench/gamemd.exe（PE32，ImageBase 0x400000，只读）
- 可复用 /home/t628/projects/ra2-campaign-forge/_r237_r17/lib.py（sys.path.insert 后 import lib；lib.dword 读 VA 处 dword，lib.bytes_at 读字节，lib.sec_of 返回节名，lib.cstr 读 C 串）
- 输出目录：/home/t628/projects/ra2-campaign-forge/_r238_r17/audit/

## 严禁
- 只读，严禁修改任何既有文件（包括 R14_COMMON / LEAD_LOCK / STATUS_BOARD / BOARD_ARCHIVE / gamemd.exe / symbols.json）。
- 严禁整段 .text 或整段 .rdata 开 capstone detail=True；只做 dword 与字节点读。
- 严禁命令里出现反引号字符。
- 严禁使用 pkill -f 或 kill $(pgrep -f ...)；需要终止后台命令时只 kill 精确 PID。
- 一条命令输出尽量多证据，禁止把一条声称拆成多条命令。
- 你只判定「真 / 假 / 无法判定」，不提供改进建议，不写推测。

## 结构定义（本次复核使用的口径）
- COL 记录 0x18 字节，识别谓词：dword(p)==0 且 dword(p+0xc) 指向 .?A 开头字符串 且 dword(p+0x10) 是 CHD 且 dword(chd+8) 在 1..64。
- CHD 0x10 字节：dword(chd+8)=num，dword(chd+0xc)=BCA 指针。
- BCD 记录 0x18 字节：dword(q)=pTypeDescriptor，dword(q+4)=numContainedBases，dword(q+8)=mdisp，dword(q+0xc)=pdisp，dword(q+0x10)=vdisp。BCD 形态判定：pTypeDescriptor 指向 .?A 字符串 且 numContainedBases<=64 且 pdisp==0xffffffff 且 mdisp<=0x40000。

## 待判定声称（逐条给 TRUE / FALSE / PARTIAL + 你实测的数字）
- A1 全镜像 .rdata 与 .data 中按上述谓词枚举到的 COL 记录恰为 1214 条，涉及 954 个不同 TD（TypeDescriptor）。
- A2 每条 COL 的 dword(col+0x10) 都是 CHD，且 dword(chd)+0x10 == col 的成立数为 954（不是 1214）。
- A3 对全部 1214 条 COL，设 end = bca + 4*num，则 chd == end + 4（当 end 模 8 余 4）或 chd == end + 8（当 end 模 8 余 0），两种情形都成立且 pad 从不为 0；两个分支的条数分别为 240 与 714。
- A4 954 个 TD 的主 COL（该 TD 中 mdisp==0 的那条）地址恒等于 chd + 0x10。
- A5 每个 TD 的全部 COL 共享同一个 (chd, bca, num) 三元组。
- A6 单 COL 的 TD 恰 860 个，多 COL 的 TD 恰 94 个；nCOL 直方图为 1:860, 2:10, 3:6, 4:76, 5:1, 7:1。
- A7 对 94 个多 COL 的 TD：其自身 COL 记录全部位于其 BCA 数组之前，且 (bca - 该 TD 最小 COL 地址) 能被 0x18 整除，94/94 成立。
- A8 对 94 个多 COL 的 TD：从最小 COL 地址起按 0x18 步长走到 BCA 前的每个槽位，要么是该 TD 的 COL，要么是 BCD 形态记录，无空洞；且形态恒为「若干个 C 后跟若干个 B」（C=COL，B=BCD），主 COL（mdisp==0）不在这段里而落在 CHD 之后。
- A9 全镜像被 BCA 引用到的 BCD 地址中，等于某 TD 自身 block 内槽位的记录占少数：即存在大量跨 TD 共享的 BCD 记录，单 COL 的 TD 的 BCA 目标里 1489/1669 落在其自身主 COL 之下（不在自身 block 内）。
- A10 BCD 记录之间不存在地址重叠：任意两个被引用的不同 BCD 地址不会被解释为同一条 0x18 记录的不同起点（即不存在两地址差小于 0x18 的情形）。
- A11 out/reverse/symbols.json 的 classes 字典有 988 项，其中恰 954 项同时带 vtable_va 与 col_va。
- A12 对每个 TD，把「该 TD 任一 COL 记录地址在镜像中的每一处字面存储位置」都视作候选，令 vt = 存储位置 + 4，取 vt 处连续指向 .text 的 dword 长度最长者，结果与 symbols.json 的 vtable_va 逐个相符 954/954。
- A13 symbols.json 的 col_va 恒等于该 TD 全部 COL 记录中地址最小的一条，954/954。
- A14 dword(vtable_va - 4) 与 col_va 不相等的恰为 88 条；这 88 条里 mdisp(dword(vt-4)) 为 0 的 82 条、为 4 的 6 条。

## 交付
- _r238_r17/audit/VERDICT.md：每条一行「A<n> TRUE/FALSE/PARTIAL <你实测的数字/总数> <一句话方法>」。
- _r238_r17/audit/audit.py：可独立重跑的脚本，末尾打印每条判定。
- 若某条你无法在本机实测（例如符号表字段缺失），写 UNDECIDABLE 并说明缺什么，不要猜。
