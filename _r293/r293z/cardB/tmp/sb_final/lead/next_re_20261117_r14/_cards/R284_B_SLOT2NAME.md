# R284-B-SLOT2NAME · 46 个命令类槽 2（显示名）全表 + 宽字符串族实证

## 目标
只做一件事：把 46 个命令类（vtable 0x7eb84c 起步长 0x28 到 0x7ebf7c，共 47 个 vtable，其中 0x7ebe3c 是基类）的槽 2 函数逐个展开，产出「类名 / vtable / 槽 2 地址 / 形态 / 显示名来源」四列表，并单独实证两个只用静态宽字符串的类。禁止动态。

## 已确认前提（主会话实测，直接使用，不要重测）
1. 镜像 ra2bench/gamemd.exe，ImageBase 0x400000，sha256 前 16 位 73201cc021497c95。
2. RTTI 解析口径：vt-4 是 .rdata 的 COL 指针；COL+12 是 TypeDescriptor 指针；TypeDescriptor 的名字从 +8 起，且 TD 落在 .data 而非 .rdata。名字形如 .?AVXxxCommandClass@@。基址必须按 RVA 归段。
3. 46 个派生类 vtable 实测在 0x7eb84c..0x7ebf7c 步长 0x28，另有基类 0x7ebe3c。总数 47。46 个派生类的槽 8 互不相同，基类槽 8 = 0x4c9150（xor eax,eax ; ret）。
4. 主会话已实测两种槽 2 形态：
   - 形态甲（43 个类）：体 6 条，形如 push <TXT id> / push 0x825fb8（源码文件串 D:\ra2mdpost\Init.CPP）/ xor edx,edx / mov ecx,<TXT 键串> / call 0x734e60 / ...，TXT id 范围 0x1815..0x2027。
   - 形态乙（MultiplayerSync 0x537ad0 与 MultiplayerDebug 0x537a70）：体 2 条 mov eax,<静态地址> ; ret，地址分别是 0x82794c 与 0x8278c0，内容是 UTF-16LE 宽字符串 "Game sync logging" 与 "Multiplayer debug info"。
   - 另有 5 个 Team 类（CreateTeam/SelectTeam/AddTeam/CenterTeam/Taunt）槽 2 体 13 条，先取 [ecx+4] 的 id 再 sprintf 风格拼串（如 0x535c40 用 0x826f94 = TXT_CREATE_TEAM，0x5362d0 用 0x827204 = TXT_TAUNT_NUMBER）。
   - 基类 0x535cf0 是 mov eax,[ecx] ; jmp [eax+0x10] 的纯转发。

## 具体任务
1. 枚举 0x7eb84c..0x7ebf7c 步长 0x28 共 47 个 vtable，逐个解析 RTTI 类名（47/47 必须成功）。
2. 对每个 vtable 读 +8 的槽 2 指针，反汇编其体（遇到首个 ret 或 jmp 停），按形态甲/乙/丙（Team 类）/基类分类。
3. 形态甲：提取 push 的 TXT id 立即数（在 0x1000..0x3000 区间）与 mov ecx 的 TXT 键串地址，并把键串地址处的 C 字符串读出来（ASCII）。产出一行一条。
4. 形态乙：把 mov eax 指向的地址处读 64 字节，按 UTF-16LE 解码出前若干字符，并给出该地址前后 16 字节的十六进制，证明它是宽字符串而不是 ASCII。
5. 形态丙：提取 sprintf 格式串地址与格式串内容（ASCII），以及 TXT 键串地址与内容。
6. 产出总表：序号 / 类名（去掉 .?AV 前缀与 CommandClass@@ 后缀）/ vtable / 槽 2 地址 / 形态 / TXT id 或字符串内容。47 行。
7. 统计：形态甲多少个、形态乙多少个、形态丙多少个、基类 1 个；TXT id 是否有重复（若有，列出重复的 id 与对应类）。
8. 反控：
   - 正控：MultiplayerSync 槽 2 = 0x537ad0 且解出 UTF-16LE 文本以 "Game sync" 开头；MultiplayerDebug 槽 2 = 0x537a70 且文本以 "Multiplayer debug" 开头。
   - 正控：SetInfantryTab 槽 2 = 0x535eb0，TXT id = 0x185e。
   - 反控：0x825fb8 必须解出为 ASCII 源码文件路径串而不是宽串，用字节证据说明。
   - 反控：不得把 0x4c9150 当 ret 桩，它是 xor eax,eax ; ret。
   - 反控：若某类槽 2 解析失败或落非 .text 段，必须如实列出，不得跳过。

## 输出与交付
- 脚本写 /home/t628/projects/ra2-campaign-forge/_r287b/B_slot2name.py，输出 _r287b/B_slot2name.txt
- 一条命令完成：cd /home/t628/projects/ra2-campaign-forge && timeout 480 python3 _r287b/B_slot2name.py > _r287b/B_slot2name.txt 2>&1
- 脚本末尾打印 PASS/FAIL 汇总行。
- 不得修改 _r287b/ 以外任何文件；绝对不要写 _r284、_r286、lead/ 下任何文件。带 timeout。

## 交付格式
最终回答给出：脚本与 txt 路径、47 行总表、形态计数与 TXT id 重复检查结果、五项正反控结果、PASS/FAIL 汇总。
