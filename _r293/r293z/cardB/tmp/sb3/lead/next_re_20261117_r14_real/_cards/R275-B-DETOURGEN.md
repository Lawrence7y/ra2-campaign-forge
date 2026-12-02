# 卡 R275-B —— .detour 生成侧：谁写出 0x40 记录头与 0x727444 标记（静态，一次取证）

只读任务。项目根 /home/t628/projects/ra2-campaign-forge。目标 ra2bench/gamemd.exe（只读）。
环境：python3 + capstone + pefile。禁 venv、禁 pip。写域仅 _r275/b_* 前缀文件。禁 git commit。

## 已实证前提（直接引用，不要重做）
- 段表：.text VA 0x401000 vsize 0x3df38d raw 0x1000；.rdata VA 0x7e1000 vsize 0x30074 raw 0x3e1000；.data VA 0x812000 vsize 0x367be4 raw 0x412000；.detour VA 0xb93000 vsize 0x2718 raw 0x497000。
- R274 已证：读侧在 xyr.dll / xwis.dll 内（宿主外），读记录块时要求 [rec]==0x40 且 [rec+4]==0x727444（小端字节 44 74 72 00，即字符串 Dtr 的 4 字节）。gamemd 与 game 的 .detour 记录为空（[rec+8]==[rec+0xc]），所以读侧遍历 0 次。
- R274 已证：0x727444 这个 4 字节模式在 gamemd 全镜像只在 fileoff 0x497004（.detour 内）出现 1 次，且在 XYR/xwis 内 4 处全是 cmp 指令的立即数，没有 mov/push 写点。

## 本轮唯一要回答的问题
.detour 里的数据是谁生成的？三种候选解释：
- H1 由 gamemd 自身代码在运行时生成（判别：.text 内存在对 .detour 区间 [0xb93000,0xb95718) 的写操作，或有代码用 VirtualAlloc/VirtualProtect 后 memcpy 该区，或存在把 0x40 与 0x727444 一起写出的常量序列）；
- H2 由外部工具离线生成并打包进 PE（判别：不存在任何上述写点，且 .detour 节在 PE 头部有独立节标志或时间戳线索）；
- H3 由 xyr.dll / xwis.dll 在首次加载时生成（判别：宿主侧无写点，且 .detour 初始内容具有「模板」特征，例如记录头合法但计数为 0）。

判别观察（必须逐条实测给出成立/不成立）：
1. .text 全段是否存在任何指令写入目标地址落在 [0xb93000,0xb95718)：包括 mov [mem],imm / mov [mem],reg 且 base+disp 可解析到该区间（用 capstone detail 只对含 .detour 立即数或 disp 的少数命中开，禁止全段 detail）；
2. .text 内是否存在立即数常量 0x40 与 0x727444 同时出现在同一函数内（函数边界用已知 ctor/EH 序近似，若拿不准就只报「同一 64 字节窗口」口径，并说明该口径的局限）；
3. 是否存在对 0xb93000 或 0xb95718 的 lea/mov/push 立即数（任何指令形式），若存在逐个列出；
4. .detour 节在 PE 头里的 Characteristics 与其它节逐一对比（这是 H2 的旁证，只作辅助不作主判据）；
5. .detour 节前 0x40 字节的真实内容逐字节 dump（记录头到底是什么），以及 [rec+8]/[rec+0xc] 实值（R274 说是 0x25c0 与 0x25c0，本轮必须重新实测确认或订正）。

## 一次性取证要求
写 _r275/b_detour_gen.py，一次运行输出全部结论到 _r275/b_detour_gen_out.txt 与 _r275/b_REPORT.txt。禁止逐条命令试探。
允许对 .text 用 md.disasm_lite 线性扫描（禁 detail=True 全段，禁 md.disasm 全段），命中目标地址后再单独用 detail 复核以取得操作数解析。

## 交付格式
_r275/b_REPORT.txt：
- 节 1 H1/H2/H3 判定，每条附「决定它的那一条实测数字」；
- 节 2 全部实测数字，含 .detour 前 0x40 字节的十六进制 dump；
- 节 3 正反控：至少一条能推翻你自己结论的反控（例如把搜索目标换成另一个已知存在的常量，验证你的搜索确实能命中）；
- 节 4 未取得项。
卡面与报告禁反引号。地址一律 0x 小写十六进制。

## 禁止
- 禁对整段 .text 开 detail=True 一次性 disasm（防 OOM）；
- 禁修改任何台账/符号文件；
- 禁把「R274 说过了」当证据，本轮每条数字都要自己重新测。
