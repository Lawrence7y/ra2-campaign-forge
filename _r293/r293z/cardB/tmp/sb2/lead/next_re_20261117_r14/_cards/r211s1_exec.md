# R211S1 执行卡（hy4 执行员）：表二四个 CRT 初始化函数定名 + IAT 全表解析 + 0x7b86b0 体界 + 0x89a29c 站点普查

## 环境与纪律
- 工作目录 /home/t628/projects/ra2-campaign-forge，目标 ra2bench/gamemd.exe（4825360 B，sha256 前缀 73201cc0，尾部 3476）
- 公共 PE 助手 /home/t628/projects/ra2-campaign-forge/_r185/pe185.py：import 后可用的名字是 RAW（整文件字节）、r2o(va)（VA 转文件偏移，BSS 返回 None）、dw(va)（读 4 字节小端，不可读返回 None）、sec_of(va)、cstr(va,m)、B（段字典，含 .text/.rdata/.data）、SECS（段列表，每项有 lo/hi_file/hi_virt/rawptr/rawsize）
- 只写 /home/t628/projects/ra2-campaign-forge/_r211/exec_s1/ 下的文件；禁止改任何既有文件
- 严禁对整段 .text 一次性 md.disasm() 且 detail=True；全段扫描只用字节 pattern 或 md.disasm_lite() 并 <=64KB 分块，块对象用完即弃
- 所有命令带 timeout，单命令 <=300 秒；每个证据点用一条命令输出全部数字（禁止把一项拆成多次单点命令）
- 每个数字必须是自己实测的，禁止照抄本文给出的数字（本文数字是待验证对象，不是答案）
- 脚本必须自带正控与反控自测，并把 PASS/FAIL 计数打进输出

## 任务 E1：IAT 全表解析（最重要）
解析 PE 导入表：读 Data Directory 第 2 项（Import Table）的 RVA/Size，遍历 IMAGE_IMPORT_DESCRIPTOR（每 20 字节，全 0 项结束），对每个描述符读 OriginalFirstThunk/FirstThunk/Name，再遍历 thunk 数组解析 IMAGE_IMPORT_BY_NAME（Hint 2 字节 + 名字），构造 IAT 槽 VA 到 模块名.函数名 的完整映射。
要求输出：
- 导入描述符个数、每个 DLL 的槽数、总槽数
- 四个指定槽的确切名字：0x7e1144、0x7e11c8、0x7e11cc、0x7e15d8
- 另外给出 0x7e1288、0x7e1240 的名字（用于交叉验证解析器正确性）
- 序号导入（无名字）的槽要单独列出，记为 模块名.#序号
正控：0x7e15d8 必须是 ole32 的注册类对象 API；0x7e1240 必须是 kernel32 的取模块句柄 API；若解析不出名字说明解析器错，必须修到能出名字再报。
反控：给出一个不在任何 thunk 数组里的地址（例如 0x7e0000），解析器对它必须返回 None。

## 任务 E2：表二四个函数体定界与语义定名
.data 里有一张函数指针表 [0x815da8, 0x815dbc)：首 dword 是 0（对齐），其后 4 项依次是 0x7c979c、0x7cb33d、0x7d386a、0x7d9fac。请为这 4 个函数各自定体并给证据：
- 起点字节、终点（第一个使控制流不回落的 ret 或 jmp 之后）、体长字节数、指令条数
- 体内全部 call 的直接目标与 IAT 目标（IAT 目标用 E1 的名字）
- 体内写入的全部全局数据地址（mov dword ptr [全局],... 形式），以及读的全局
- 体内出现的全部立即数常量（按指令列出，例如 push 0x80、cmp eax,0x7a 等）
定界纪律：不要用「遇到第一条 ret 就停」，要用线性解码加控制流判定（jcc/jmp 都在体内则继续），并把最终判据写进脚本。若某函数尾部仍有歧义，如实写「边界不确定 + 两种口径下的字节数」，不要猜一个数。

## 任务 E3：0x7b86b0 体界与 0x89a29c 立即数站点
- 0x7b86b0：定体（同上纪律），给体长、指令数、ret 站点、体内 call 目标与 IAT 名字、体内引用的全局，并判断它像什么（例如 CRT 退出处理、异常过滤、线程清理）。只写由字节支持的特征，不确定就写不确定。
- 全镜像按小端搜索 0x89a29c 的 dword 出现位置，逐站给出站点 VA、所在段、以及该处前后 8 字节的十六进制，并判断该站点属于指令立即数、数据还是别的位置（用 <=32 字节的局部 detail 解码确认，禁止全段 detail）。

## 输出
- 脚本 _r211/exec_s1/probe.py（可重跑，单次运行打出全部证据）
- 完整 stdout 落 _r211/exec_s1/probe.out
- 结论写 _r211/exec_s1/CONCLUSION.md：分 E1/E2/E3 三节，每节列实测数字表 + 你的定名判断 + 不确定项
- 末尾必须写「自测」一节：正控与反控各自的 PASS/FAIL 计数
