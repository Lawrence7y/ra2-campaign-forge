# 执行任务（R260 · B）：从「读取侧」独立标识 .data 绝对地址槽上的对象身份

你是执行员。工作目录 /home/t628/projects/ra2-campaign-forge。允许写盘，但只许写 _r260_r17/exec/ 目录，
禁止修改仓库任何既有文件，禁止碰 ra2bench/gamemd.exe。

## 任务：换一条完全独立的证据线
主会话在写侧（c7 05 imm32）已实测：341 条存点写 177 个 .data 槽。你**不要重复写侧统计**，
改用读取侧：这 177 个 .data 槽分别被谁读、读出来怎么用。

## 具体产出（一条命令一次跑完）
1. 目标槽清单：读 _r260_r17/m2_abs_sites.json（格式 [site, target, V, name]，每项是一条写点的三元组），
   取 target 去重得 177 个槽。
2. 对每个槽 T，在全 .text 里找出所有引用它的指令，分四类：
   a) mov <reg>, DWORD PTR ds:T          （把槽里的值装进寄存器）
   b) mov DWORD PTR [reg+disp], <reg>    无法判定的不列
   c) call/jmp DWORD PTR [reg+disp]      间接虚调用
   d) push DWORD PTR ds:T / 其它
   给出每个槽的四类计数，以及全库合计。
3. 关键判据：对每个槽，找出「先 mov reg,[T] 紧接着（同一函数内、中间无 call、无对该 reg 的其他写）
   call/jmp DWORD PTR [reg+disp]」的站点，统计 disp 的分布（按槽）。若一个槽恒被当作某固定 disp 的
   vptr 使用，那个 disp 就是该槽里对象的 vptr 偏移。
4. 统计：有多少槽至少有一条这样的「虚调用经由该槽」站点？给出这些槽的 (槽, disp) 对，及 disp 直方图。
5. 反控：(a) 把槽清单换成 177 个随机的 .data 4 字节对齐地址（同 seed 20261130），重跑第 2、3 项，
   给出随机地址的命中率；(b) 把「同一函数内、中间无 call」的窗口限制去掉，看命中数是否暴涨（若暴涨说明
   判据只是窗口效应）。

## 硬性要求
- 自测：脚本必须带正反控自检（至少 3 正例 3 反例断言），失败即报错退出。
- 防 OOM：严禁整段 .text 开 capstone detail=True；objdump 文本流或 64KB 分块 disasm_lite。
- 后台命令带 timeout，收口前确认无残留进程。
- 一次到位，不要逐条命令试探。
- 交付：_r260_r17/exec/B_absread.json + _r260_r17/exec/B_absread.txt（摘要）。
  回复里写出：四类计数合计、经由槽做虚调用的槽数、disp 直方图前三、两条反控数字、以及你认为这套读取侧证据
  能否独立于写侧证据确认「槽 = 某对象的 vptr」。
