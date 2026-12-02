# 卡 S1045 · R209 第十三段 · 跨家族只读复核（audit）

## 角色
审计员（audit）。只读复核，不得修改 _r209/ 任何既有文件，不得写仓库任何路径；
临时脚本放 /tmp，用后删除。

## 复核对象：主会话本段 12 条结论（R209 第十三段）
产物（路径相对 /home/t628/projects/ra2-campaign-forge）：
- _r209/m83_entry.py + m83.json / m83.out
- _r209/m86_bound.py + m86.out
- _r209/m87_bnd2.py + m87.out
- _r209/m89_final.py + m89.json / m89.out
- _r209/m90_sem2.py + m90.out
- _r209/m92_ftol.py + m92.out
- _r209/m94_tanfix.py + m94.out
- _r209/m95_reg2.py + m95.json / m95.out
- _r209/m96_owners.py + m96.json / m96.out
- _r209/m99_verify3.py + m99.json / m99.out（主会话最终独立复算，27 断言）
- _r209/m91_model.py / m91.out（执行员 #652 产物）
公共 PE 映射 _r185/pe185.py（RAW / B / r2o / dw / where / cstr）。

### A. 15 个数学表消费者函数的边界（m86/m87/m89）
A1. 用「连续 >=2 个 0xCC 或 0x90 填充段末端」作函数起点，0x4ca000..0x4cc400 内共 94 个起点；
    含四张表引用的函数共 15 个，地址为 0x4cac40 / 0x4cacb0 / 0x4cad00 / 0x4cad50 / 0x4cad80 /
    0x4cadb0 / 0x4caf20 / 0x4cb060 / 0x4cb0e0 / 0x4cb1a0 / 0x4cb200 / 0x4cb260 / 0x4cb290 /
    0x4cb2c0 / 0x4cb320。
A2. 上一段（R209 第十二段）与 m83 报的「18 个消费函数」错误：其中 15 个地址
    （0x4cac5a/0x4cacc4/0x4cad14/0x4caf20/0x4cb078/0x4cb0e0/0x4cb109/0x4cb191/0x4cb1e8/
    0x4cb200/0x4cb216/0x4cb260/0x4cb290/0x4cb2c0/0x4cb347）不是函数入口，
    它们是函数体内的指令中途地址或子块地址。
A3. 0x4cace3 / 0x4caf64 / 0x4cb150 / 0x4cb1e4 四个「疑似入口」的证据来自 m87 的
    「被 .data dword 引用」判据；该判据已证伪：这三个有引用的地址，其引用位置
    0x86f460 / 0x86f464 / 0x86f468 全部落在 0x8650bc 那条 16384 项 sqrt 表内部，
    且这 36 个 dword 逐项等于 sqrt 定点公式 ⇒ 引用纯属数值巧合，不是地址表。
A4. 0x4cace3 是 0x4cacb0 体内 cmp eax,0x1fff 的第 2 字节（覆盖指令 0x4cace2，size 5），
    不是任何跳转目标。

### B. 15 个函数的语义（m99 主会话复算，27 断言全 PASS）
B1. 0x4cacb0 = sin(x)，0x4cad00 = cos(x)，0x4cb1a0 = cos(x)（基址 0x84f088 即 sin 表 +1 项）。
    三者同一结构：ftol(x*2607.5945) → sar 1 → and 0x80001fff → 负支加 0x2000 或 0x2800/0x800。
B2. 0x4cad50 = tan(x)，0x4cb320 = tan(x)（负支取 0x8610a4 即表 +4096 项）。
B3. 0x4cad80 = asin(x)，0x4cadb0 = acos(x) = pi/2 - asin(x)，
    0x4cb260 = asin(实参按 float 返回，ret 4)，0x4cb290 = acos(同)。
B4. 0x4cac40 = sqrt(x)（ret 无 4），0x4cb060 = sqrt(x)（ret 4）；两者都是
    「拆 IEEE754 尾数 + 指数折半 + sqrt 定点表查表」。
B5. 0x4caf20 / 0x4cb0e0 / 0x4cb200 / 0x4cb2c0 是整表重建器，不是单点查表器；
    重建循环上界常量分别为 0x859088 / 0x85d098 / 0x8610a8，对应
    sin 10241 项、asin 4097 项、tan 4097 项。0x4caf20 重建 sqrt 表两半。
B6. 执行员 #652 报「tan 重建 4096 项」，主会话判 PARTIAL：循环上界 0x8610a8 与基址 0x85d0a4
    相差 0x4004 = 16388 B = 4097 dword，末项 0x8610a4 = tan(2*pi) ≈ -2.45e-16。请自行裁决。

### C. tan 表参数（m94）
C1. tan 表 0x85d0a4 第 i 项 = tan(i * 2*(2*pi/8192)) = tan(i*2*pi/4096)，i=0..4096，共 4097 项；
    第 0 项 = 0 = tan(0)。上一段称「首槽留空、i>=1 才是 tan(2*pi*i/8192)、共 4096 项」为错。
C2. 该判据的可分辨性：把步长误读成 2*pi/8192 时 0/255 项匹配。
C3. 4097 项中 2 项（i=1024 与 i=3072，tan 极点邻域）相对误差 3.3e-05，其余全部 <2e-6。

### D. 0x812000 注册表（m92/m95/m96）
D1. 0x7cbed3 定体 12 条 / 26 B：对 [lo,hi) 每 4 字节取一个 dword，非空则 call 之。
D2. 0x7cbdba..0x7cbddb 是唯一注册调用点，给出两个互补区间
    [0x815da8,0x815dbc) 与 [0x812000,0x815da4)，合并成 [0x812000,0x815dbc) 连续 15804 B / 3951 dword。
D3. B 区 3944 项 + 1 个 0 哨兵：填充签名 3920/3945 = 99.37%；A 区 4 项 + 1 个 0 哨兵，签名 0/5。
    随机 .text 基线 4.33%。⇒ A 区 4 项不像序言整齐的函数入口，B 区 3944 项是。
D4. 注册调用点的宿主函数起点 0x7cb550（填充段口径），它不在任何 .rdata/.data dword 槽里，
    被 7 处直接 call：0x59605a / 0x596077 / 0x777e82 / 0x77dc40 / 0x77dc54 / 0x7b4b2b / 0x7b5847。

### E. 自错与口径
E1. 主会话本段自错 3 条（均未进结论）：m97 Python 整数无宽度致 7 条误 FAIL；
    m98 把 0x4cad00 的 +0x800 偏移套到 0x4cacb0 上；m87 采信「.data dword 引用 = 真入口」。
E2. 执行员 #652 的两处偏差：tan 重建报 4096 项（实 4097）；其 m91 把 0x4cb060 判为单点 sqrt
    （与主会话一致），但把 0x4caf20 记为「重建 8192 项」需核实是「表的一半」还是「全表 16384」。

## 复核要求
1. 自己写脚本复算，不得只看打印。至少独立验证：A3 的 sqrt 公式巧合、B1/B2/B3 各一个函数的
   200 样本误差、C1 的步长、D2 的两区间互补性、D3 的填充签名率。
2. 每条给 TRUE / PARTIAL / FALSE / CANNOT 四选一 + 一句理由 + 你自己算出的数字。
3. 发现不一致直接指出并给出你的实测值。
4. 严禁对整段 .text 开 capstone detail=True 一次性反汇编（会 OOM）；用 disasm_lite 或 <=64KB 分块。
5. 单次命令输出完整证据，不要逐条试探；总轮次上限 50，请一次到位。
