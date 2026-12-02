工作目录 /home/t628/projects/ra2-campaign-forge。纯静体现态核验，禁止启动 gamemd.exe，禁止修改任何门禁与四件套文件，输出仅写 _r293/r293y/gate/ 目录。所有卡面文本无反引号。

数据：门禁脚本 lead/next_re_20261117_r14/check_disc.py 及相关数据文件；只读现态核验，不重钉。

【R293Y 门禁卡 · C11 十二个永不 FAIL id 现态核验】
明确问题：R137 记录的 C11 12 个永不 FAIL id 与当前 check_disc.py 实际行为是否一致，R137 所述 5 FAIL 是否已过期。

区分判据：直接运行 check_disc.py 读取退出码与 FAIL 列表；再对 C11 相关 id（含 3、4、22、27、28）逐个静态解释其判定分支，判断哪些是结构性不可达、哪些曾因窗口表变化而失活。

必做：
1) 一次命令完成：运行 python3 lead/next_re_20261117_r14/check_disc.py，输出完整 stdout/stderr、exit code、FAIL 行；若不可运行则给出精确错误与文件路径。
2) 静态定位 C11 检查函数与 12 个相关 id，逐条给出所在行号与判定条件，标出 3、4、22、27、28 的当前判据和所需输入文件。
3) 核对 R137『5 FAIL』描述是否已过期：当前 FAIL 数是否为 0 或仅 C16b，明确写出现在实测值，禁止预估。
4) 正反控：正向为脚本可运行并给出确定性输出；负向为临时环境变量或参数不存在时行为不变（只读调用，不改文件）。
5) 输出 gate_check.txt 与 gate_summary.json，含 exit_code、fail_ids、c11_ids、r137_stale_verdict、selfcheck PASS/FAIL 计数。
