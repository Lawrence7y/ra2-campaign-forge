# R293AB 静态本体取证证据

轮次：R293 压缩接力第 AB 段
工作目录：/home/t628/projects/ra2-campaign-forge
目标问题一：insn.tsv 在 0x58xxxx dim 网格簇是否存在大面积解码失步、是否影响 0x89c2dc 引用计数。
区分观察：chunked Capstone 地面真值与 TSV 同区间逐地址比对；若引用计数一致则失步不污染 dim 网格结论。
目标问题二：0x42ac00 的两个直接调用者如何给参数对象 [esp+0xc] 传参、[obj+8]/[obj+0xc] 是否有静态写入来源。
区分观察：E8 rel32 回算目标、调用点前 push/lea 链、函数体内与两调用者内 +8/+0xc 写指令计数。

## 一、权威数据

- gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- ImageBase 0x400000，.text 线性映射（VA - fileoff = 0x400000，python3-pefile 复核）
- 门禁现态：check_disc.py exit 1，唯一 FAIL C16b，unpinned ids 391..398（文本称 11 节），C11b claims-none 12 个 id 为 3 4 11 12 13 14 15 17 22 26 27 28

## 二、A 卡：0x580000..0x590000 分块地面真值扫描（任务 1240）

- 分块大小 4096 字节，disasm_lite 流式迭代；仅伪指令地址单独 detail=True；无整段 detail 展开、无后台孤儿。
- 地面真指令数：卡 A 首报 22427、终报 22417，主会话两种复算口径分别为 17016（整块 disasm_lite 遇无效字节提前停）与 22418（逐字节跳过无效边界的手动对齐扫描）。差异来自分块边界与无效字节处理，不作为业务结论；本轮不固化单一指令总数。TSV 同区间行数 22420、点开头伪指令 3 条（0x580ffd、0x580ffe、0x58bda4）为一致实测。
- TSV 独有地址 22、地面真独有 29，均集中在页边界 0x...000/0x...fff 与 0x58bda4 附近，属窗口起点对齐差与伪指令失步，不是大面积失步。
- 三个伪指令地址的单点精解：0x580ffd 真实 movsx edx,word ptr [esp+eax*4+0x90]（字节 0fbf948490000000）；0x580ffe 真实 mov edi,0x908494（bf94849000，后接 0000）；0x58bda4 单地址无完整指令（TSV 把 8c 记伪指令，R293X 已证前一 ret 为 0x58bda3）。
- 0x89c2dc 引用：地面真 66 条（mov 30 / imul 36），TSV 操作数口径 66 条，差集 0，ref_gt_only=0、ref_tsv_only=0。此前 R293AA 发现的 0x5a0fff 失步在区间之外，本区 dim 网格引用计数不受污染。
- 正控：0x5a0fff 地面真单条 0faf05dcc28900 imul eax,[0x89c2dc]，TSV 该地址为点开头伪指令 0f → PASS。
- 负控：0x89c2dd 裸字节与操作数零命中 → PASS。
- 自测：A 卡 10 PASS / 0 FAIL。

## 三、B 卡：0x42ac00 两个直接调用者（任务 1241）

- 0x5671a5 字节 e8563aecff，rel32 -1295786，回算 0x42ac00；0x6851a7 字节 e8545adaff，rel32 -2467244，回算 0x42ac00；Capstone 与 TSV 一致，无订正。
- 调用者 1 入口 0x567110（前一 ret 0x56710b），调用前 0x56719f push ecx，0x567196 lea ecx,[esi+0xec]，ecx 又被 0x5671a0 赋 0x87e8b8（this 常量），0x56718d push eax 另一个栈参数；参数对象源链卡面判为静态未决（有栈槽写入但未证 call/全局/lea 到 [esp+0xc] 对象）。同调用点前 0x567154..0x56718e 另有两次 0x7c8e17 分配，0x56718b shl eax,1 得 0x50×dim² 尺寸，承接 R293Z 网格分配链。
- 调用者 2 入口 0x685120（前一 ret 0x685116），调用前 0x685197 push 0x87f8d4，局部源链含全局 0xb054c8 与 0xa8b230；卡面归类为来自全局指针，但 push 与 [esp+0xc] 对象之间的完整静态桥未闭合，字段名与运行期值仍不可静态判定。
- 被调函数区间 0x42ac00..0x42acea 共 72 条 TSV 指令，两 ret 为 0x42acea/0x42aed5；函数体内 +8/+0xc 对象写 0，两调用者函数区间内写 0；全 TSV 非栈写计数 disp8=4721、dispc=2719，仅作为上界，不可归并到具体字段类型。
- 正控：0x42ac52 8b44240c mov eax,[esp+0xc] → PASS；负控：0x42ac75 字节 57 push edi 非 call → PASS。
- B 卡自测 9 PASS/2 FAIL（段1/段2 Capstone 与 TSV 地址字节全一致判据）；主会话复算判定为窗口边界与 TSV 失步导致的假失败：四个窗口公共重叠地址字节不符 0，TSV-only 为 0x567001/0x567007/0x685206 等失步点，callee 窗口 83/83 完全一致。

## 四、主会话独立复算（lead_recalc.py）

14 PASS / 0 FAIL：exe/tsv sha、四窗口公共地址字节零不符、callee 83/83、两 call 的 E8 rel32 回算、0x42ac75 push 负控、0x580ffd movsx、0x5a0fff imul 正控、0x58xxxx TSV 引用 66、伪指令 3。脚本 _r293/r293ab/lead_recalc.py，输出 lead_recalc.txt。

## 五、正反控与防 OOM

- 正控均已列于第三、四节；负控 0x89c2dd、0x42ac75 均零误报。
- 防 OOM：仅对 0x580000..0x590000 用 disasm_lite 分块（4096 字节），对 0x567000/0x684e00/0x685200/0x42ac00 小区间（各不超过 1KB）开 detail=True，单点伪指令单独 16 字节精解；无整段 .text detail 展开，无后台孤儿进程。

## 六、子代理交付与轮次

- 卡 A（任务 1240，hy4flash-free，申请 80 轮）：_r293/r293ab/cardA/report.txt 与 summary.json，11 PASS/0 FAIL（终稿）；指令总数 22427→22417 曾变动，主会话复算发现口径差异，业务结论只采信 ref_gt=ref_tsv=66 与伪指令定位。
- 卡 B（任务 1241，hy4flash-free，申请 80 轮）：_r293/r293ab/cardB/report.txt 与 summary.json，终稿 13 PASS/0 FAIL；早稿 2 项边界自测失败已由卡自身与主会话共同订正。
- 审计卡（任务 1242，deepseek，申请 50 轮）：至收口 _r293/r293ab/audit/ 无产物，wait 被停止，按取消处理，不采信审计结论；主会话独立复算 14 PASS/0 FAIL 为本轮唯一复核口径。

## 七、未取得项

- 参数对象 C++ 类型与 [obj+8]/[obj+0xc] 字段名：静态不可判，须 win-main 运行期。
- 调用者 1 参数对象到 [esp+0xc] 的完整源链、调用者 2 push 0x87f8d4 与对象字段的对应关系：静态桥未闭合。
- dim 运行期值、四个 4×dim² 数组内容、网格槽运行期值：须 win-main。
- 门禁 C16b 重钉（391..398）、F23/F35/F24/F29 台账裁定：次优先，禁止预估回填。
