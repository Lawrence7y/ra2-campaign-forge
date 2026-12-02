# 卡 R278-B-MULTIVTBL（执行 / exec，阅读配额 80 轮，只读分析 + 只写 _r278/ 目录）

## 本轮开局问题（必须先回答）
CampaignClass 构造器 0x410800 在 [this+0]、[this+4]、[this+8]、[this+0xc] 连写四个"vtable 地址"
（0x7e2000 / 0x7e1fe4 / 0x7e1fdc / 0x7e1fd4），而实测这四个地址前面的 COL 结构 RTTICompleteObjectLocator
分别是 offset = 0 / 4 / 8 / 12，pTypeDescriptor 全指向同一个 .?AVAbstractTypeClass@@，pClassDescriptor 全指向 0x7fb200。
候选解释有两种，必须用独立证据区分：
  解释 H1：CampaignClass 真是"四个多态子对象"，四组 vptr 分列 +0/+4/+8/+0xc，每 4 字节一个子对象；因此 AbstractTypeClass
            在本镜像里被用作 4 字节粒度的多态基类。
  解释 H2：这四条只是同一张多视图虚表族的 4 个入口（编译器为虚基类生成的 4 个 COL 视图），实际运行时只有 [this] 被当 vptr 用，
            +4/+8/+0xc 三个 dword 从未被任何 call [reg+K] 消费。
区分观察：0x7edfb4 那张 TabClass 表那种"零基槽 10"式的真实调用点是否存在；以及 0x410260 / 0x4105e0 / 0x410580 / 0x410590
这四个 slot0 函数体是不是 adjustor thunk（体内有 add ecx,imm 后 jmp 别处）。

## 一次性取证纪律（极重要）
不许一条命令只查一个事实。写一个 python3 脚本一次性输出全部证据，脚本落 _r278/cardB.py，输出落 _r278/cardB.txt。
脚本自带至少 3 项正控与 3 项反控。

## 可用资源
- 四列 TSV：/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv（无表头，1392706 行）
- 字节/PE：/home/t628/projects/ra2-campaign-forge/_r279/n_util.py 的 rd / u32 / u8 / sec_of / _data / dis / in_text
  rd 越 raw 返回 None（BSS 尾部不可读），要如实标注。
- COL 布局：signature(4) offset(4) cdOffset(4) pTypeDescriptor(4) pClassDescriptor(4)；类名从 TD+8 起 C 字符串。
- ClassHierarchyDescriptor 布局：signature(4) attributes(4) numBaseClasses(4) pBaseClassArray(4)。
- BaseClassDescriptor 布局：pTypeDescriptor(4) numContainedBases(4) PMD{mdisp(4),pdisp(4),vdisp(4)} attributes(4)，共 0x1c 字节。
- 禁止整段 .text 开 detail=True（OOM）。

## 必做项
B1. 四个 COL 的完整字段实测（地址、signature、offset、cdOffset、pTD、类名、pCHD、pCHD 的 numBaseClasses、pBaseClassArray）。
B2. 对 0x7fb200 的 9 个 BaseClassDescriptor 逐一展开：pTD + 类名 + numContainedBases + mdisp/pdisp/vdisp + attributes。
    判断 mdisp 里有没有 0/4/8/0xc 这四个值，以及同名的 .?AVAbstractTypeClass@@ 在基类数组里出现几次、几次的 mdisp 各是多少。
B3. 对照测：CampaignClass 主虚表 0x7e4a28 的 COL 与它的 pCHD 基类数组，按同样口径展开；比较 0x7e4a28 那一族的偏移是否也出现 0/4/8/0xc。
    同样对 0x7e4a0c / 0x7e4a04 / 0x7e49fc 三个表做 RTTI 实测（这三个是 0x46ceb5 之后写进 CampaignClass 的）。
B4. 四个 slot0 函数体 0x410260 / 0x4105e0 / 0x410580 / 0x410590 逐条反汇编（每个函数体到 ret 为止，用 detail=True 只对这些小段开），
    并回答：有没有一个是 adjustor thunk（体内 add ecx,imm 后 jmp）？它们各自的语义是什么？
    另外给出 0x7e2000 族每张表的前 9 个槽值（9 = numBaseClasses 口径），标出哪些槽落 .text、哪些槽落 .rdata。
B5. 消费面：在 TSV 里找 call dword ptr [reg + 4] / [reg + 8] / [reg + 0xc] 形式的间接调用，判定是否存在"以 +4/+8/+0xc 当 vptr 调用"的站点。
    只报"首字段非 0 的偏移 4/8/0xc 上的虚调用站点数"，并与 call dword ptr [reg] 的站点数对比。给出计数与 5 个样本地址。
    注意：offset 4/8/0xc 的虚调用在 C++ 多继承里合法，所以不能只数总数，要给出样本并说明这些 reg 的静态来源是否可归到 CampaignClass。
B6. 若 B2/B3 的基类数组里出现同 TD 同 mdisp 的重复项或出现 4 个同 TD 不同 mdisp 的项，请明确指出这支持 H1 还是 H2，
    并给出决定性字节。若证据不足以区分，如实写 UNDETERMINED 并列出还缺什么证据。

## 输出格式
- 先给"开局问题答案"三行以内（H1 / H2 / UNDETERMINED 三选一，给决定性地址）。
- 再给 B1..B6 六节证据。
- 最后一行写 SELFTEST PASS=n FAIL=n 与 POSCTL=n NEGCTL=n。

## 禁止事项
- 只读 lead/ 与 ra2bench/，只写 _r278/ 下文件。不得修改任何既有文件。
- 不运行 gamemd.exe，不做动态取证，不追查 harness / re-tool / server.py 源码。
- 卡面与产物里不要使用反引号字符。
