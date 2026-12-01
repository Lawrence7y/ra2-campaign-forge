# 卡 R278-G-AUDIT（跨家族只读审计 / audit，轮次配额 50，不改任何文件）

## 任务
对本轮主会话与两张执行卡的下列 9 条结论做只读复核。每条给 CONFIRMED / REFUTED / UNRESOLVED，并附你自己的实测地址与值。禁止逐条磨，必须一次命令批量取证据。

## 可用工具
- 四列 TSV（无表头：地址 TAB 字节 TAB 助记符 TAB 操作数，1392706 行）：/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
- 字节读取：/home/t628/projects/ra2-campaign-forge/_r279/n_util.py 的 rd / u32 / u8 / sec_of / SECS / _data / txt（txt 内部 capstone，detail=False）
- pefile 可直接用：/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe，ImageBase 0x400000，.text=[0x401000,0x7e038d)，.rdata=[0x7e1000,0x811074)，.data=[0x812000,0xb79be4)
- 注意：capstone 把小于等于 9 的位移打印成十进制（例如 call dword ptr [eax + 8]），把 0x0a 及以上打印成十六进制（call dword ptr [eax + 0xc]）。解析时要同时处理两种写法，否则位移统计会全错。
- 禁止对整段 .text 一次开 detail=True 反汇编（会 OOM）。只对几百字节的小窗口开 detail。

## 待复核结论

P1. AbstractTypeClass 在 .rdata 里恰有 4 个 COL，offset 分别为 0 / 4 / 8 / 12，指向的 vtable 是 0x7e2000(n=27) / 0x7e1fe4(n=6) / 0x7e1fdc(n=1) / 0x7e1fd4(n=1)；COL 地址分别是 0x7fb210 / 0x7fb1a8 / 0x7fb190 / 0x7fb178。n 的口径是「从 T 起连续落在 .text 的 dword 个数」。
P2. AbstractClass 同样恰有 4 个 COL，offset 0 / 4 / 8 / 12，vtable 0x7e1f50(n=24) / 0x7e1f34(n=6) / 0x7e1f2c(n=1) / 0x7e1f24(n=1)，COL 为 0x7fb118 / 0x7fb008 / 0x7faff0 / 0x7fafd8。
P3. 前一条 n=27 与 n=24 的物理上界可证：0x7e206c 处的 dword = 0x7fb260，它正是 BSurface 的 COL（其 pTD 类名为 .?AVBSurface@@，offset 0），而 0x7e2070 = 0x411650 是 BSurface 的 view0 slot0。也就是说 AbstractTypeClass 的 view0 表后面紧接下一个类的 COL 与表，27 是硬边界。请独立核这段字节，并回答：CampaignClass 的 view0 表 0x7e4a28 的 27 槽之后是 0x0，这个 27 是靠「与另外 12 个同构类一致」还是另有物理边界？
P4. 全镜像按同一判据（u32(T-4) 是 COL）统计，形态 (0,27)(4,6)(8,1)(12,1) 的类恰 13 个，形态 (0,24)(4,6)(8,1)(12,1) 的类恰 25 个。请独立复算这两个数，并给出你自己的类名单。
P5. 视图 4（offset 4）在 AbstractTypeClass 与 CampaignClass 上都是同一组 6 个函数 0x4105e0 / 0x4105f0 / 0x410600 / 0x410210 / 0x410220 / 0x410230；后三个在 13 个 (0,27) 类里全同，前三个被 HouseTypeClass 换成了 0x5139e0 / 0x5139f0 / 0x513a00。
P6. 视图 8 与视图 12 在 13 个 (0,27) 类里全同：视图 8 slot0 恒为 0x410580（字节 32 c0 c2 08 00 = xor al,al; ret 8），视图 12 slot0 恒为 0x410590（字节 c2 04 00 = ret 4）。
P7. 三个构造器 0x410170 / 0x4101c0 / 0x6e8000 都先写 [this+8]=0x7e1fbc（.?AVINoticeSink@@ 的表）与 [this+0xc]=0x7e1fb4（.?AVINoticeSource@@ 的表），随后在同一基本块内把 +8 覆盖成 0x7e1f2c、把 +0xc 覆盖成 0x7e1f24。请判断：这三处的 INotice 写是不是死存储（两次写之间没有任何 call、没有任何可能读到 +8/+0xc 的指令）？给出两次写之间是否有 call 的实测结果。
P8. 独立接口表与类视图表并存：.?AVINoticeSink@@ 自己有一张 1 槽表 0x7e1fbc（slot0 = 0x4c9150 即 xor eax,eax; ret），.?AVINoticeSource@@ 自己有一张 1 槽表 0x7e1fb4（slot0 也是 0x4c9150）；而对象 +8 / +0xc 实际挂的是 0x7e1f2c / 0x7e1f24。请核这四张表各自槽数与槽值。
P9. 全文件对虚表的间接调用位移分布（call/jmp dword ptr [reg + disp]）按 disp 分组，数值为：disp 0x00 共 819、0x04 共 659、0x08 共 1714、0x0c 共 1527、0x10 共 1328、0x14 共 274、0x18 共 367、0x1c 共 142、0x20 共 358、0x24 共 205、0x28 共 140、0x2c 共 1114、0x30 共 146、0x34 共 201、0x38 共 125、0x3c 共 119、0x40 共 233、0x44 共 133、0x48 共 931、0x4c 共 123、0x50 共 37、0x54 共 83、0x58 共 80、0x5c 共 166、0x60 共 235、0x64 共 49、0x68 共 51，合计 18937。请复算总数与前五项。

## 输出格式
逐条 P1..P9，每条一行判定 + 1 到 3 行证据（地址 + 值）。末尾写 CONFIRMED=n REFUTED=n UNRESOLVED=n，并单列「你认为主会话最可能错的 3 条」。

## 禁止事项
- 只读：不得修改 lead/ 下任何文件，不得写 _r278e/ _r278f/。需要落盘只写 /tmp。
- 不得运行 gamemd.exe，不做动态取证，不追查 harness / re-tool / server.py / re_guardian.py 源码。
- 卡面与产物中不要使用反引号字符。
