R241 审计卡 A1 · deepseek 只读复核（跨家族）

你是只读审计员。不要执行任何写操作，不要修改仓库任何文件（可在 /home/t628/projects/ra2-campaign-forge/_r241_r17/audit/ 下新建复核脚本与输出）。

背景：本轮（R241）主会话对 gamemd.exe 的 MSVC x86 RTTI 记录池（BCD 记录区）给出了 7 条新事实。你的任务是独立复算这些数字，逐条给 CONFIRMED / REFUTED / UNVERIFIABLE。

可复用解析（务必优先复用，别自己重写 PE 解析）
- /home/t628/projects/ra2-campaign-forge/_r237_r17/lib.py（bytes_at/dword/cstr/sec_of/PE 段表）
- 取 COLS/rd32/cstr_at/sec_of：把 /home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py 用
  open(...).read().split("print('COL %d")[0] 截断后 exec 进一个 dict（该文件前半段即定义 COLS 与 P 所需工具）。
- 段表必须用 RawSize 与 PointerToRawData 做 RVA 转换，越界返回 None。
- 禁止对整段 .text 开 capstone detail=True；本卡不需要反汇编。

待复核的 7 条事实（每条都要给出你实测的数字，不要只写 PASS）
A. COL=1214、去重 TD=954、被 BCA 引用的 BCD 记录地址去重=1002。
B. 定义 P[td] = {num, bca, chd, primary(mdisp==0 的 COL)}；定义 B(td) = 以 bca(td)-0x18 结尾、步长 0x18、
   全部满足合法 BCD 判据（pTD 在 .rdata/.data 内、pTD+8 的 C 串以 .?A 开头、ncont<=64、pdisp==0xffffffff、
   mdisp<=0x40000）的极大连续记录串。
   断言 B1：所有 B(td) 构成 1002 条记录池的完美划分（覆盖 1002，重数全为 1）。
   断言 B2：B(td) 大小直方图 == {0:246,1:472,2:212,3:14,4:3,5:3,7:1,8:1,10:1,12:1}。
   断言 B3：B(td) 是 vals(td) 的子集，954/954；且 |B(td)| <= num(td)，954/954。
C. 块内次序：把 B(td) 按地址升序排列，其元素在本类 BCA 槽位中的下标必须严格递减，954/954 成立；
   且这些下标构成一段连续区间；该区间起点（最大下标一侧的终点）为 0 的类有 945 个，非 0 的 9 个
   （请列出这 9 个类名与它们的下标区间）。
D. numContainedBases：dword[slot0+4] == num-1，954/954 成立；
   对每条槽引用，若其 pTD 指向的类本身有 COL，则 dword[slot+4] == 该基类 num-1，1913/1913 成立；
   且不存在 ncont 超过基类 num-1 的引用（0 例）。
E. COMDAT 折叠精确性：1002 条记录取 6 个 dword 内容（+0,+4,+8,+0xc,+0x10,+0x14），两两互不相同（1002 组）；
   同一类的 BCA 内不存在相同 6 dword 出现两次；只有 5 个基类（按 pTD）拥有超过 1 条记录，
   其中 IUnknown 8 条、INoticeSink 3 条、INoticeSource 3 条，其余 2 个请报出名字。
F. mdisp 沿 BCA 非递减的类 949/954；5 个例外全部集中在 ATL CComObject / CNetUtilEventSink / CChatEventSink /
   CDownloadEventSink 家族，mdisp 形态为 0,0,4,4,0,0 一类。请复算并列出这 5 个类名。
G. 否定结论复核：R240 曾用「按 primary COL 地址序做贪心发射、闭式求和」得 1262 != 1002。
   请独立验证「按 primary COL 地址序去重计数之和」的数值（应为 1002，因为这些计数本身就是划分），
   并验证「按 primary COL 地址序、每条新记录必须落在 本类 bca-0x18k 或 primary+0x18 起的连续块内」这一形状
   只对 715/728 个发射类成立（13 个类不成立），从而支持「发射顺序不是 primary COL 地址序」的结论。

输出要求
- 每项打印实测数字与 CONFIRMED/REFUTED/UNVERIFIABLE，最后给一行汇总：CONFIRMED=n REFUTED=n UNVERIFIABLE=n。
- 任何一项取不到就写 UNVERIFIABLE 并给原因，禁止编数。
- 一次运行输出全部 A..G，脚本落 /home/t628/projects/ra2-campaign-forge/_r241_r17/audit/a1_audit.py，输出 tee 到 a1_out.txt。
- 回复里只贴每项的数字摘要与结论，不超过 30 行。
