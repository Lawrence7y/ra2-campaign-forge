# R243-E1 执行卡：bit3 四孤例对齐 + 1613 异类宿主槽按宿主类聚合

角色：exec（取证员）。只读 gamemd.exe 字节，不做结论，只输出实测表格。禁止改动任何仓库文件（除本卡指定的输出目录）。

## 环境与基座

工作目录 /home/t628/projects/ra2-campaign-forge。
已有 PE 解析基座：_r237_r17/m/m3_layout.py。它的前 80 行在 split("print('COL %d") 之前可被 exec 复用，导出 COLS（接口 COL 表）、rd32、cstr_at、sec_of、VTS、bcds。

复用模板（照抄即用）：

    import sys, collections
    sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
    src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
    g = {'__name__': 'x'}; exec(src, g)
    COLS = g['COLS']; rd32 = g['rd32']; cstr_at = g['cstr_at']; sec_of = g['sec_of']

然后重建类表 P：

    COLofTD = collections.defaultdict(list)
    for p, c in COLS.items(): COLofTD[c['td']].append(p)
    P = {}
    for td, pv in COLofTD.items():
        v0 = [p for p in pv if rd32(p + 4) == 0][0]
        chd = rd32(v0 + 0x10); num = rd32(chd + 8); bca = rd32(chd + 0xc)
        vals = [rd32(bca + 4 * i) for i in range(num)]
        P[td] = dict(num=num, bca=bca, chd=chd, cols=sorted(pv), attr=rd32(chd + 4),
                     name=COLS[v0]['name'], vals=vals,
                     ptd=[rd32(v) if v else None for v in vals],
                     md=[rd32(v + 8) if v else None for v in vals],
                     nc=[rd32(v + 4) if v else None for v in vals])

记录合法性判据（B 块重建用）：

    def rec_ok(v):
        t = rd32(v)
        if not t or sec_of(t) not in ('.rdata', '.data'): return False
        nm = cstr_at(t + 8)
        if not nm or not nm.startswith(b'.?A'): return False
        nc = rd32(v + 4); m = rd32(v + 8); pd = rd32(v + 0xc)
        return nc is not None and nc <= 64 and pd == 0xffffffff and m is not None and m <= 0x40000

预期基线（若你的输出与之不符，先报告差异，不要擅自改判据）：COLS 有 4825360 字节对应的接口数、类数 TD=954、记录池 distinct 记录=1002、CHD attributes 分布 {0:991, 2:7, 9:4}。

## 任务 A：bit3 四孤例与引用类 CHD/COL 对齐

4 条 BCD attributes==9（bit0+bit3）的记录，其 pTD 分别为 0x7fa9d0(INoticeSink)、0x7ff640(?$VectorClass@H@@)、0x8005a0(StageClass)、0x808130(INoticeSource)（地址是记录 VA，pTD 要自己读）。请对每一条：

A1 打印记录 VA、pTD VA、类名（cstr_at(pTD+8)）、numContainedBases(+4)、mdisp(+8)、pdisp(+0xc)、vdisp(+0x10)、attributes(+0x14) 全部 6 个 dword 的十六进制值。
A2 遍历 954 个类，凡其 BCA 槽 pTD 等于该记录 pTD 的，全部列为「引用类」：输出 引用类名 / 该类 CHD attributes(+4) / 该类 COL 的 mdisp 多重集（对每条 COL 读 +4，排序后列出）/ 该 pTD 在该类 BCA 内出现次数。
A3 汇总：这 4 条记录被哪些类引用（去重类数），这些引用类的 CHD attributes 取值分布是什么（例如 全是 0、全含 bit0 等），以及被引用 pTD 是否全部为「numContainedBases==0 的叶子基类」。

## 任务 B：1613 个异类宿主 BCA 槽按宿主类聚合

定义：全库 2615 个 (类, BCA 槽) 中，槽指向的记录其 pTD 不等于本类 pTD 的，称为「异类宿主槽」。基线应为 1613 个。请：

B1 独立复算总数（应为 1002 本类 + 1613 他类 = 2615），若数字不同如实报。
B2 按宿主类（拥有该槽的类）聚合：输出 宿主类名 / 该宿主类异类槽数 / 该宿主类总槽数(num) / 该宿主类本类槽数 / 该类 CHD attributes。
B3 对每个异类槽，判断其记录 pTD 是否是该宿主类的「祖先」：祖先定义 = 该 pTD 出现在宿主类某条 BCA 记录的链上（沿 numContainedBases 或 pdisp/mdisp 结构可达；若你无法从静态字节可靠推导祖先关系，就用可判定的替代判据并在输出中明写所用判据）。给出 祖先 / 非祖先 的计数。
B4 反例清单：输出所有「非祖先」的（宿主类, 异类记录 pTD）对，逐条列名，最多打印前 60 条并给出总数。
B5 按记录 pTD 聚合：哪些 pTD 被最多不同宿主类共享（前 15 名，含计数），这解释了 COMDAT 折叠还是别的。

## 输出纪律

- 脚本写到 /home/t628/projects/ra2-campaign-forge/_r243_r17/e1/e1_probe.py，输出写到 _r243_r17/e1/e1_out.txt 与 e1_stderr.txt。
- 一条命令跑完全部 A+B（python3 e1_probe.py > out 2> stderr），不要拆成多次单点命令。
- 防 OOM 红线：严禁对 .text 全段开 capstone detail；本卡只需 dword 点读与区间扫描，不需要反汇编。命令带 timeout 300。
- 所有数字必须实测打印，禁止预估或沿用本卡给出的基线数字（基线只用于让你自查）。
- 结束时在 e1_out.txt 末尾打印一行 DONE_E1 表示完成。

## 返回格式

用不超过 40 行汇报：A1 四条记录 6-dword 全值、A3 汇总、B1 总数、B2 宿主类数与前 10 行、B3 祖先/非祖先计数、B4 反例总数与前 10 条、B5 前 5 名。并附 e1_out.txt 的 sha256 与行数。
