# R243-A1 审计卡（只读复核）：R243 静态本体证据链

角色：audit（只读复核员）。不写任何仓库文件，只复算并给 PASS/REFUTED。禁止元审计（不得看 harness / server.py / re_guardian.py / re-tool 源码）。

工作目录 /home/t628/projects/ra2-campaign-forge。基座：_r237_r17/m/m3_layout.py（前 80 行可 exec 复用，导出 COLS/rd32/cstr_at/sec_of）。

复算模板：

    import sys, collections
    sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
    src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
    g = {'__name__': 'x'}; exec(src, g)
    COLS = g['COLS']; rd32 = g['rd32']; cstr_at = g['cstr_at']; sec_of = g['sec_of']
    COLofTD = collections.defaultdict(list)
    for p, c in COLS.items(): COLofTD[c['td']].append(p)
    P = {}
    for td, pv in COLofTD.items():
        v0 = [p for p in pv if rd32(p + 4) == 0][0]
        chd = rd32(v0 + 0x10); num = rd32(chd + 8); bca = rd32(chd + 0xc)
        vals = [rd32(bca + 4 * i) for i in range(num)]
        P[td] = dict(num=num, bca=bca, chd=chd, attr=rd32(chd + 4), name=COLS[v0]['name'],
                     vals=vals, ptd=[rd32(v) if v else None for v in vals])

主会话脚本在 _r243_r17/m/m1..m8 及其 _out.txt，请独立复算，不要只读输出文件就判 PASS。

## 待复核断言（逐条给 PASS / REFUTED + 实测数字）

A. T1 槽级划分订正：954 个类各有恰好 1 个自槽（record.pTD == class.TD，且都在 slot0），故 self 槽=954、foreign 槽=1661、总和 2615；记录池 distinct=1002。判定：R242 板面行「2615 槽=1002 本类+1613 他类」是否确为把记录池大小 1002 误当自槽数（正确为 954/1661）？
B. T2 COMDAT：6-dword 元组（+0x00..+0x14）在 1002 记录上是否 1002 全不同、0 碰撞？5-dword（丢 +0x14）是否恰 999 且恰 3 组 2 条碰撞？碰撞 6 条记录的 attributes 是否恰为 {0,2,9}？
C. T3 bit3：4 条 attributes&8 记录是否全部 ncont==0？是否全部 foreign-only（其宿主类无一个 class.TD == record.pTD）？反方向反例数是否 44（48 foreign-only 中 44 无 bit3）？
D. T4：foreign 槽去重 pTD 是否 318 个？BCA 的 pTD 集合对「基类的基类」是否传递闭合（对每个 P in base[X] 且 P 也是类，base[P]-base[X]-{P} 应为空），实测 959 对 0 违例？
E. T5 审计存疑点：子代理 E1 曾声称「1661 异类槽全部是祖先、0 非祖先」。主会话说该判据循环（foreign 槽自身就把 pTD 放进宿主 ptd 集合）。请独立判断：E1 的「祖先」判据是否循环？若循环，请给出一个不循环的可判定替代判据并报告结果（例如：foreign 槽的 pTD 在宿主 BCA 中是否出现在 >=2 个不同槽位，实测应约 192/1661）。

## 输出纪律

- 只读，不改任何仓库文件；如需脚本写到 /tmp/r243audit_a1.py，输出到 /tmp/r243audit_a1.txt。
- 一条命令跑完 A..E，命令带 timeout 300。禁止对 .text 全段开 capstone detail（本卡只需 dword 点读）。
- 返回不超过 30 行：A..E 各一行 PASS/REFUTED + 关键数字，末尾附你脚本的 sha256。

## 返回格式

逐条 A/B/C/D/E 给 PASS 或 REFUTED 与实测数字；明确指出你发现的任何与主会话结论不符之处。
