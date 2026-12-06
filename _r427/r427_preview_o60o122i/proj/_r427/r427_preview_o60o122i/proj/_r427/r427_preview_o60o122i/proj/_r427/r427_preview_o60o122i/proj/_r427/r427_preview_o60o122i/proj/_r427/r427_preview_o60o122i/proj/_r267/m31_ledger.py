#!/usr/bin/env python3
# R267 台账升版：V632 -> V633（F58 追加 R267 组）+ 指针 + facts_floors 五点重钉 + check_disc C16_FLOORS 313 + gate_runner V633
import hashlib, os, csv, io, re, time, shutil

ROOT = '/home/t628/projects/ra2-campaign-forge'
TIER = ROOT + '/lead/next_re_20261117_r14'
BASE = TIER + '/R17_LEAD_BASELINE'
def sha(b): return hashlib.sha256(b).hexdigest()
def rd(p): return open(p, 'rb').read()

def backup(path, tag):
    b = rd(path)
    dst = os.path.join(BASE, os.path.basename(path) + '.before_r267_%s_%s.bak' % (tag, time.strftime('%Y%m%d_%H%M%S')))
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(b)
    assert rd(dst) == b
    return dst, sha(b), b

# ---------- 1. 读 V632、构造 V633 ----------
V632 = TIER + '/R17_R131_FACTINDEX_V632/FACT_INDEX.tsv'
b632 = rd(V632)
assert sha(b632) == '7c98cc5284155dafc226fea4b95ceefc57e8650188223025d129f5fff4ce6ce1', sha(b632)
rows = list(csv.reader(io.StringIO(b632.decode()), delimiter='\t'))
assert len(rows) == 63 and b632.count(b'\r') == 0
hdr, data = rows[0], rows[1:]
d = {r[0]: r for r in data}
F = d['F58']
print('V632  F58 stmt=%d lim=%d evid=%d items=%d' %
      (len(F[1].encode()), len(F[4].encode()), len(F[3].encode()),
       len([x for x in F[3].split(';') if x.strip()])))

STMT_ADD = (
 '\n⑪ **R267 组（音频子系统七槽分属 5 个生命周期单元）**.: 0x87e720 / 724 / 728 / 72c / 730 / 734 / 738 七槽逐槽定性，'
 'W/R（x87 订正后）= 1/3、2/2、4/14、1/0、2/2、4/1、8/3，前七槽合计 **22W/27R**；八槽表 9W/83R 与 R266 逐槽相等，'
 '加 0x87e75c 后九槽 **11W/84R**。单元 ①启动链 0x406b10（构造 0x87e728 主对象：0x402c70 内 push 0x1e8 分配 + 0x4072d0 构造 + '
 'lea ecx,[ebx+0x68]; call 0x401000 构造子缓冲、返回 0x10 判成功）/ 0x406cdb（写 0x87e724 与 0x87e72c，后者全库 0 读点）/ '
 '0x406d40（四处清 0）；②重入节流 0x406f70 + 0x407020 / 0x407040；③0x87e734 MIX 对象（AUDIO.MIX 0x816274 / AUDIOMD.MIX 0x816280）；'
 '④0x87e738 theme MIX 对象（THEME.MIX 0x81c220 / THEMEMD.MIX 0x81c24c）；⑤tick 计算 0x4069f0..0x406a90。**无一函数写全七槽**。'
 '⑫ **0x406f70 = 双门 + 自清位节流器**: 门 1 mov eax,ds:0x87e75c / test / jne 0x406fed 返回；门 2 mov eax,ds:0x87e728 / test / je 0x406fed 返回；'
 '两门通过才 0x406f87 置 1 并 0x406f91 call 0x4093b0 取 64 位 QPC；与时基 0x87e760 / +0x764 的差「高 32 位非 0 或低 32 位 > 0x21(33)」才执行'
 '五段刷新 0x4041d0 / 0x750ec0 / 0x752760 / 0x7209d0 / 0x7b84d0 并回写时基，0x406fe2 无条件清 0，**失败路径不置位**。'
 '0x4093b0 = 取 0x87e848 存根：0x409360 用 QueryPerformanceFrequency（IAT 0x7e11d8）经 0x7c92d0 归一装 0x4093c0，QPF 失败装 0x4093f0（timeGetTime，IAT 0x7e1530）。'
 '⑬ **0x87e730 = 惰性初始化计数**: 0x407020 读-判零-call 0x40a940-自增；0x407040 读-判零-自减-归零 jmp 0x40a950；调用面 2 / 1 站点'
 '（0x7773d4、0x7778e9 / 0x77742d）**分属三个不同函数、无共同调用者**；串实读 0x849e94 Focus_Loss()、0x849ecc Focus_Restore()、'
 '0x849e70 / 0x849ea4 带 _MouseCaptured = %s、0x81c5e8 / 0x81c5f0 = false / true ⇒ 失焦期间保持音频初始化，**配对是语义配对、非同函数内配对**。'
 '⑭ **两个 0x28 B MIX 对象（构造器 0x5b3c20）**: 0x5b3c20 实测 sub esp,0x1dc；[+4]/[+8]/[+0xc]/[+0x14..+0x24] 清 0、[+0x10..+0x12] 三字节清 0、'
 'mov [esi],0x7edf50 虚表；0x87e734 由 0x406cab / 0x406ccf 构造、0x87e738 由 0x47958b / 0x4795b6 / 0x530c6b / 0x530cd5 构造。'
 '**0x87e738 八写点 → 4 宿主**: 0x406d40、0x4791f0、0x479514（0x479590 / 0x4795bb / 0x4795c2）、0x530c09（0x530c70 / 0x530cda / 0x530ce1）；'
 '0x47951c / 0x479597 / 0x530c77 前一条均为 jmp ⇒ **非入口**。'
 '⑮ **0x87e8a0 = 缓冲接口指针**: 创建侧 0x40a090 先 [esi+0xf4]=0x64，0x403870(&esi+0x170,0,0x21) 写 WAVEFORMAT [+0]/[+4]/[+8]/[+0xc] 并 0x7c8ec0 算字节数'
 ' → [+0x20]/[+0x24]，0x4038a0(0,0x420) 与 0x4038c0(0,0xc60) 再写，mov ds:0x87e870,esi，由 [esi+0x54]×[esi+0x50]×[esi+0x4c] 组双字段结构，'
 'push 0x87e8a0 / push &结构 / push ds:0x87e89c / call [ecx+0xc]；失败写 0（0x40a175），成功读虚槽 +0x38 / +0x10 / +0x30。'
 '释放侧 0x40a210 在 EnterCriticalSection（IAT 0x7e11e8）/ LeaveCriticalSection（0x7e11ec）临界区内 call [+0x48] / call [+0x8] / 写 0。'
 '0x40a940 体 = 非空 call [+0x48]；0x40a950 体 = call [+0x24] 后按 test byte,2 调 [+0x50]、按 test byte,1 调 [+0x30]。'
 '⑯ **0x87e720 = 每帧整数 tick**: (0x87e2b8 − 0x87e4d0) → 0x4cad50（tan 查表）→ ×0x87e448 → ×0.5（0x7e1738 字节 000000000000e03f）→ 0x7c5f00（ftol RC=3）→ 写 0x87e720；'
 '0x87e448 唯一写点 0x40693e = 0x7c8fb0（双参 FPU 幂）+ fadd st(0),st（×2）+ 0x4cac40（位运算浮点 sqrt）+ fstp；常量实读 0x7e1758 = π/180（399d52a246df913f）、'
 '0x7e1730 = 90.0、0x7e1728 = 60.0、0x7e1740 = 1/256；派生 0x406a30 → 0x87e4d8、0x406a60 → 0x87e570、0x406a90 → 0x87e694，四函数直接 call 站点均 0。'
 '⑰ **订正 R266「26 个消费函数」**: 八槽读入口 26 个中 7 个是条件跳转落入的体内标签——0x409730（前一条 jmp 0x409751，宿主 0x4095b0，即 R266 写作「0x4095b0 运行期全表循环」者）、'
 '0x5befbe→0x5befa7、0x5fa4ba→0x5fa4a0、0x5fa52a→0x5fa510、0x5fa5aa→0x5fa590、0x5fa91d→0x5fa620、0x7206e9→0x720590 ⇒ **真实消费函数 25**（含 2 个全表，单/双槽 23）；'
 '9W/83R 与「成对律只 4 函数成立」不受影响。分族（九槽 27 规则入口）：最大族 9（恰 {0x87e758}）、次大 6（{0x87e750,0x87e758}）、全表族 2；'
 '跨槽直接边 4 条全为「读 0x87e758 者调 0x5bf450（读 0x87e750）」：0x6856d3 / 0x685e23 / 0x6865ba / 0x69bb73；「每槽唯一族」不成立（仅 0x87e73c / 0x87e74c / 0x87e75c 三槽单族）。'
)
LIM_ADD = (
 '\n(g) **R267 新增**（音七槽簇）：(1) 槽整体 +0x1000 命中 39 条而非 0——0x87f7xx 是真实浮点数据区，fstp QWORD ds:0x87f720 / 0x87f728 / 0x87f730 / 0x87f748 以 8 B 宽度'
 '自然覆盖 4 B 网格相邻槽位，**该负控不成立、按实测登记**，不当作「无命中」；真正证明无假阳性的是 +2 非对齐集命中 0；(2) 0x7e1708 / 0x7e1710 两个幂常量数值未读，'
 '故 0x87e448 = sqrt(2×pow(c1,c2)) 的数值只报形式；(3) 节流阈值 0x21(33) 的时间单位未定（0x4093b0 直接返回 QPC 计数，除以 frequency 的归一化位置未追）；'
 '(4) 0x87e89c 对象类型与虚槽 +0x08/+0x10/+0x24/+0x30/+0x38/+0x48/+0x50 只实测参数形状，未命名语义；(5) 0x4069f0 / 0x406a30 / 0x406a60 / 0x406a90 四函数直接 call 站点均为 0，到达路径未定位；'
 '(6) 0x406de0（第二处 0x87e728 非零写入）静态不可达：直接 call/jmp 站点 0、.rdata/.data 指针引用 0；(7) 0x7edf50 虚表的槽数与槽语义未取得；'
 '(8) 「五个生命周期单元」是**写点聚类结论**，不是运行期调用顺序证据；(9) 本轮自抓错两条已订正——m6 负控预过滤 0x87e 使 0x87f7xx 漏检、m9 把 fild 判 W（x87 表订正后前七槽 23/26 → 22/27，唯一差异 0x406a30）；'
 '(10) 「26 个消费函数」订正为 25 是**入口规则与体内标签**这一层，不复核 R266 的读者站点集合本身；'
 '(11) 全部数字由主会话 _r267/m1..m26 自写脚本复算，审计 #889（deepseek / audit / 20 轮 / 12.32 分 / OVERTIME 7 分）A6 / A7 判 FALSE、A5 判枚举不全三条均已复算采纳，'
 '不采纳其「卡面 1238277 条指令复现不出」一条（主会话 1392516 与 R265 逐数相等，属审计自身续行口径差异）。'
)
EVID_ADD = ['_r267/EVIDENCE.md', '_r267/m1_scan.py', '_r267/m1_scan.txt', '_r267/m6_master.py', '_r267/m6_master.txt',
            '_r267/m9_master2.py', '_r267/m9_master2.txt', '_r267/m13_verifyB.py', '_r267/m13_verifyB.txt',
            '_r267/m15_final.py', '_r267/m15_final.txt', '_r267/m24_final_audit.txt', '_r267/m20_entrykind.txt',
            '_r267/m22_merge.txt', '_r267/AUDIT_REPORT.md', '_r267/work_A/graph_A.txt', '_r267/work_A/REPORT.md',
            '_r267/work_B/consumers_B.txt', '_r267/work_B/REPORT.md', '_r267/work_B/run.py',
            'lead/next_re_20261117_r14/_cards/_r267/A_startup_graph.md',
            'lead/next_re_20261117_r14/_cards/_r267/B_consumers.md',
            'lead/next_re_20261117_r14/_cards/_r267/C_audit_r267_audio.md']

F[1] = F[1] + STMT_ADD
F[4] = F[4] + LIM_ADD
ev = [x for x in F[3].split(';') if x.strip()]
for p in EVID_ADD:
    if p not in ev:
        ev.append(p)
F[3] = '; '.join(ev)
print('V633  F58 stmt=%d lim=%d evid=%d items=%d' %
      (len(F[1].encode()), len(F[4].encode()), len(F[3].encode()), len(ev)))

out = io.StringIO()
w = csv.writer(out, delimiter='\t', lineterminator='\n', quoting=csv.QUOTE_MINIMAL)
w.writerow(hdr)
for r in data:
    w.writerow(r)
b633 = out.getvalue().encode()
assert b'\r' not in b633
assert len(b633) > len(b632)

V633DIR = TIER + '/R17_R131_FACTINDEX_V633'
if not os.path.isdir(V633DIR):
    os.makedirs(V633DIR)
open(V633DIR + '/FACT_INDEX.tsv', 'wb').write(b633)
b633b = rd(V633DIR + '/FACT_INDEX.tsv')
assert b633b == b633
print('V633 written sha=%s bytes=%d rows=%d' % (sha(b633b), len(b633b), len(b633b.decode().splitlines())))
