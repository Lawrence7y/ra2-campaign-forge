# -*- coding: utf-8 -*-
"""R209-s17 落盘 6/8：FACT_INDEX 升 V618，新增 F58（TClassFactory 族 + 注册表 + RTTI 命名口径订正）"""
import os,hashlib,time
ROOT='/home/t628/projects/ra2-campaign-forge'
D=ROOT+'/lead/next_re_20261117_r14'
SRC=D+'/R17_R131_FACTINDEX_V617/FACT_INDEX.tsv'
VDIR=D+'/R17_R131_FACTINDEX_V618'; NEW=VDIR+'/FACT_INDEX.tsv'
os.makedirs(VDIR,exist_ok=True)
assert not os.path.exists(NEW), 'V618 exists'
db=open(SRC,'rb').read()
sha_old=hashlib.sha256(db).hexdigest(); n_old=len(db)
ls=db.split(b'\n'); assert ls[-1]==b'' and len(ls)==59, len(ls)
S=('F58\t'
'COM 类工厂注册面（本段全解，字节级）：gamemd.exe 用 77 张 TClassFactory<T> vtable + 78 个 16 B 构造桩 + 单一注册函数 0x6bb9a0 完成自身 COM 类注册。'
'（1）🔴 **RTTI 命名口径订正**：VC6 vtable 的 RTTI COL 指针在 **vt-4**，`dw(vt+0x14)` 读到的是下一张表的 COL，会让整族类名错位一张；证据 dw(0x7f3764)=0x809c68 = .?AV?$TClassFactory@VCStreamClass@@@@。'
'（2）77 张表 vt **0x7f3768..0x7f3e88**、步长恒 **0x18**、每表**恒 5 槽**（{5:77} 零例外）：slot0 QueryInterface（39 条，IID 0x7f7c90 + 0x7f7ca0={00000001-0000-0000-C000-000000000046}）、slot1 AddRef 等价（InterlockedIncrement IAT 0x7e11c8，ret 4）、slot2 Release 等价（InterlockedDecrement 0x7e11cc）、slot3 CreateInstance（E_POINTER 0x80070057 / CLASS_E_NOAGGREGATION 0x80040110 / E_OUTOFMEMORY 0x8007000e，operator new 0x7c8e17）、slot4 LockServer（inc/dec dword[obj+4]，ret 8）；表尾 0x7f3ea0 = .?AVStaticButtonClass@@（COL 0x80b478）非族。'
'（3）构造桩 78 个：形状 8B C1 C7 40 04 00 00 00 00 C7 00 <vt> C3（16 B），77 个覆盖上述表（代码 0x6bee40..0x6c6040 步长恒 **0x180**），第 78 个孤点 0x65d430（vt 0x7f094c = .?AVrc_ptr_base@@）；每桩占 0x180 段前 16 B，后 0x170 B 即该表 5 槽体。'
'（4）注册函数 **0x6bb9a0**：78 段同模板 push 1 / push 1 / push pUnk / push rclsid → call esi(=CoRegisterClassObject, IAT 0x7e15d8, ole32.dll)；call esi 站点 0x6bc445..0x6bd69e 间距恒 **61 B**；mov ecx,0xb0bc88 体内 78/全局 78；call 0x6c6400(add) 体内 78。实参：rclsid **78 个全 .rdata 唯一**、dwClsContext **恒 1**、flags **恒 1**、pUnk 首段静态 0xa8e8c8/后 77 段恒 eax、lpdwRegister 恒栈局部 &ebp-0xa34。'
'（5）**全 .text 对 0x6bb9a0 的 E8 站点 = 0** ⇒ 只能由 CRT 启动或 DllMain 类入口触发。'
'（6）78 个 CLSID 全表见 _r209/m220b.out（首行 0x7e9520 {B45A4A81-86DA-11D1-B706-00A024DDAFD1}，其余 77 行与 77 类一一对应）；每个 rclsid 在 .text 恰 1 个 push 站点、.rdata 恰 1 份常量，**无别名副本**。'
'（7）cmpsd 普查口径量化：F3 A7 裸字节 235 含 5 条 66 F3 A7（repe cmpsw）⇒ 真 dword cmpsd 230；F2 A7 单例落在 call rel32 立即数内不是指令；无 skipdata 的分块解码在块 0x1000/0x4000/0x10000/0x40000 下只解 193/141/120/44（真值 230）⇒ 站点计数必须先声明 skipdata 与块大小。\t'
'[已证]\t'
'lead/next_re_20261117_r14/R14_COMMON.md(§2.254第1-6条);_r209/m220b.py;_r209/m220b.out;_r209/m218.py;_r209/m218.json;_r209/m213.py;_r209/m213.out;_r209/m217.py;_r209/m217.json;_r209/m203.py;_r209/m203.json;_r209/m209.json;_r209/m212.json;_r209/exec_s17/CONCLUSION.md;_r209/audit_s17.txt\t'
'未取得：{0000010C-…} 接口名（本机 docs/RE_COORDINATION.md:1033 只闭了 0x7F7C80 = IID_IPersistStream）；0x6bb9a0 的触发者（E8 站点 0，须 win-main 动态断点）；0x6bd890..0x6bd8a1 线性失步，真实体界需 CFG；0xa8e8c8 静态工厂对象类型；{B48FA168-…} 与 CStreamClass 归属只按类名推断，未做 CreateInstance 路径验证。口径陷阱：按 vt+0x14 命名会整族错位一张；按填充串启发式分组会把 23 个 16 B 构造桩当 QI 宿主（46/225=20.4% 配对错位）；按裸字节 68+imm32 找 IID 会因 imm32 与指令起点错位 1 B 而错判。')
row=S.encode('utf-8')
assert b'\r' not in row and row.count(b'\t')==4, row.count(b'\t')
new=db+row+b'\n'
with open(NEW,'xb') as f: f.write(new)
rb=open(NEW,'rb').read()
sha_new=hashlib.sha256(rb).hexdigest()
print('V617 %d B sha %s'%(n_old,sha_old[:16]))
print('V618 %d B sha %s'%(len(rb),sha_new))
assert rb.startswith(db) and rb.count(b'\r')==0
assert rb.count(b"\n")==59, rb.count(b"\n")
assert rb.split(b'\n')[58].startswith(b'F58')
print('cols',rb.split(b'\n')[58].count(b'\t'))
print('READBACK OK')
open('_v618.meta','w').write('%s %d\n'%(sha_new,len(rb)))
