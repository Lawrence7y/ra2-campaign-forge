import sys; sys.path.insert(0,"_r286")
import lib, collections, struct
P_=F_=0; R=[]
def ck(n,c,d=""):
    global P_,F_
    (P_:=P_+1) if c else (F_:=F_+1)
    R.append(("PASS " if c else "FAIL ")+n+" "+str(d))
ib=lib.ins if hasattr(lib,"ins") else None
def one(va):
    l=lib.dis(va,1)
    # dis(va,size) slices size bytes only -> need 16
    return l
def ins(va):
    l=lib.dis(va,16)
    return l[0] if l else None
print("=== 槽 8 执行链复算 (R286) ===")
# 表结构：8 字节记录，二分查找按 +0 键，取 +4 对象
for va,want in [(0x55f72b,"8"),(0x55f731,"cmp"),(0x55f751,"je/hit")]:
    i=ins(va); print("  %08x %s %s"%(va,i[2] if i else "?",i[3] if i else "?"))
i=ins(0x55f72b); ck("T1 二分查找步长 8 字节", i and "eax*8" in i[3], i)
i=ins(0x55f731); ck("T2 按记录 +0 与键比较", i and i[2]=="cmp" and "esi, ebx" in i[3], i)
# 缓存路径
i=ins(0x55dfc1); ck("C1 0x87f690 缓存记录指针", i and "0x87f690" in i[3], i)
i=ins(0x55dfc7); ck("C2 记录+4 即命令对象", i and "edx + 4" in i[3], i)
i=ins(0x55dfd1); ck("C3 esi = [记录+4]", i and i[3]=="esi, dword ptr [eax]", i)
# 槽 6 -> 槽 8 -> 槽 7 三段
i=ins(0x55e006); ck("S1 槽6 门禁 call [edx+0x18]", i and i[3]=="dword ptr [edx + 0x18]", i)
i=ins(0x55e00b); ck("S2 al==0 跳过错槽8", i and i[2]=="je" and i[3]=="0x55e018", i)
i=ins(0x55e015); ck("S3 槽8 执行 call [edx+0x20]", i and i[3]=="dword ptr [edx + 0x20]", i)
i=ins(0x55e020); ck("S4 槽7 后续 call [edx+0x1c]", i and i[3]=="dword ptr [edx + 0x1c]", i)
# 实参：push [ebp] 后 ecx=esi
for va,w in [(0x55e00d,"eax, dword ptr [ebp]"),(0x55e010,"edx, dword ptr [esi]"),(0x55e012,"eax"),(0x55e013,"ecx, esi")]:
    i=ins(va); ck("A@%08x"%va, i and i[3]==w, i)
# 按名执行链另一处槽8
i=ins(0x533f6d); ck("N1 按名先取槽1键串", i and i[3]=="dword ptr [edx + 4]", i)
i=ins(0x533fbc); ck("N2 命中后调槽8", i and i[3]=="dword ptr [edx + 0x20]", i)
i=ins(0x533fb5); ck("N3 槽8 实参 push 0", i and i[2]=="push" and i[3]=="0", i)
# 调用者：4 处 E8 直调（字节级核对）
tgt=0x55dee0; IB=lib.IB; TPR=0x1000; TVA=0x401000
gt=[]
for k in range(TPR,0x1000+4063232-5):
    if lib.DATA[k]==0xE8:
        rel=struct.unpack("<i",lib.DATA[k+1:k+5])[0]
        va=TVA+(k-TPR)
        if va+5+rel==tgt: gt.append(va)
ck("E1 0x55dee0 恰有 4 个直调", len(gt)==4, ["%08x"%x for x in gt])
ck("E2 调用者集合正确", sorted(gt)==[0x55d8b4,0x55e25c,0x6485c0,0x649833], ["%08x"%x for x in gt])
for line in R: print(line)
print("SUMMARY PASS=%d FAIL=%d"%(P_,F_))
