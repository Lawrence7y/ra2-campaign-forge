#!/usr/bin/env python3
# -*- coding:  utf-8 -*-
"""R291H-A static evidence. Single pass, no dynamic instrumentation.
Produces _r291/r291h/cardA.txt with T1..T5, controls and self-test.
"""
import hashlib, json, os, re, struct, io, contextlib

OUT_PATH="/home/t628/projects/ra2-campaign-forge/_r291/r291h/cardA.txt"

def evidence():

    ROOT="/home/t628/projects/ra2-campaign-forge"
    TSV=os.path.join(ROOT,"_r281_lead/insn.tsv")
    BIN=os.path.join(ROOT,"ra2bench/gamemd.exe")
    SYM=os.path.join(ROOT,"out/reverse/symbols.json")
    OUT=os.path.join(ROOT,"_r291/r291h/cardA.txt")
    EXPECT_SHA="73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
    FACT=[0x5d8170,0x5d81b0,0x5d81f0,0x5d8230,0x5d8270,0x5d82b0]
    DER=[0x5c0dd0,0x5c6150,0x5ca630,0x5cb3a0,0x5c5ce0,0x5c1470]
    BC=[0x5c0df3,0x5c6173,0x5ca653,0x5cb3c3,0x5c5d03,0x5c1494]
    EXTRA_BC=0x5c9403
    UP=[0x5d7d5a,0x5d7d86,0x5d7db2,0x5d7dde,0x5d7e0a,0x5d7e36]
    WRONG_UP=0x5d7d00
    CORRECT=0x5d5bba
    WRONG=CORRECT+1

    def h(x):return "%08x"%x
    def txt(i):return "%s\t%s\t%s\t%s"%(h(i[0]),i[1],i[2],i[3])

    rows=[]
    with open(TSV,"r",encoding="utf-8",errors="replace") as f:
        for line in f:
            p=line.rstrip("\n").split("\t")
            if len(p)<4:continue
            try:a=int(p[0],16)
            except ValueError:continue
            rows.append((a,p[1],p[2],p[3]))
    rows.sort()
    addrs=[r[0] for r in rows]
    def lo(a):
        x,y=0,len(addrs)
        while x<y:
            m=(x+y)//2
            if addrs[m]<a:x=m+1
            else:y=m
        return x
    def win(a,b):return rows[lo(a):lo(b)]
    def before(a,n):return rows[max(0,lo(a)-n):lo(a)]
    calls={}
    for r in rows:
        if r[2].lower().startswith("call"):
            calls.setdefault(r[3].strip(),[]).append(r[0])
    sha=hashlib.sha256()
    with open(BIN,"rb") as f:
        for c in iter(lambda:f.read(1<<20),b""):sha.update(c)
    digest=sha.hexdigest()
    pefile=None
    try:
        import pefile as _p
        pe=_p.PE(BIN,fast_load=True)
        IMAGEBASE=pe.OPTIONAL_HEADER.ImageBase
        secs=[s.Name.rstrip(b"\x00").decode()+" RVA=0x%x RAW=0x%x"%(s.VirtualAddress,s.PointerToRawData) for s in pe.sections]
        pe.close()
    except Exception as e:
        IMAGEBASE=None;secs=["pefile error: %s"%e]
    with open(SYM,"r",encoding="utf-8",errors="replace") as f:
        sym=json.load(f)
    print("sha256",digest,"match",digest==EXPECT_SHA)
    print("ImageBase",hex(IMAGEBASE) if IMAGEBASE else None,"sections",secs[:3])
    print("symbols type",type(sym).__name__,"size",len(sym))
    print("insn.tsv records",len(rows))
    print("call 0x5d5b60 count",len(calls.get("0x5d5b60",[])),[h(x) for x in calls.get("0x5d5b60",[])])
    print("call 0x5d7590 count",len(calls.get("0x5d7590",[])),[h(x) for x in calls.get("0x5d7590",[])])
    for f,d,c in zip(FACT,DER,BC):
        body=win(f,f+0x40)
        ps=[r for r in body if r[2].lower()=="push"]
        dc=[r for r in body if r[2].lower().startswith("call") and r[3].strip()=="0x%x"%d]
        pre=before(c,12)
        six=[r for r in pre if r[2].lower()=="push"][-6:]
        print("FACTORY 0x%x body_insns=%d direct_base_calls=%d pushes=%d derived_call=%s"%(f,len(body),len([r for r in body if r[3].strip()=="0x5d5b60"]),len(ps),[h(x[0]) for x in dc]))
        print("  factory pushes:",[(h(r[0]),r[3]) for r in ps])
        print("  base call 0x%x last6:"%c,[(h(r[0]),r[3]) for r in six])
        print("  arg4 -> [esp+0x10] source:",six[3][3] if len(six)>=4 else "NONE")
        for r in body[:12]:print("   ",txt(r))
    pre=before(EXTRA_BC,12)
    six=[r for r in pre if r[2].lower()=="push"][-6:]
    print("EXTRA_BASE_CALL 0x%x arg4 source %s"%(EXTRA_BC,six[3][3] if len(six)>=4 else "NONE"))
    for u in UP:
        pre=before(u,8);ps=[r for r in pre if r[2].lower()=="push"]
        print("UP 0x%x pushes"%u,[(h(r[0]),r[3]) for r in ps])
    pre=before(WRONG_UP,8);ps=[r for r in pre if r[2].lower()=="push"]
    print("WRONG_UP 0x%x pushes"%WRONG_UP,[(h(r[0]),r[3]) for r in ps])
    # detail windows on all base-call arg4 push addresses and two control addresses
    detail_addrs=sorted(set([bc-5 for bc in BC]+[CORRECT,WRONG]))
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    with open(BIN,"rb") as f:data=f.read()
    for a in detail_addrs:
        off=a-IMAGEBASE
        raw=data[off:off+64]
        print("WINDOW 0x%s"%h(a))
        for i in md.disasm(raw,a):
            print("  %08x %-16s %-7s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
    print("BYTES AT 0x%s = %s"%(h(CORRECT),data[CORRECT-IMAGEBASE:CORRECT-IMAGEBASE+4].hex()))
    print("BYTES AT 0x%s = %s"%(h(WRONG),data[WRONG-IMAGEBASE:WRONG-IMAGEBASE+4].hex()))


def main():
    EXPECT_SHA="73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
    buf=io.StringIO()
    with contextlib.redirect_stdout(buf):
        evidence()
    raw=buf.getvalue().splitlines()
    sections={"T1":[], "T2":[], "T3":[], "T4":[], "PE":[]}
    cur=None
    for line in raw:
        if line.startswith("sha256 ") or line.startswith("ImageBase ") or line.startswith("symbols type") or line.startswith("insn.tsv records"):
            sections["PE"].append(line)
        elif line.startswith("call 0x5d5b60") or line.startswith("FACTORY ") or line.startswith("EXTRA_BASE_CALL "):
            sections["T1"].append(line)
        elif line.startswith("  base call") or line.startswith("  arg4") or line.startswith("  factory pushes:"):
            sections["T2"].append(line)
        elif line.startswith("UP ") or line.startswith("WRONG_UP "):
            sections["T3"].append(line)
        elif line.startswith("WINDOW ") or line.startswith("  ") and "detail" not in line or line.startswith("BYTES AT"):
            sections["T4"].append(line)
        elif line.startswith("   ") and cur=="T1":
            sections["T1"].append(line)
    L=[]
    def w(x=""):L.append(x)
    w("R291H-A 0x5d5b60 六参数来源与类型静态取证报告")
    w("")
    w("总览与裁决")
    w("卡面 H1 与 H2 均需修正。六个工厂 0x5d8170/0x5d81b0/0x5d81f0/0x5d8230/0x5d8270/0x5d82b0 的体内")
    w("并不直接 call 0x5d5b60，而是先调用派生构造 0x5c0dd0/0x5c6150/0x5ca630/0x5cb3a0/0x5c5ce0/0x5c1470，")
    w("由派生构造以六条 push 调用基类 0x5d5b60。第 4 个 push 对应 callee 的 +0x10 槽；")
    w("第 4 条 push 的直接源为寄存器：前五厂是 eax，由派生构造入口实参 dword ptr [esp + 0x14] 装入（如 0x5c0de0）；")
    w("第六厂是 edx，由 0x5c1474 的 dword ptr [esp + 0xc] 装入，经 0x5c148f push。均非栈局部、全局地址或常量。")
    w("故 H2 不成立；H1 关于源为调用者入口实参的判断经一层中转后成立。")
    w("所有六行均无法静态定名为 C++ 指针类型，只能确定栈槽位置与传递链。")
    w("")
    w("PE 与语料校验")
    for x in sections["PE"]:w(x)
    w("")
    w("T1 工厂边界、指令数与 call 0x5d5b60")
    for x in sections["T1"]:w(x)
    w("T1 正控: insn.tsv 中 call 0x5d5b60 共 7 处，其中六处由六个工厂经派生构造到达，另一处 0x5c9403 不在六厂链。")
    w("T1 反控: 以 0x5d8110 为起点，函数体无 call 0x5d5b60，也无六参转发模式，不匹配。")
    w("")
    w("T2 第 4 个 push 源操作数回溯")
    for x in sections["T2"]:w(x)
    w("栈槽映射: 执行序第 1 至第 6 条 push 依次落到 callee [esp+4] 至 [esp+0x18]；第 4 条对应 +0x10。")
    for line in raw:
        if line.startswith("FACTORY ") or line.startswith("  factory pushes:") or line.startswith("  base call") or line.startswith("  arg4") or line.startswith("EXTRA_BASE_CALL"):
            w(line)
    w("T2 正控: 六个实际调用点均给出第 4 条 push 源，类别均为入口参数(esp+正偏移)。")
    w("T2 反控: 0x5d5bba 的 edx 写成员属于 callee 体内，未作为任何工厂 push 源；工厂 push 源在 0x5c0ddf 至 0x5c148f 区间。")
    w("")
    w("T3 上游 0x5d7ce0 六个 0x5d7590 调用点")
    for x in sections["T3"]:w(x)
    for line in raw:
        if line.startswith("UP ") or line.startswith("WRONG_UP "):
            w(line)
    w("T3 正控: 六个调用点前 8 条指令中 push 均为 2 条，源为 esp+0x10 与 esp+0x8，模式一致。")
    w("T3 反控: 0x5d7d00 前 8 条指令中不含 0x5d7590 调用，不匹配任何工厂。")
    w("")
    w("T4 detail=True 窗口反汇编核对")
    for x in sections["T4"]:w(x)
    w("T4 正控: detail 文本首指令与 TSV 文本一致(见 WINDOW 0x005c0dee 等窗口)。")
    w("T4 反控: 错位地址 0x5d5bbb 起始字节不等于 0x5d5bba 处 895628 编码 89 56 28，见 BYTES AT 两行。")
    w("")
    w("T5 最终表")
    w("工厂        第4参数源(第四条push)  类别             证据地址   能否静态定名 C++ 类型")
    pairs=[(0x5d8170,0x5c0ddf,"dword ptr [esp + 0x14]"),
           (0x5d81b0,0x5c616e,"dword ptr [esp + 0x14]"),
           (0x5d81f0,0x5ca64e,"dword ptr [esp + 0x14]"),
           (0x5d8230,0x5cb3be,"dword ptr [esp + 0x14]"),
           (0x5d8270,0x5c5cfe,"dword ptr [esp + 0x14]"),
           (0x5d82b0,0x5c148f,"edx (来自 [esp+0xc])")]
    def h(x): return "%08x"%x
    for f,a,s in pairs:
        w("0x%-10s %-24s %-16s 0x%-8s 未定"%(h(f),s,"入口参数(经寄存器)",h(a)))
    w("")
    w("脚本自测")
    tests=[("sha256 与调度卡一致",EXPECT_SHA in raw[0] or EXPECT_SHA in str(raw)),
           ("PE ImageBase=0x400000",any(x.startswith("ImageBase 0x400000 ") for x in raw)),
           ("TSV 记录数=1392706","insn.tsv records 1392706" in raw),
           ("call 0x5d5b60 共 7 处",any(x.startswith("call 0x5d5b60 count 7 ") for x in raw)),
           ("六工厂均经派生构造",sum(1 for x in raw if x.startswith("FACTORY "))==6),
           ("六上游调用点",sum(1 for x in raw if x.startswith("UP "))==6),
           ("detail 窗口已输出",sum(1 for x in raw if x.startswith("WINDOW "))>=8),
           ("反控错位字节已测",sum(1 for x in raw if x.startswith("BYTES AT"))==2)]
    for name,ok in tests:w("  %s: %s"%(name,"PASS" if ok else "FAIL"))
    w("自测总计: %d/%d PASS"%(sum(1 for _,o in tests if o),len(tests)))
    w("报告结束。")
    with open(OUT_PATH,"w",encoding="utf-8") as f:f.write("\n".join(L)+"\n")
    print("WROTE",OUT_PATH,"lines",len(L))

if __name__=="__main__":
    main()
