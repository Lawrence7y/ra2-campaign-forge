#!/usr/bin/env python3
# R473 main-session rule-D recompute. All numbers re-derived from raw bytes / gate text.
import os,hashlib,struct,re,subprocess
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_OP_MEM,CS_AC_WRITE
from capstone.x86 import X86_OP_MEM, X86_REG_EAX
EXE="/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
D="/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14"
data=open(EXE,"rb").read(); sha=hashlib.sha256(data).hexdigest()
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
R=[]; ok=0; bad=0
def chk(name,got,exp):
    global ok,bad
    good=(got==exp); ok+=good; bad+=(not good)
    R.append("%-4s %-46s got=%s exp=%s"%("PASS" if good else "FAIL",name,got,exp))
chk("exe_len",len(data),4825360)
chk("exe_sha256",sha,"73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476")
for label,pat,exp in [
 ("VF_anchor_ff1590127e00","ff1590127e00",1),("VA_anchor_ff1594127e00","ff1594127e00",2),
 ("HeapFree_pos_ff157c127e00","ff157c127e00",4),
 ("neg_plus1_VF","ff1591127e00",0),("neg_plus2_VF","ff1592127e00",0),
 ("neg_plus1_VA","ff1595127e00",0),("neg_plus2_VA","ff1596127e00",0),
 ("neg_last01_VF","ff1590127e01",0),("neg_last01_VA","ff1594127e01",0),
 ("deadbeef","deadbeef",0)]:
    chk(label,data.count(bytes.fromhex(pat)),exp)
# exact anchor VAs from raw offsets (VA = 0x400000+off for .text)
for label,pat,exp in [("VF_VAs","ff1590127e00",[hex(0x7d02e2)]),
                      ("VA_VAs","ff1594127e00",[hex(0x7cfe92),hex(0x7cff1e)])]:
    got=[hex(0x400000+m.start()) for m in re.finditer(re.escape(bytes.fromhex(pat)),data)]
    chk(label,got,exp)
# per-site detail: decode 0x80 before each site, report EAX first write / push args / prologue presence
def site(va):
    off=va-0x400000; start=off-0x80
    insns=list(md.disasm(data[start:off+0x80],0x400000+start))
    args=[]
    for ins in insns:
        if ins.insn_name()=="push": args.append((hex(ins.address),ins.op_str))
        if ins.address==va: site_i=insns.index(ins)
    # after call window
    aft=list(md.disasm(data[off+5:off+5+0x80],0x400000+off+5))
    eax_w=[(hex(i.address),i.mnemonic,i.op_str) for i in aft
           if any(op.type==1 and op.reg==X86_REG_EAX and (op.access&CS_AC_WRITE) for op in i.operands)] if False else []
    pro=any(b"\x55\x8b\xec"==data[off-0x80+k:off-0x80+k+3] for k in range(0x7e))
    return args, pro, len(aft)
for va in (0x7cfe92,0x7cff1e,0x7d02e2):
    args,pro,na=site(va)
    R.append("INFO site 0x%X args_before=%s prologue_0x80=%s insns_after=%d"%(va,args,pro,na))
# gate recheck
g=subprocess.run(["python3","check_disc.py"],cwd=D,capture_output=True,text=True,timeout=180)
t=g.stdout+g.stderr
chk("gate_rc",g.returncode,0)
chk("gate_FAIL_lines",len([l for l in t.splitlines() if re.search(r"^\s*FAIL\b",l)]),0)
chk("C7_shape_census",bool(re.search(r"shape census bytes==0, exists=0,.*none=0",t)),True)
chk("C11_claims_none_19",bool(re.search(r"claims-none=19",t)),True)
chk("C11_frozen_12",bool(re.search(r"frozen==12",t)),True)
chk("C16d_ok",bool(re.search(r"C16d floor-table pin: c2b88e0e5db0f219 \(OK\)",t)),True)
chk("C20_ok",bool(re.search(r"C20 three-way ledger path: ok",t)),True)
R.append("TOTAL %d/%d PASS"%(ok,ok+bad))
out="\n".join(R)+"\n"
open(os.path.join("/home/t628/projects/ra2-campaign-forge/_r473","main_recompute.txt"),"w").write(out)
print(out)
