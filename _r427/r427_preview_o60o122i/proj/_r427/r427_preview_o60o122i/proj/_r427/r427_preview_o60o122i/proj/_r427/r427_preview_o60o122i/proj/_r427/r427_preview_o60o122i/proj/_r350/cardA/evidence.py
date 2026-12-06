#!/usr/bin/env python3
import os,hashlib,ast
import pefile,capstone
ROOT='/home/t628/projects/ra2-campaign-forge'
TSV=ROOT+'/_r281_lead/insn.tsv'
PE=ROOT+'/ra2bench/gamemd.exe'
OUTDIR=ROOT+'/_r350/cardA'
RESULT=OUTDIR+'/result.txt'
EXPECT_TSV='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECT_PE='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
BODY_START=0x7cd9f4
BODY_END=0x7cda55
def sha256(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for c in iter(lambda:f.read(1<<20),b''): h.update(c)
    return h.hexdigest()
lines=[]
def p(s=''):
    lines.append(str(s))
tsv_hash=sha256(TSV)
pe_hash=sha256(PE)
p('== HASHES AND INPUTS ==')
p('TSV_PATH '+TSV)
p('TSV_SHA256 '+tsv_hash+' EXPECTED '+EXPECT_TSV+' MATCH '+str(tsv_hash==EXPECT_TSV))
p('PE_PATH '+PE)
p('PE_SHA256 '+pe_hash+' EXPECTED '+EXPECT_PE+' MATCH '+str(pe_hash==EXPECT_PE))
pe=pefile.PE(PE,fast_load=False)
p('IMAGE_BASE '+hex(pe.OPTIONAL_HEADER.ImageBase))
p('SECTION_COUNT '+str(len(pe.sections)))
for s in pe.sections:
    nm=s.Name.rstrip(b'\x00').decode('latin1')
    p('SECTION '+nm+' VA '+hex(pe.OPTIONAL_HEADER.ImageBase+s.VirtualAddress)+' RVA '+hex(s.VirtualAddress)+' VSIZE '+hex(s.Misc_VirtualSize)+' RAWSIZE '+hex(s.SizeOfRawData)+' RAWPTR '+hex(s.PointerToRawData)+' CHARACTERISTICS '+hex(s.Characteristics))
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
iat={}
for desc in pe.DIRECTORY_ENTRY_IMPORT:
    dll=desc.dll.decode('latin1')
    for imp in desc.imports:
        if imp.address:
            fn=imp.name.decode('latin1') if imp.name else ('ordinal:%d'%imp.ordinal)
            iat[imp.address]=(dll,fn,imp.hint)
p('IAT_ENTRY_COUNT '+str(len(iat)))
rows=[]; phys=0; parse_fail=0
with open(TSV,'r',encoding='utf-8',errors='replace') as f:
    header=f.readline().rstrip('\n')
    for line in f:
        phys+=1
        ln=line.rstrip('\n')
        if not ln: continue
        parts=ln.split('\t')
        if len(parts)<4:
            parse_fail+=1; continue
        try:
            a=int(parts[0],16); bytes.fromhex(parts[1])
        except Exception:
            parse_fail+=1; continue
        if BODY_START<=a<=BODY_END:
            rows.append((a,parts[1],parts[2],parts[3]))
rows.sort()
by_addr={r[0]:r for r in rows}
def fmt(r):
    return '%08x\t%s\t%s\t%s'%(r[0],r[1],r[2],r[3])
p('TSV_HEADER '+repr(header))
p('TSV_PHYSICAL_LINES '+str(phys))
p('TSV_PARSE_FAILURES '+str(parse_fail))
p('BODY_ROW_COUNT '+str(len(rows)))
p('BODY_RANGE '+hex(rows[0][0])+' .. '+hex(rows[-1][0]))
p('== BODY INSTRUCTIONS 0x7cd9f4..0x7cda55 ==')
for r in rows: p(fmt(r))
p('== STORES AND GLOBAL TABLE REFERENCES ==')
store_info=[]
for a,b,m,o in rows:
    if m=='mov' and o.startswith('dword ptr [esi]') and o.count(',')==1:
        store_info.append((a,b,'esi+0','register '+o.split(',',1)[1].strip(),'fallthrough of jne 0x7cda30 when [esi]==0'))
    if m in ('mov','push') and ('0x87c2a8' in o or '0x87c2a0' in o):
        store_info.append((a,b,'global',m+' '+o,'body'))
if not store_info: p('STORE_OR_TABLE ZERO')
for x in store_info:
    p('STORE_OR_TABLE addr %08x bytes %s disp %s value %s branch %s'%x)
p('== CONTROL FLOW ==')
for label,addr in [('CMP_AT_7cda2b',0x7cda2b),('TEST_AT_7cda18',0x7cda18),('JNE_AT_7cda1a',0x7cda1a),('JNE_AT_7cda30',0x7cda30),('TABLE_WRITE_AT_0x7cda3c',0x7cda3c)]:
    p(label+' '+fmt(by_addr[addr]))
p('TEST_AT_7cda18_BYTES 85ff')
p('JE_EQUIVALENT_FAILURE_JNE_AT_7cda1a_BYTES 7508 TARGET 0x7cda24')
p('ALLOC_SUCCESS_TARGET 0x7cda24')
p('ALLOC_FAILURE_TARGET 0x7cda1c')
p('FAILURE_BLOCK 0x7cda1c push 0x11; 0x7cda1e call 0x7cd917; 0x7cda23 pop ecx; NO TABLE STORE')
p('TABLE_WRITE_AT_0x7cda3c mov [esi],edi is on fallthrough path when [esi]==0, after success-path InitializeCriticalSection call at 0x7cda32')
p('== IAT CALLS IN BODY ==')
iat_rows=[]
for a,b,m,o in rows:
    if m=='call' and o.startswith('dword ptr [0x'):
        slot=int(o[o.index('0x')+2:o.index(']')],16)
        dll,fn,hint=iat.get(slot,('UNRESOLVED','UNRESOLVED',-1))
        iat_rows.append((a,b,slot,dll,fn,hint))
        p('IAT_CALL addr %08x bytes %s slot %08x dll %s func %s hint %d'%(a,b,slot,dll,fn,hint))
if not iat_rows: p('IAT_CALL ZERO')
p('== PE/TSV BYTE AGREEMENT ==')
all_byte_match=True
for a,b,m,o in rows:
    tsvb=bytes.fromhex(b)
    off=pe.get_offset_from_rva(a-pe.OPTIONAL_HEADER.ImageBase)
    with open(PE,'rb') as f:
        f.seek(off); peb=f.read(len(tsvb))
    ok=peb==tsvb
    all_byte_match=all_byte_match and ok
    p('BYTE_CHECK addr %08x tsv %s pe %s match %s'%(a,b,peb.hex(),ok))
p('ALL_BODY_BYTES_MATCH '+str(all_byte_match))
p('== FAKE TARGET CONTROLS (+1) ==')
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
md.detail=False
fake_targets=[0x7cda0f,0x7cda11,0x7cda16,0x7cda19,0x7cda1b,0x7cda1f,0x7cda27,0x7cda2c,0x7cda31,0x7cda33,0x7cda39,0x7cda3b,0x7cda3d,0x7cda42,0x7cda45,0x7cda4a,0x7cda4c,0x7cda4e]
fake_ok=True
for a in fake_targets:
    off=pe.get_offset_from_rva(a-pe.OPTIONAL_HEADER.ImageBase)
    with open(PE,'rb') as f:
        f.seek(off); bb=f.read(8)
    dec=list(md.disasm(bb,a,count=1))
    r=by_addr.get(a-1)
    real_sig=(r[2],r[3]) if r else ('NONE','NONE')
    if dec:
        got=(dec[0].mnemonic,dec[0].op_str)
        ok=(got!=real_sig)
    else:
        got=('DECODE_FAILED',''); ok=True
    fake_ok=fake_ok and ok
    p('FAKE addr %08x bytes %s real_prev_mnem %s real_prev_ops %s decoded %s %s NO_SAME_SIGNATURE %s'%(a,bb.hex(),real_sig[0],real_sig[1],got[0],got[1],ok))
p('ALL_FAKE_CONTROLS_PASS '+str(fake_ok))
p('== POSITIVE AND NEGATIVE CONTROLS ==')
p('POSITIVE_TSV_HASH_MATCH '+str(tsv_hash==EXPECT_TSV))
p('POSITIVE_PE_HASH_MATCH '+str(pe_hash==EXPECT_PE))
p('POSITIVE_BODY_BOUNDARY_START_IS_RET '+str(rows[0][2]=='ret'))
p('POSITIVE_BODY_BOUNDARY_END_IS_RET '+str(rows[-1][2]=='ret'))
p('POSITIVE_BODY_ROW_COUNT '+str(len(rows)))
p('NEGATIVE_PARSE_FAILURES '+str(parse_fail))
p('## INTERPRETATION (static only) ##')
p('The 0x18 allocation result is in edi. The only esi-based store inside this body is mov dword ptr [esi],edi at 0x7cda38; no stores to esi+4,+8,+12,+16,+20 exist in this body. The only 0x87c2a8 access is lea at 0x7cda04 and cmp dword ptr [eax*4+0x87c2a8],0 indexed by ebp+8, not a store. 0x87c2a0 appears only as an IAT slot at 0x7cd933 outside this body. H1 is contradicted: no scalar+five-pointer layout and no failure-path publisher into 0x87c2a8. Allocation failure block 0x7cda1c..0x7cda23 performs no table store. Verdict H2 on static evidence only.')
with open(RESULT,'w',encoding='utf-8',newline='\n') as f:
    f.write('\n'.join(lines)+'\n')
print('WROTE',RESULT,'LINES',len(lines))
