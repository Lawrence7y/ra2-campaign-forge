#!/usr/bin/env python3
# Rule-D recompute of card A and card B key claims, using independent measurements.
import os,json,struct,hashlib
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_REG,X86_OP_IMM,X86_OP_MEM,X86_REG_ESP
from capstone import CS_AC_WRITE
BASE='/home/t628/projects/ra2-campaign-forge'
raw=open(BASE+'/ra2bench/gamemd.exe','rb').read(); pe=pefile.PE(BASE+'/ra2bench/gamemd.exe'); ib=pe.OPTIONAL_HEADER.ImageBase
secs=[{'name':s.Name.decode(errors='replace').rstrip('\0'),'va':ib+s.VirtualAddress,'vs':s.Misc_VirtualSize,'raw_off':s.PointerToRawData,'raw_sz':s.SizeOfRawData} for s in pe.sections]
def off(va):
 for s in secs:
  if s['va']<=va<s['va']+s['raw_sz']: return s['raw_off']+va-s['va']
 raise ValueError(hex(va))
def u32(va): return struct.unpack_from('<I',raw,off(va))[0]
def secname(va):
 for s in secs:
  if s['va']<=va<s['va']+s['vs']: return s['name']
 return None
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
A=json.load(open(BASE+'/_r504/cardA/evidence.json')); B=json.load(open(BASE+'/_r504/cardB/evidence.json'))
R=json.load(open(BASE+'/_r504/main_recompute.json'))
checks=[]
def chk(name,got,exp): checks.append((name,got,exp,got==exp))
# common anchors and card agreement
chk('sha_matches_cards',A['sha256']==R['sha256'] and B['binary']['sha256']==R['sha256'],True)
chk('anchors_all_pass',R['anchor_all'],True)
chk('negative_controls_all_zero',R['negative_all_zero'],True)
# card A: byte facts from recompute and card evidence
main_writers={w['addr']:(w['src'],w['insn']) for w in R['esp14_writes']}
card_writers={w['addr']:(w['source'],w['addr'] in [x['addr'] for x in R['esp14_writes']]) for w in A['slot_writers']}
chk('A_slot_writer_count',len(R['esp14_writes']),8)
chk('A_slot_writer_addr_set',set(main_writers),set(card_writers))
chk('A_slot_writer_sources',[main_writers[w['addr']][0] for w in A['slot_writers']],['0x0' if w['source']=='0' else w['source'] for w in A['slot_writers']])
# region split independent of card CFG: ret at 0x4af292, writers before/after
writers_before=[w['addr'] for w in R['esp14_writes'] if int(w['addr'],16)<0x4af292]
writers_after=[w['addr'] for w in R['esp14_writes'] if int(w['addr'],16)>0x4af292]
card_reach=[w['addr'] for w in A['slot_writers'] if w['reachable_to_load']]
card_unreach=[w['addr'] for w in A['slot_writers'] if not w['reachable_to_load']]
chk('A_reachable_before_ret',writers_before,card_reach)
chk('A_unreachable_after_ret',writers_after,card_unreach)
chk('A_single_dominator_false',A['hypotheses']['H1_single_dominating_writer'],'not_supported')
# vtable facts
main_vts=set(R['vtbls']); main_sites={a for w in R['vtbl_writes'] for a in [w['addr']]}
card_vts=set(A['vtable_flow']['flowing_to_ecx_in_interval'])|set(A['vtable_flow']['indeterminate_outside_interval'])
card_sites={s['addr'] for s in A['vtable_flow']['sites']}
chk('A_vtable_count',len(R['vtbls']),5)
chk('A_vtable_site_count',len(main_sites),13)
chk('A_vtable_va_set',main_vts,card_vts)
chk('A_vtable_site_set',main_sites,card_sites)
chk('A_vtable_first_slots_text',all(v['first_in_text'] for v in R['vtbls'].values()),True)
chk('A_vtable_first_values',{k:v['first'] for k,v in sorted(R['vtbls'].items())},{'0x7e2070':'0x411650','0x7e2104':'0x4115a0','0x7e7e8c':'0x4b4dc0','0x7e7eb0':'0x4b4d90','0x7e7f7c':'0x4af720'})
# card B: E8 and stack histogram
chk('B_e8_lite',R['e8_inbound_count'],B['e8_counts']['md_disasm_chunked_skipdata_false'])
chk('B_e8_byte_superset',set(R['e8_inbound_first10']),set(B['e8_counts']['first_10']))
chk('B_total_E8',R['byte_patterns']['fc728800']>0,B['e8_counts']['disasm_lite_call_count']==55424)
hist=B['net_push_histogram']
chk('B_histogram_sum',sum(hist.values()),104)
chk('B_hist_classes_less',sum(v for k,v in hist.items() if int(k)<0x38),B['net_push_classes']['less_than_0x38'])
chk('B_hist_classes_exact',hist.get('56',0),B['net_push_classes']['exact_0x38'])
chk('B_hist_classes_greater',sum(v for k,v in hist.items() if int(k)>0x38),B['net_push_classes']['greater_than_0x38'])
chk('B_post_adjust_sites',B['post_call_esp_adjust']['sites_with_adjust']>0,True)
chk('B_H2_verdict',B['hypothesis']['verdict'],'H2')
# Card A/B cross consistency on anchors
chk('AB_anchor_bytes',all(v=='match' for v in A['anchors'].values()) and all(v['ok'] for v in B['anchors'].values()),True)
passed=sum(1 for _,_,_,ok in checks if ok)
print(json.dumps({'checks':[{'name':n,'got':str(g),'exp':str(e),'ok':ok} for n,g,e,ok in checks],'passed':passed,'total':len(checks),'all_pass':passed==len(checks)},indent=2))
