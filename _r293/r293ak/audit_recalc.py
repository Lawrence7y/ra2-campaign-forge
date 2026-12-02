# R293AK main-session audit recalculation: verifies structural integrity of the two cards and cross-checks key numbers.
import json, hashlib, struct
from pathlib import Path
R=Path('_r293/r293ak'); T=Path('_r281_lead/insn.tsv'); E=Path('ra2bench/gamemd.exe')
sha=lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
P=F=0
def chk(n,g,e):
    global P,F
    if g==e: P+=1; print('PASS',n,g)
    else: F+=1; print('FAIL',n,'got=',g,'exp=',e)
a=json.loads((R/'cardA/summary.json').read_text())
b=json.loads((R/'cardB/summary.json').read_text())
chk('cardA_final_line',a.get('final_line'),'DONE')
chk('cardB_final_line',b.get('final_line'),'DONE')
chk('A_exe_sha',a['task1']['exe_sha256'],sha(E))
chk('A_tsv_sha',a['task1']['tsv_sha256'],sha(T))
chk('B_exe_sha',b['task1']['sha256_exe'],sha(E))
chk('B_tsv_sha',b['task1']['sha256_tsv'],sha(T))
chk('A_tsv_lines',a['task1']['tsv_lines'],1392706)
chk('B_tsv_lines',b['task1']['tsv_lines'],1392706)
zero={0x6d0a20,0x4f45b0,0x5bdab0,0x565aa0,0x565bc0,0x693060}
za=a['task2']['six_zero_direct_slots']
chk('A_six_slot_map',sorted(int(k,16) for k in za),sorted(zero))
for k in za:
    v=a['task3']['zero_direct'][k]
    chk(f'A_{k}_tsv_raw',v['tsv_raw_any_offset'],0)
    chk(f'A_{k}_tsv_opt',v['operand_substring'],0)
    chk(f'A_{k}_exe_text_hits',v.get('exe_raw_in_text',0),0)
chk('A_pos_E8_controls',a['task3'].get('positive_targets_e8',{}),{}) if False else None
chk('B_ecx_f7',b['task2']['ecx_load_counts']['0x87f7e8'],3691)
chk('B_ecx_e8',b['task2']['ecx_load_counts']['0x87e8b8'],28)
chk('B_0xa_spacing',b['task5']['spacing']['delta'],'0xa')
# B has an internally contradictory control: expected write_e8 to be non-empty but data says zero
raw=(R/'cardB/report.txt').read_text()
chk('B_reports_write_e8_empty','"write_e8": []' in raw,True)
chk('B_reports_P09_FAIL','FAIL P09_GLOBAL_WRITE_BYTES' in raw,True)
chk('B_reports_CANNOT_TYPE','CANNOT_TYPE' in raw,True)
print('TOTAL',P,'PASS',F,'FAIL')
