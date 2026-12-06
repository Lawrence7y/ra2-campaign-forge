import subprocess,sys,re
tot=0; fails=0; outs=[]
for f in ('m22_suite.py','m55_suite2.py','m56_chain2.py','m46_adjudicate.py'):
    p=subprocess.run([sys.executable,'_r226/'+f],capture_output=True,text=True,timeout=900)
    m=re.search(r'SUMMARY PASS=(\d+) FAIL=(\d+)',p.stdout)
    if not m: print("  NO SUMMARY in",f); fails+=1; continue
    a,b=int(m.group(1)),int(m.group(2)); tot+=a; fails+=b
    print("  %-20s PASS=%d FAIL=%d"%(f,a,b)); outs.append((f,a,b))
print("\nTOTAL ASSERTIONS=%d  FAIL=%d"%(tot,fails))
print("[SUCCESS] all suites green" if fails==0 else "[FAILS]")
