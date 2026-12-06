# R323N Card A Summary

Task: R323N CARD A - byte and call-site profile of six one-body-only MapSeedClass direct callees

Verdict: H1

Distinct full signatures: 6 of 6; distinct row_count=6 outbound_set=3 first_disp=5 arg_setup=5

Targets:
- 0x526420 rows=21 end=0x526463 outbound=0x526470,0x7ba420 first_disp=0x18 arg_setup=present vfunc=no
- 0x528e00 rows=80 end=0x528ec4 outbound=0x528660,0x7c8b3d,0x7c8e17,0x7ca405,0x7d468c first_disp=0x1c arg_setup=present vfunc=no
- 0x734e60 rows=14 end=0x734e80 outbound=- first_disp=- arg_setup=none vfunc=no
- 0x7c91d0 rows=42 end=0x7c9229 outbound=- first_disp=0xc arg_setup=none vfunc=no
- 0x7ca422 rows=31 end=0x7ca45e outbound=- first_disp=0xc arg_setup=present vfunc=no
- 0x7ca489 rows=17 end=0x7ca4ad outbound=- first_disp=0x8 arg_setup=none vfunc=no

Controls: 5/5 PASS
Corpus hashes asserted: TSV=True PE=True SYM=True

Evidence: /home/t628/projects/ra2-campaign-forge/_r323n/cardA/result.txt

Static evidence only; no runtime values, dynamic dispatch, object identity beyond RTTI names, or field semantics claimed.
