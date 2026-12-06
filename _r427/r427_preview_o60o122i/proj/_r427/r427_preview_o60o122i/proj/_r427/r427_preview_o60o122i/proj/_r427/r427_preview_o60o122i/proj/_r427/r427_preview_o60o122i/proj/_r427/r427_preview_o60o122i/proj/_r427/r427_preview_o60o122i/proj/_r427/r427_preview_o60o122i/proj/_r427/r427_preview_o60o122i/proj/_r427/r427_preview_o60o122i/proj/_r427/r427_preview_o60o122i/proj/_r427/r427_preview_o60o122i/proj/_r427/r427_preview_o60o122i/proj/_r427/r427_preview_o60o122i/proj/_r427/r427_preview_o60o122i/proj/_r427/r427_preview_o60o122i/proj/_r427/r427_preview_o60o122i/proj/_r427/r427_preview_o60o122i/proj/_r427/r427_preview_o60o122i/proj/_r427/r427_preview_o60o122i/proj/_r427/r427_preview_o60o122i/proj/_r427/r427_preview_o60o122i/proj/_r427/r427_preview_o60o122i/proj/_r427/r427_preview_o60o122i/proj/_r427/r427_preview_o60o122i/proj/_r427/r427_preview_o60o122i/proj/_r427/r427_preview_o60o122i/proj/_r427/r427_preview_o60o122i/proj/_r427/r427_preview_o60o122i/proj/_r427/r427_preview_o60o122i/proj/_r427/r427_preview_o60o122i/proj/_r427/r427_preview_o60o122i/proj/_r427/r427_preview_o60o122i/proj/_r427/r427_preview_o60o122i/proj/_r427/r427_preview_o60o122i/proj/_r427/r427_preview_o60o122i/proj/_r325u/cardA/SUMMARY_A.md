R325U CARD A SUMMARY

verdict=H1
verdict_basis=at least one zero-taken path contains cmp/test with register or memory operand before a conditional jump
total_paths=7
total_jcc_in_paths=12
total_flag_setting_in_paths=19
paths_with_concrete_predicate=1 indexes=1
paths_structurally_forced=2 indexes=3,7
all_hops_match=True
distinct_jcc_addresses=6
distinct_flag_addresses=10

PER PATH COUNTS
path=1 src=0x7c9232 ret=0x7c9258 hops=17 expected=17 jcc=4 flag=6 leaves_chain=2 bypass_in_chain=2 structurally_forced=False concrete_predicate=True
path=2 src=0x7c9244 ret=0x7c9258 hops=11 expected=11 jcc=2 flag=3 leaves_chain=1 bypass_in_chain=1 structurally_forced=False concrete_predicate=False
path=3 src=0x7c924b ret=0x7c9258 hops=8 expected=8 jcc=1 flag=2 leaves_chain=0 bypass_in_chain=1 structurally_forced=True concrete_predicate=False
path=4 src=0x7c92b7 ret=0x7c92cd hops=11 expected=11 jcc=2 flag=4 leaves_chain=1 bypass_in_chain=1 structurally_forced=False concrete_predicate=False
path=5 src=0x7c92b9 ret=0x7c92cd hops=10 expected=10 jcc=2 flag=3 leaves_chain=1 bypass_in_chain=1 structurally_forced=False concrete_predicate=False
path=6 src=0x7c92c1 ret=0x7c92cd hops=6 expected=6 jcc=1 flag=1 leaves_chain=1 bypass_in_chain=0 structurally_forced=False concrete_predicate=False
path=7 src=0x7c92c6 ret=0x7c92cd hops=4 expected=4 jcc=0 flag=0 leaves_chain=0 bypass_in_chain=0 structurally_forced=True concrete_predicate=False

PE ANCHORS
va=0x7c9232 offset=0x3c9232 bytes16=880747490f848a000000f7c703000000
va=0x7c9234 offset=0x3c9234 bytes16=47490f848a000000f7c70300000075ee
va=0x7c9235 offset=0x3c9235 bytes16=490f848a000000f7c70300000075ee8b
va=0x7c9236 offset=0x3c9236 bytes16=0f848a000000f7c70300000075ee8bd9
va=0x7c923c offset=0x3c923c bytes16=f7c70300000075ee8bd9c1e902756c88
va=0x7c9242 offset=0x3c9242 bytes16=75ee8bd9c1e902756c8807474b75fa5b
va=0x7c9244 offset=0x3c9244 bytes16=8bd9c1e902756c8807474b75fa5b5e8b
va=0x7c9246 offset=0x3c9246 bytes16=c1e902756c8807474b75fa5b5e8b4424
va=0x7c9249 offset=0x3c9249 bytes16=756c8807474b75fa5b5e8b4424085fc3
va=0x7c924b offset=0x3c924b bytes16=8807474b75fa5b5e8b4424085fc38917
va=0x7c924d offset=0x3c924d bytes16=474b75fa5b5e8b4424085fc3891783c7
va=0x7c924e offset=0x3c924e bytes16=4b75fa5b5e8b4424085fc3891783c704
va=0x7c924f offset=0x3c924f bytes16=75fa5b5e8b4424085fc3891783c70449
va=0x7c92b7 offset=0x3c92b7 bytes16=33c0890783c7044975f883e30375858b
va=0x7c92b9 offset=0x3c92b9 bytes16=890783c7044975f883e30375858b4424
va=0x7c92bb offset=0x3c92bb bytes16=83c7044975f883e30375858b4424105b
va=0x7c92be offset=0x3c92be bytes16=4975f883e30375858b4424105b5e5fc3
va=0x7c92bf offset=0x3c92bf bytes16=75f883e30375858b4424105b5e5fc3cc
va=0x7c92c1 offset=0x3c92c1 bytes16=83e30375858b4424105b5e5fc3cccc57
va=0x7c92c4 offset=0x3c92c4 bytes16=75858b4424105b5e5fc3cccc57565333
va=0x7c92c6 offset=0x3c92c6 bytes16=8b4424105b5e5fc3cccc57565333ff8b
anchor_ok_count=21 of 21

CONTROLS
ret addr=0x7c9229 mnemonic=ret bytes=c3 ok=True
ret addr=0x7c9258 mnemonic=ret bytes=c3 ok=True
ret addr=0x7c92cd mnemonic=ret bytes=c3 ok=True
fake_source=0x7c91d1 in_sources=False
seven_starts_decode=True
pe_anchor_reads_ok=True

HASHES AND COUNTS
pe_sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
tsv_sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
corpus_row_count=1392706
result_cr_count=0
result_backtick_count=0
hop_definition=hops equal consecutive decoded instruction rows minus one
requested_turn_budget=80
actual_turn_count_executor=4 interactive turns including final response

scope_limit=static window only; no runtime claim, no game-object identity, no reachability claim outside window
