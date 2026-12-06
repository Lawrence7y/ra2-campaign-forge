S354 R354 Card A Summary - classify 0x7ca090 callers and argument forms
========================================================================

Verdict: H2 (mixed families)

The 188 corpus E8 callers of 0x7ca090 do not share one dispatch pattern. Static bytes show three distinct argument forms (register derived 183, immediate 4, stack derived 1), 28 distinct post-call test/branch shapes, and 129 distinct ret-bounded enclosing function regions. All controls pass, so the distinguishing observation is reliable. No runtime claim is made; no branch is claimed taken.

## Provenance and controls

TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e match=True
PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 match=True
TSV physical lines 1392706 expected 1392706 match=True, parse failures 0, field failures 0
Image base 00400000 expected 00400000 match=True; sections 5: .text, .rdata, .data, .rsrc, .detour
PE/TSV bytes agree at 188/188 call sites; fake call-site controls 188/188 pass; fake target 0x7ca091 has 0 matching call rows (PASS); fake IAT controls 2/2 pass.

## Caller table (exact address, bytes, mnemonic, operands, argument form, enclosing region)

addr	bytes	mnemonic	operands	argument_form	region_start	region_end
0042de3e	e84dc23900	call	0x7ca090	register derived	0042dda6	0042df1a
0042df02	e889c13900	call	0x7ca090	register derived	0042dda6	0042df1a
0042e006	e885c03900	call	0x7ca090	register derived	0042df8f	0042e082
00432175	e8167f3900	call	0x7ca090	register derived	00432078	00432295
004323b9	e8d27c3900	call	0x7ca090	register derived	00432295	004324aa
004380f0	e89b1f3900	call	0x7ca090	register derived	00438094	004381b1
0043819f	e8ec1e3900	call	0x7ca090	register derived	00438094	004381b1
00438269	e8221e3900	call	0x7ca090	register derived	0043823e	004382e8
004382cd	e8be1d3900	call	0x7ca090	register derived	0043823e	004382e8
00473b55	e836653500	call	0x7ca090	register derived	00473b0d	00473b75
004a27bc	e8cf783200	call	0x7ca090	register derived	004a276e	004a2810
004a2bf0	e89b743200	call	0x7ca090	register derived	004a2bb3	004a2cc5
004a2d61	e82a733200	call	0x7ca090	register derived	004a2d25	004a2dfb
004a2ddc	e8af723200	call	0x7ca090	register derived	004a2d25	004a2dfb
004a3ad9	e8b2653200	call	0x7ca090	register derived	004a3a48	004a3b21
004a4798	e8f3583200	call	0x7ca090	immediate	004a4772	004a4825
004b6e60	e82b323100	call	0x7ca090	register derived	004b6c2b	004b9690
004b6f4f	e83c313100	call	0x7ca090	register derived	004b6c2b	004b9690
004fe1f0	e89bbe2c00	call	0x7ca090	register derived	004fdd00	004fe3d5
004fe377	e814bd2c00	call	0x7ca090	register derived	004fdd00	004fe3d5
004fe919	e872b72c00	call	0x7ca090	register derived	004fe6e0	004fe952
00505073	e818502c00	call	0x7ca090	register derived	00504aec	0050517b
00505b05	e886452c00	call	0x7ca090	register derived	00505486	00505f72
00505d6d	e81e432c00	call	0x7ca090	register derived	00505486	00505f72
0050aaab	e8e0f52b00	call	0x7ca090	register derived	0050a746	0050af06
0050ad8e	e8fdf22b00	call	0x7ca090	register derived	0050a746	0050af06
0050c51c	e86fdb2b00	call	0x7ca090	register derived	0050c332	0050c8a8
0050c5c6	e8c5da2b00	call	0x7ca090	register derived	0050c332	0050c8a8
0050c6ac	e8dfd92b00	call	0x7ca090	register derived	0050c332	0050c8a8
0050c755	e836d92b00	call	0x7ca090	register derived	0050c332	0050c8a8
0050ebd7	e8b4b42b00	call	0x7ca090	register derived	0050eba2	0050ec0e
0051ae12	e879f22a00	call	0x7ca090	register derived	0051aa37	0051b1de
0052bbee	e89de42900	call	0x7ca090	immediate	0052bb94	0052c409
0052bc60	e82be42900	call	0x7ca090	immediate	0052bb94	0052c409
0052bd08	e883e32900	call	0x7ca090	immediate	0052bb94	0052c409
0052be7b	e810e22900	call	0x7ca090	register derived	0052bb94	0052c409
0052bf34	e857e12900	call	0x7ca090	register derived	0052bb94	0052c409
0052bfe8	e8a3e02900	call	0x7ca090	register derived	0052bb94	0052c409
0052c09c	e8efdf2900	call	0x7ca090	register derived	0052bb94	0052c409
0052c150	e83bdf2900	call	0x7ca090	register derived	0052bb94	0052c409
0052ce88	e803d22900	call	0x7ca090	register derived	0052cd68	0052d032
0052cfbe	e8cdd02900	call	0x7ca090	register derived	0052cd68	0052d032
005520fe	e88d7f2700	call	0x7ca090	register derived	00552094	005521ba
00552123	e8687f2700	call	0x7ca090	register derived	00552094	005521ba
00552156	e8357f2700	call	0x7ca090	register derived	00552094	005521ba
005521da	e8b17e2700	call	0x7ca090	register derived	005521ba	005522b5
005522a2	e8e97d2700	call	0x7ca090	register derived	005521ba	005522b5
005524fa	e8917b2700	call	0x7ca090	register derived	00552484	005525de
005525ba	e8d17a2700	call	0x7ca090	register derived	00552484	005525de
00558513	e8781b2700	call	0x7ca090	register derived	005584e6	0055851f
0055c3ae	e8dddc2600	call	0x7ca090	register derived	0055c344	0055c47a
0055c3d3	e8b8dc2600	call	0x7ca090	register derived	0055c344	0055c47a
0055c406	e885dc2600	call	0x7ca090	register derived	0055c344	0055c47a
0055c49e	e8eddb2600	call	0x7ca090	register derived	0055c47a	0055c5c9
0055c5b6	e8d5da2600	call	0x7ca090	register derived	0055c47a	0055c5c9
0055c832	e859d82600	call	0x7ca090	register derived	0055c7b4	0055c961
0055c937	e854d72600	call	0x7ca090	register derived	0055c7b4	0055c961
005b3d5b	e830632100	call	0x7ca090	register derived	005b3c1d	005b3e88
005d1cf7	e894831f00	call	0x7ca090	register derived	005d1c7f	005d1d71
005d4bdc	e8af541f00	call	0x7ca090	register derived	005d4b2c	005d4bea
005d7b3c	e84f251f00	call	0x7ca090	register derived	005d7588	005d7cc8
005d7bff	e88c241f00	call	0x7ca090	register derived	005d7588	005d7cc8
005f1cdb	e8b0831d00	call	0x7ca090	register derived	005f1cb0	005f1cf9
005f1d0d	e87e831d00	call	0x7ca090	register derived	005f1cf9	005f1d2e
005f1d46	e845831d00	call	0x7ca090	register derived	005f1d2e	005f1d65
005f1d95	e8f6821d00	call	0x7ca090	register derived	005f1d65	005f1db4
005f1dcc	e8bf821d00	call	0x7ca090	register derived	005f1db4	005f1deb
005f1e2a	e861821d00	call	0x7ca090	register derived	005f1deb	005f1e49
005f1e74	e817821d00	call	0x7ca090	register derived	005f1e49	005f1e95
005f468c	e8ff591d00	call	0x7ca090	register derived	005f45ae	005f46ba
006114ad	e8de8b1b00	call	0x7ca090	register derived	0061117e	006128ed
006115b0	e8db8a1b00	call	0x7ca090	register derived	0061117e	006128ed
00611731	e85a891b00	call	0x7ca090	register derived	0061117e	006128ed
00619c53	e838041b00	call	0x7ca090	register derived	0061922d	0061a0ce
00619d20	e86b031b00	call	0x7ca090	register derived	0061922d	0061a0ce
00619e32	e859021b00	call	0x7ca090	register derived	0061922d	0061a0ce
0061adf4	e897f21a00	call	0x7ca090	register derived	0061ab66	0061ae6b
0061b0a0	e8ebef1a00	call	0x7ca090	register derived	0061b054	0061b0d1
0061b6e4	e8a7e91a00	call	0x7ca090	register derived	0061b32f	0061bbd9
0061b7de	e8ade81a00	call	0x7ca090	register derived	0061b32f	0061bbd9
0061b9d3	e8b8e61a00	call	0x7ca090	register derived	0061b32f	0061bbd9
006225a4	e8e77a1a00	call	0x7ca090	register derived	00622460	006225ce
00622783	e808791a00	call	0x7ca090	register derived	00622762	006227d7
00625713	e878491a00	call	0x7ca090	register derived	006255e7	00625771
006327a3	e8e8781900	call	0x7ca090	register derived	00632738	00632860
00632804	e887781900	call	0x7ca090	register derived	00632738	00632860
006328f0	e89b771900	call	0x7ca090	register derived	0063286c	006329b0
00632957	e834771900	call	0x7ca090	register derived	0063286c	006329b0
00632e97	e8f4711900	call	0x7ca090	register derived	00632db8	00632f0a
00633297	e8f46d1900	call	0x7ca090	register derived	006331e7	006332de
006556b1	e8da491700	call	0x7ca090	register derived	0065555d	00655738
0065c3f1	e89adc1600	call	0x7ca090	register derived	0065c394	0065c412
0065c504	e887db1600	call	0x7ca090	register derived	0065c4a3	0065c531
0066182d	e85e881600	call	0x7ca090	register derived	00661765	00661848
00661915	e876871600	call	0x7ca090	register derived	00661848	00661950
00661a25	e866861600	call	0x7ca090	register derived	00661950	00661a58
00661b25	e866851600	call	0x7ca090	register derived	00661a58	00661b60
00661beb	e8a0841600	call	0x7ca090	register derived	00661b60	00661c06
006aa9c6	e8c5f61100	call	0x7ca090	register derived	006aa5af	006aaca3
006c6cb0	e8db331000	call	0x7ca090	register derived	006c6b76	006c6cf5
006c6d45	e846331000	call	0x7ca090	register derived	006c6cf5	006c6ddb
006c6e6e	e81d321000	call	0x7ca090	register derived	006c6ddb	006c6f4e
006c8747	e844191000	call	0x7ca090	register derived	006c6f9c	006c87c2
00741f86	e805810800	call	0x7ca090	register derived	00741a7d	00742d24
0074236d	e81e7d0800	call	0x7ca090	register derived	00741a7d	00742d24
00774ed5	e8b6510500	call	0x7ca090	register derived	00774cc1	00774f38
00776068	e823400500	call	0x7ca090	register derived	00775ecf	007760ac
0077f0ea	e8a1af0400	call	0x7ca090	register derived	0077efca	0077f11e
0077f4b8	e8d3ab0400	call	0x7ca090	register derived	0077f348	0077f4f3
0077f6a6	e8e5a90400	call	0x7ca090	register derived	0077f540	0077f6e3
0077f89e	e8eda70400	call	0x7ca090	register derived	0077f734	0077f8dc
0077fd6b	e820a30400	call	0x7ca090	register derived	0077f8fb	00780102
00781f18	e873810400	call	0x7ca090	register derived	00781e68	00781fae
00782174	e8177f0400	call	0x7ca090	register derived	00781ff1	0078231c
007822dc	e8af7d0400	call	0x7ca090	register derived	00781ff1	0078231c
00782b57	e834750400	call	0x7ca090	register derived	0078231c	00782ba2
0078349c	e8ef6b0400	call	0x7ca090	register derived	007832c8	00783512
007839f7	e894660400	call	0x7ca090	register derived	00783945	00783a8d
00785bd1	e8ba440400	call	0x7ca090	register derived	00785abd	00785e74
00785c90	e8fb430400	call	0x7ca090	register derived	00785abd	00785e74
0078b7a9	e8e2e80300	call	0x7ca090	register derived	0078b5f9	0078b7e4
0078ca82	e809d60300	call	0x7ca090	register derived	0078c9bb	0078cab9
0078cb9c	e8efd40300	call	0x7ca090	register derived	0078cad9	0078cc15
0078cd2c	e85fd30300	call	0x7ca090	register derived	0078cc45	0078ce6e
0078ce0f	e87cd20300	call	0x7ca090	register derived	0078cc45	0078ce6e
00797fd0	e8bb200300	call	0x7ca090	register derived	00797c11	00798113
00798058	e833200300	call	0x7ca090	register derived	00797c11	00798113
007980e0	e8ab1f0300	call	0x7ca090	register derived	00797c11	00798113
0079c442	e849dc0200	call	0x7ca090	register derived	0079c394	0079c51b
0079c6c5	e8c6d90200	call	0x7ca090	register derived	0079c648	0079c8c4
0079c74c	e83fd90200	call	0x7ca090	register derived	0079c648	0079c8c4
0079c7d3	e8b8d80200	call	0x7ca090	register derived	0079c648	0079c8c4
0079c98f	e8fcd60200	call	0x7ca090	register derived	0079c8c4	0079cb98
0079ca16	e875d60200	call	0x7ca090	register derived	0079c8c4	0079cb98
0079ca9d	e8eed50200	call	0x7ca090	register derived	0079c8c4	0079cb98
0079cc5c	e82fd40200	call	0x7ca090	register derived	0079cc0d	0079ce62
0079cf9c	e8efd00200	call	0x7ca090	register derived	0079cee0	0079d100
0079d078	e813d00200	call	0x7ca090	register derived	0079cee0	0079d100
0079d1b1	e8dace0200	call	0x7ca090	register derived	0079d100	0079d2e6
0079d484	e807cc0200	call	0x7ca090	register derived	0079d2e6	0079d4da
0079e1d1	e8babe0200	call	0x7ca090	register derived	0079e0a1	0079e40e
0079e258	e833be0200	call	0x7ca090	register derived	0079e0a1	0079e40e
0079e2df	e8acbd0200	call	0x7ca090	register derived	0079e0a1	0079e40e
007a0620	e86b9a0200	call	0x7ca090	register derived	007a042d	007a0680
007a12d2	e8b98d0200	call	0x7ca090	register derived	007a1055	007a132f
007a1401	e88a8c0200	call	0x7ca090	register derived	007a132f	007a16a1
007a2c46	e845740200	call	0x7ca090	register derived	007a2b63	007a2e6c
007a2ccd	e8be730200	call	0x7ca090	register derived	007a2b63	007a2e6c
007a2d54	e837730200	call	0x7ca090	register derived	007a2b63	007a2e6c
007a3972	e819670200	call	0x7ca090	register derived	007a32b1	007a3b25
007a4386	e8055d0200	call	0x7ca090	register derived	007a4239	007a4c06
007a44c2	e8c95b0200	call	0x7ca090	register derived	007a4239	007a4c06
007a5061	e82a500200	call	0x7ca090	register derived	007a4eb6	007a5219
007a5a43	e848460200	call	0x7ca090	register derived	007a5882	007a5df1
007a5b22	e869450200	call	0x7ca090	register derived	007a5882	007a5df1
007a650a	e8813b0200	call	0x7ca090	register derived	007a6357	007a70d5
007a6901	e88a370200	call	0x7ca090	register derived	007a6357	007a70d5
007a69db	e8b0360200	call	0x7ca090	register derived	007a6357	007a70d5
007a6acd	e8be350200	call	0x7ca090	register derived	007a6357	007a70d5
007aa174	e817ff0100	call	0x7ca090	register derived	007a996a	007aa25a
007aabeb	e8a0f40100	call	0x7ca090	register derived	007aa86a	007aafa6
007aad08	e883f30100	call	0x7ca090	register derived	007aa86a	007aafa6
007ab51b	e870eb0100	call	0x7ca090	register derived	007ab433	007ab65a
007ac305	e886dd0100	call	0x7ca090	register derived	007ac216	007ac49a
007acb53	e838d50100	call	0x7ca090	register derived	007ac9f6	007acb83
007acdb0	e8dbd20100	call	0x7ca090	register derived	007acd6c	007ace2c
007ad8f2	e899c70100	call	0x7ca090	register derived	007ad780	007ad924
007adc33	e858c40100	call	0x7ca090	register derived	007adafd	007adc57
007ae703	e888b90100	call	0x7ca090	register derived	007ae5ca	007ae729
007aee0f	e87cb20100	call	0x7ca090	register derived	007aedde	007aee8b
007b0ac3	e8c8950100	call	0x7ca090	register derived	007b096c	007b0afc
007b513b	e8504f0100	call	0x7ca090	register derived	007b5101	007b51a4
007b55ff	e88c4a0100	call	0x7ca090	register derived	007b552d	007b562f
007b5617	e8744a0100	call	0x7ca090	register derived	007b552d	007b562f
007b6e6a	e821320100	call	0x7ca090	register derived	007b6e30	007b6eba
007b72c5	e8c62d0100	call	0x7ca090	register derived	007b721b	007b72ed
007b72d5	e8b62d0100	call	0x7ca090	register derived	007b721b	007b72ed
007ba400	e88bfc0000	call	0x7ca090	register derived	007ba3bb	007ba415
007ba510	e87bfb0000	call	0x7ca090	register derived	007ba4c8	007ba525
007bc78f	e8fcd80000	call	0x7ca090	register derived	007bc76e	007bc797
007bc7df	e8acd80000	call	0x7ca090	register derived	007bc7be	007bc7e7
007bc832	e859d80000	call	0x7ca090	register derived	007bc811	007bc83a
007bc882	e809d80000	call	0x7ca090	register derived	007bc861	007bc88a
007cef43	e848b1ffff	call	0x7ca090	register derived	007cef28	007cef4d
007cfad6	e8b5a5ffff	call	0x7ca090	register derived	007cf7e7	007cfb12
007d0379	e8129dffff	call	0x7ca090	register derived	007d02bd	007d038e
007d7db3	e8d822ffff	call	0x7ca090	register derived	007d7d48	007d7dbf
007da295	e8f6fdfeff	call	0x7ca090	stack derived	007da23d	007da2b5

Caller count 188. Non-E8 or indirect references mentioning 7ca090: 0.

## Argument and region classification

argument_form_count	immediate	4
argument_form_count	register derived	183
argument_form_count	stack derived	1
argument_form_count	other	0
Immediate call sites: 004a4798, 0052bbee, 0052bc60, 0052bd08.
Stack-derived call sites: 007da295.
Register-derived: the remaining 183 call sites (last preceding push is a register or register-based address).
Distinct ret-bounded enclosing regions: 129. Distribution by callers per region: 90 regions with 1, 26 with 2, 10 with 3, 2 with 4, 1 with 8 (region 0052bb94-0052c409).
Distinct post-call test/branch shapes: 28. Examples: one test plus jne (0042de3e), no test and no branch (0042df02), one test plus je (00438269), two tests plus je,je (004a4798), no test plus jns (004b6e60), one test plus jbe (007cfad6).

## Window evidence

For every call site the result file emits a 16-row pre-window, a 12-row post-window, all push operands in the pre-window, all test/cmp and branch rows in the post-window, and the enclosing region inferred from the nearest preceding and following ret rows. Full per-call windows are in result.txt section 3.

## Reference anchor

Anchor function 0x7cf7e8 is present; its call to 0x7ca090 is at 0x7cfad6 (e8b5a5ffff). Ten-row windows both sides are emitted in result.txt section 6 (21 rows total). Enclosing region for that call: 007cf7e7-007cfb12. Its last preceding push is register eax (register derived); the 12-row post window has one cmp (eax vs dword ptr [0xb78b90]) and branch jbe at 0x7cfaed. This anchor alone is not uniform across the corpus.

## IAT resolution

Two IAT call rows appear inside emitted windows, both resolved via PE imports:
0x7e127c	KERNEL32.dll	HeapFree	hint 415
0x7e131c	KERNEL32.dll	GetStringTypeA	hint 339
IAT resolved 2, unresolved 0. Fake IAT addresses 0x7e127d and 0x7e131d have no import match.

## Fake controls

For each of the 188 real call sites, a control at address+1 has no E8-to-0x7ca090 row (188/188 pass). Fake target 0x7ca091 has zero matching call rows (PASS). IAT fake controls pass 2/2.

## Files and turn count

evidence.py, result.txt (7802 lines, 0 CR, 0 backticks), SUMMARY_A.md (this file, LF only, 0 backticks).
Requested budget 80 turns; actual turns used: 8 (environment/card read, format inspection, anchor location, script write, first run, stats extraction, script fix and final run, summary write). Delivered well within budget.
