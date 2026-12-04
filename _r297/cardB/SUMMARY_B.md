# S297-R40-B SUMMARY_B

## Verdict

H2. The four PAD-related vtable records resolve to four distinct class names, four distinct type descriptors, four distinct COL anchors, four distinct RTTI pointers at vtable-4, and four distinct base chains. The four store sites collapse into two distinct field-write templates, not one, so the shared slot-level collisions do not collapse the four classes into one type.

The exact distinguishing observation is the pair of facts that no two of the four vtables share a name, type_descriptor_va, col_va, RTTI pointer, or base chain (summary distinct counts all 4), while the store-site signature at 0x49eceb has 6 filtered elements including direct call 0x7c8e17 and writes to dword ptr [esi + 0x14] and dword ptr [esi + 0x10], versus 4 filtered elements at each of 0x49ee16, 0x49efa6 and 0x49eff6. That is 2 distinct signatures, so H1's single identical template is false.

## Class and base-chain table

| vtable | symbols.json class key / name | type_descriptor_va | col_va | bases as listed | resolved base chain | vfunc_count |
|---|---|---|---|---|---|---|
| 0x7e5bc4 | ?$DynamicVectorClass@PAD | 0x81f260 | 0x7ff560 | self, ?$VectorClass@PAD | ?$DynamicVectorClass@PAD -> ?$VectorClass@PAD | 7 |
| 0x7e5be4 | ?$DynamicVectorClass@PAV?$DynamicVectorClass@PAD@@ | 0x81f2c8 | 0x7ff5c8 | self, ?$VectorClass@PAV?$DynamicVectorClass@PAD@@ | ?$DynamicVectorClass@PAV?$DynamicVectorClass@PAD@@ -> ?$VectorClass@PAV?$DynamicVectorClass@PAD@@ | 7 |
| 0x7e5c04 | ?$VectorClass@PAV?$DynamicVectorClass@PAD@@ | 0x81f288 | 0x7ff5f8 | self only | ?$VectorClass@PAV?$DynamicVectorClass@PAD@@ | 7 |
| 0x7e5c24 | ?$VectorClass@PAD | 0x81f240 | 0x7ff628 | self only | ?$VectorClass@PAD | 7 |

Each target has exactly one symbols.json class record with that vtable_va. All six pairwise divergence checks report common_prefix_len=0 and identical=False. The self-referential base entry is the class's own name in each record; the cycle guard skips it, and no record links beyond the listed base before reaching a class with only itself as base. All vfunc lists are in result.txt, 7 per class.

## RTTI anchors

ImageBase 0x400000. Each RTTI pointer was read with a 4-byte seek at vtable-4, resolved through the PE section table, then 48 bytes were read at the pointer with one small seek.

| vtable | pointer slot VA | pointer slot section | RTTI pointer VA | RTTI section | equals type_descriptor_va | ASCII fragment (restricted charset) |
|---|---|---|---|---|---|---|
| 0x7e5bc4 | 0x7e5bc0 | .rdata | 0x7ff560 | .rdata | True | ................P............................... |
| 0x7e5be4 | 0x7e5be0 | .rdata | 0x7ff5c8 | .rdata | True | ....................x........................... |
| 0x7e5c04 | 0x7e5c00 | .rdata | 0x7ff5f8 | .rdata | True | ................................................ |
| 0x7e5c24 | 0x7e5c20 | .rdata | 0x7ff628 | .rdata | True | ............@...........8....................... |

Full 48-byte hex for each anchor is in result.txt. The ASCII rendering deliberately restricts to alphanumerics and select punctuation to avoid emitting a literal backtick from arbitrary bytes. No RTTI name string was decoded from these 48 bytes: symbols.json has no explicit rtti_name field, and the byte windows do not contain a plain ASCII class name. The names in the class table come from symbols.json name fields, not from decoded RTTI strings.

## Store-signature matrix

Signature elements are the field writes to esi, direct calls, and the return mnemonic in the 24 rows after each store, stopping at the first ret.

| store site | written vtable | filtered length | signature |
|---|---|---|---|
| 0x49eceb | 0x7e5c04 | 6 | DIRECT_CALL 0x7c8e17; FIELD_WRITE byte ptr [esi + 0xd]; FIELD_WRITE dword ptr [esi]; FIELD_WRITE dword ptr [esi + 0x14]; FIELD_WRITE dword ptr [esi + 0x10]; RET ret |
| 0x49ee16 | 0x7e5c24 | 4 | DIRECT_CALL 0x7c8b3d; FIELD_WRITE byte ptr [esi + 0xd]; DIRECT_CALL 0x7c8b3d; RET ret |
| 0x49efa6 | 0x7e5c24 | 4 | DIRECT_CALL 0x7c8b3d; FIELD_WRITE byte ptr [esi + 0xd]; DIRECT_CALL 0x7c8b3d; RET ret |
| 0x49eff6 | 0x7e5c04 | 4 | DIRECT_CALL 0x7c8b3d; FIELD_WRITE byte ptr [esi + 0xd]; DIRECT_CALL 0x7c8b3d; RET ret |

Equality: 0x49eceb differs from each of the other three; 0x49ee16, 0x49efa6 and 0x49eff6 are pairwise equal. distinct_store_signatures=2. Note that the two sites writing the same vtable 0x7e5c04 have different templates (0x49eceb vs 0x49eff6), and the site 0x49ee16 writing 0x7e5c24 shares its template with 0x49eff6 writing 0x7e5c04. The template difference therefore does not align one-to-one with the vtable value; it is nonetheless a concrete difference from H1's claim of one identical template across all four sites.

## Missing evidence

- symbols.json has no explicit RTTI name field: missing_evidence symbols_json_has_no_explicit_rtti_name_field=True. No RTTI class name was decoded from the 48-byte PE windows.
- No base link exists beyond the listed bases for any chain; every chain terminates at a class whose only base is itself. missing_evidence no_base_link_beyond_listed_bases=True.
- No runtime value or dynamic dispatch behavior was inferred, as required by the card.

## Controls

- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, expected match: True.
- TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, expected match: True.
- TSV rows read: 1392706, expected match: True.
- Each of 0x7e5bc4, 0x7e5be4, 0x7e5c04, 0x7e5c24 has exactly one symbols.json vtable_va record: True for all four.
- RTTI pointer at 0x7e5bc4-4 is nonzero and lies in .rdata: True.
- Negative control fake vtable 0x7e5c08 has zero symbols.json vtable_va records: True.
- Distinct-count summary: type_descriptor_va 4, col_va 4, names 4, RTTI pointers 4, base chains 4, store signatures 2.

## Artifact hashes

- result.txt sha256: a17f3f171f58caa137d6ac523ce2f1756c8350df66e2b9d957836d404dc16c20, bytes 15369, lines 258, CR count 0, backtick count 0.
- evidence.py sha256: 0df87e504924a99e1bf7db06ea5cbe237254aa3836b28c8c8279729f349b1263, bytes 13111, CR count 0, backtick count 0.
- sha256_of_all_emitted_lines in result.txt: 267f713c187b444e6b13d3810d1fd64c1a8362ee817e150b3ebb58eb8c755e39.

## Turns

Requested: 80. Actual: 8 assistant turns including this summary write; no turn counter was printed by the card, so this is a count of assistant turns in this session, not a machine-verified value.
