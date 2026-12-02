# Embedded PDF faces (T-1154)

Noto Sans SC and Noto Sans KR, SIL Open Font License 1.1 (`OFL.txt`; both families carry the same text).
Copyright 2014-2021 Adobe (http://www.adobe.com/), with Reserved Font Name 'Source'. We ship modified
(instanced and subsetted) files and do not use the reserved name; the families keep their Noto names.

Sources (google/fonts, variable TTF, SHA-256 of the upstream files):

| File | Upstream | SHA-256 |
| --- | --- | --- |
| NotoSansSC-Regular-subset.ttf | `ofl/notosanssc/NotoSansSC[wght].ttf` | a3041811a78c361b1de50f953c805e0244951c21c5bd412f7232ef0d899af0da |
| NotoSansKR-Regular-subset.ttf | `ofl/notosanskr/NotoSansKR[wght].ttf` | 194018e6b2b293a7964f037b25c0249ce1418bc9ab3c971060a03aa57861e252 |

Build: `tools/subset_sc.py` / `tools/subset_kr.py` (fontTools 4.68) instance the variable font at wght 400 and
keep GB2312 + kana + CJK/fullwidth punctuation + Latin/Greek/Cyrillic (SC) and KS X 1001 Hangul + Jamo (KR).
Noto Sans SC has no Hangul, hence the second face. Bold is drawn by stroking the Regular glyphs.
The writer subsets again per document: only the glyphs a document uses are embedded.
