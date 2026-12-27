# Architecture decisions (group)

1. For each module: why these data are in tables, these in JSONB and these in vectors.
2. One need of your topic that would suit another NoSQL family (key-value, document, wide-column or graph) better, and why.
3. CAP: if the network splits, which part of your system must stay consistent, and which must stay available?
4. Two users at the same time: what your shared procedure does to stay correct (lock, constraint or isolation level).
5. How the search results stay inside what each role may see.
