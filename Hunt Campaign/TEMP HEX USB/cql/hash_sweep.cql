hash_sweep.cql
// Purpose: *weep the exact SHA-256 set from th* supplied GTI campaign export.
// Mapping: Campaign-associated file identity, not execution or attribution by itself.
// Sources: Hash-bearing Win process, PE-write and module events. Not disk inventory.
// No MD5/SHA1 parity on raw events that lack those populated fields.
// GTI-derived values: remove from a public build unless redistribution is authorized.
in(field=#event_simpleName, values=["ProcessRollup2","PeFileWritten","NewExecutableWritten","DllImageLoad"])
| event_platform=Win SHA256HashData=*
| Digest := lower(SHA256HashData)
| in(field=Digest, values=[
    "352fb4985fdd150d251ff9e20ca14023eab4f2888e481cbd8370c4ed40cfbb9a",
    "432a07eb49473fa8c71d50ccaf2bc980b692d458ec4aaedd52d739cb377f3428",
    "4b29b74798a4e6538f2ba245c57be82953383dc91fe0a91b984b903d12043e92",
    "586632c8bb5890c760efc21662105e649177deaf2b2c2eef3ede1da088f23a6c",
    "5928048ed1d76df1ae4f3ede0e3da0b0006734f712a78036e6f4b6a78c05f0c6",
    "6491c646397025bf02709f1bd3025f1622abdc89b550ac38ce6fac938353b954",
    "6bb959c33fdfc0086ac48586a73273a0a1331f1c4f0053ef021eebe7f377a292",
    "83f06fa37f1136f765f799851812f11060ab34df3b34bc61777acc59a30b4c6e",
    "a8aad1c8bfc475bda45e9bb134ba300e571f84b1c6de911ca6ab74aaba1f2482",
    "e8f55d0f327fd1d5f26428b890ef7fe878e135d494acda24ef01c695a2e9136d",
    "edaa8b62467246d9a43e0f383ed05bc3272d2f8b943a79d9d526f8225c58d1e6",
    "f331eb3d7f6789e48f2e3bfb1a87595561722f45aaec150df537488587024096"
  ])
| groupBy([aid, #event_simpleName, Digest], function=[
    min(field=@timestamp, as=FirstSeen),
    max(field=@timestamp, as=LastSeen),
    count(as=Hits)
  ])
| Signal := "Exact supplied SHA-256"
| Priority := "High"
