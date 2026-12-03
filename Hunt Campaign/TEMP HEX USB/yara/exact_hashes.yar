/*
Purpose: Identify the reported wsc.dll sample by whole-file SHA-256 and
identify other exact file identities from the supplied GTI campaign export.
Mapping: TEMP.Hex campaign, not a CVE. Source: whole files scanned on disk or as file buffers.
Do not use for memory regions, file fragments or modified variants.
GTI-derived values: redistribute only if authorized.
*/
import "hash"
rule TEMPHEX_Reported_Wsc_Exact_SHA256
{
    meta:
        author = "Dhruv Singh"
        date = "2026-12-02"
        confidence = "high for exact file identity"
    condition:
        filesize > 0 and
        hash.sha256(0, filesize) == "6491c646397025bf02709f1bd3025f1622abdc89b550ac38ce6fac938353b954"
}
rule TEMPHEX_Other_Campaign_Export_Exact_SHA256
{
    meta:
        author = "Dhruv Singh"
        date = "2026-12-02"
        confidence = "high for exact file identity; family not assigned"
    condition:
        filesize > 0 and (
            hash.sha256(0, filesize) == "352fb4985fdd150d251ff9e20ca14023eab4f2888e481cbd8370c4ed40cfbb9a" or
            hash.sha256(0, filesize) == "432a07eb49473fa8c71d50ccaf2bc980b692d458ec4aaedd52d739cb377f3428" or
            hash.sha256(0, filesize) == "4b29b74798a4e6538f2ba245c57be82953383dc91fe0a91b984b903d12043e92" or
            hash.sha256(0, filesize) == "586632c8bb5890c760efc21662105e649177deaf2b2c2eef3ede1da088f23a6c" or
            hash.sha256(0, filesize) == "5928048ed1d76df1ae4f3ede0e3da0b0006734f712a78036e6f4b6a78c05f0c6" or
            hash.sha256(0, filesize) == "6bb959c33fdfc0086ac48586a73273a0a1331f1c4f0053ef021eebe7f377a292" or
            hash.sha256(0, filesize) == "83f06fa37f1136f765f799851812f11060ab34df3b34bc61777acc59a30b4c6e" or
            hash.sha256(0, filesize) == "a8aad1c8bfc475bda45e9bb134ba300e571f84b1c6de911ca6ab74aaba1f2482" or
            hash.sha256(0, filesize) == "e8f55d0f327fd1d5f26428b890ef7fe878e135d494acda24ef01c695a2e9136d" or
            hash.sha256(0, filesize) == "edaa8b62467246d9a43e0f383ed05bc3272d2f8b943a79d9d526f8225c58d1e6" or
            hash.sha256(0, filesize) == "f331eb3d7f6789e48f2e3bfb1a87595561722f45aaec150df537488587024096"
        )
}
