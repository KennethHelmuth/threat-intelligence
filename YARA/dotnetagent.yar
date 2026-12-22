rule dotnetagent
{
    meta:
        description = "Auto-generated stub for dotnetagent based on 11 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-22"
        version     = "1.0"
        source      = "OTX"
        family      = "dotnetagent"
        hash_count  = "11"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // e1b8f23f390256f5e162c99a579c871cf2d215d932943fe4096e60c9e200a21f
        // 8a21ce8b7448f7fae8e1a4122b581d1c0f91952f32c3c83a313fe9123b139930
        // 4fea302b4c2c150aa42e2779d15c2101501d0748a5c934d3db225ffd91f320db
        // 49ae6615e50973ea7775182aa821fa662cf60de79eebb18c6555d93b90040180
        // 493b20635496708c38c68b2d923fca8816235f7a818d1d81506112515cd2d68e
        // 29b0b72430d0acdce3e367b80fed4e7b5bc22608aba64fbba071997c3c48f14e
        // 27c6ce5b3dc4ebda91a54c067542bca3e030572f440dda9a0f28141fa43581e5
        // 27413dc144e9440717b59f5bd97d973addfb2a82ea6850067bd9f7a04a5bf4c5
        // 224e1ac4867f1639dbe6c002aab0bf34d6a997fc4dffb020d362dcf85618176a
        // 20f65535e993d83411e3a272d8deecea51880da1
        // 7159483a5bfa1f5a1b16a439cfc46b03

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
