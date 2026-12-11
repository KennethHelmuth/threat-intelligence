rule canisterworm
{
    meta:
        description = "Auto-generated stub for canisterworm based on 4 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-11"
        version     = "1.0"
        source      = "OTX"
        family      = "canisterworm"
        hash_count  = "4"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // 511b039448227e48c14e715c3ff8ceaac82f7e4781df60e1c5f1eb79bba86e98
        // 19d8f3e77092270cd2cf0ef1b9ef5b3ed684e235667e0de2f84636ef7c81f724
        // b2632bb7fa33a36489d54b7daaefd86c1c092a16
        // 189e637e47de7c9be540a416de16f938b6b50525

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
