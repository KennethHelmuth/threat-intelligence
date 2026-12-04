rule agent_security
{
    meta:
        description = "Auto-generated stub for agent_security based on 4 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-04"
        version     = "1.0"
        source      = "OTX"
        family      = "agent_security"
        hash_count  = "4"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // c5ed3a22e017c2e0d2e45a46f699f4d58288231f1b99cfa0314ceccdc7a5a25b
        // 04de9ae68e03fb142d1cf94629907b8c0b86226fb02abceefe6a74cbe923d89d
        // ed90cf275e5448fb228a74267f078c363432ecc6
        // 40c0e4743f5162bc9472f194630d9b6e

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
