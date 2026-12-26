rule linux_trojan_zerobot
{
    meta:
        description = "Auto-generated stub for linux_trojan_zerobot based on 1 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-26"
        version     = "1.0"
        source      = "MalwareBazaar"
        family      = "linux_trojan_zerobot"
        hash_count  = "1"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // 8727b2159804eda1319f826ee24ef0aef620c21368262f611687ac69b30d68d5

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
