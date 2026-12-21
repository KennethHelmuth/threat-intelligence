rule win_supper_20261221
{
    meta:
        description = "Auto-generated stub for win.supper based on 2 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-21"
        version     = "1.0"
        source      = "ThreatFox"
        family      = "win.supper"
        hash_count  = "2"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // 93e090d4b9ebfb125f826ed92e704942c19f4d5a4cad10521e15ad4954c211cd
        // 809363363fc52e26c57c623001c5ab51

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
