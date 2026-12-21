rule win_goldbackdoor
{
    meta:
        description = "Auto-generated stub for win.goldbackdoor based on 1 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-21"
        version     = "1.0"
        source      = "ThreatFox"
        family      = "win.goldbackdoor"
        hash_count  = "1"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // 8ef2dcc082ceba928be9984c5cd7747a

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
