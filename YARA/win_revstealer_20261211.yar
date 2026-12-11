rule win_revstealer_20261211
{
    meta:
        description = "Auto-generated stub for win.revstealer based on 2 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-11"
        version     = "1.0"
        source      = "ThreatFox"
        family      = "win.revstealer"
        hash_count  = "2"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // 36a10ecdef1591821d07b8e96eb4a12fcd1a1620ac8df33a82d003c8f1c94211
        // 5911c0f2128982bb151a751aa64dc0c8120a26a626bb399bf85b4075843d3541

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
