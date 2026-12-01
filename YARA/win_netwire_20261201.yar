rule win_netwire_20261201
{
    meta:
        description = "Auto-generated stub for win.netwire based on 2 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-01"
        version     = "1.0"
        source      = "ThreatFox"
        family      = "win.netwire"
        hash_count  = "2"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // 6511c84e8d0f048a08eeb8e11a099459
        // 74af22250aa73282eb3780832bbb6c7680a8e0d659bbd43713254a22291cc5ff

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
