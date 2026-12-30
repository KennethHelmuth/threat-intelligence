rule win_xworm_20261230
{
    meta:
        description = "Auto-generated stub for win.xworm based on 1 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-30"
        version     = "1.0"
        source      = "ThreatFox"
        family      = "win.xworm"
        hash_count  = "1"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // 537d2d4f811888c775dace3dc9dfd10bc8bf91e2fcd2f073f9afae2d2104fada

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
