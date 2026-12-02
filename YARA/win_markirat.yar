rule win_markirat
{
    meta:
        description = "Auto-generated stub for win.markirat based on 2 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-02"
        version     = "1.0"
        source      = "ThreatFox"
        family      = "win.markirat"
        hash_count  = "2"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // fab7979462c09aff89237040f181d2ca
        // 5acb73a6ba0eddaa69e3b0138ffde6917d830e063f7458d2eb4bb1e7ce0e584b

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
