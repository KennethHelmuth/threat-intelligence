rule win_salatstealer_20261221
{
    meta:
        description = "Auto-generated stub for win.salatstealer based on 4 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-21"
        version     = "1.0"
        source      = "ThreatFox"
        family      = "win.salatstealer"
        hash_count  = "4"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // e2cb8a56b09b191ac5eac761ab9125f2
        // 1a4298f94f2429e7ca0927ec96946cfc
        // 905bd211a99cf423867f6e5bc177072760b4775461302e29f8c9237b156df0d6
        // c534201958c8c7b811498b52c7ffd726d2cff37e49a4ec8eeaaf2cd29006efdf

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
