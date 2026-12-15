rule win_formbook_20261215
{
    meta:
        description = "Auto-generated stub for win.formbook based on 4 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-15"
        version     = "1.0"
        source      = "ThreatFox"
        family      = "win.formbook"
        hash_count  = "4"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // 0de3cc456fd163b597841cf6932b879d87fe0ffdbacbf52336c6cbfbb943bbad
        // e281c07b2469b7943abd04f9c39d2d81
        // 84ef912e583e2085324aff1b1838ea02
        // 8ba3b9263bbf0baf8b955e53272b90dca4c7525fd42d1368386aa95ec71a434a

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
