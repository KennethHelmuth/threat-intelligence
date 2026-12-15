rule win_luca_stealer_20261215
{
    meta:
        description = "Auto-generated stub for win.luca_stealer based on 8 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-15"
        version     = "1.0"
        source      = "ThreatFox"
        family      = "win.luca_stealer"
        hash_count  = "8"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // 72ead49a190a9b2320fcbde9633cc578f1f801bbb97c02fb7f9f827242c398e7
        // d5b90c26c877c8975e5afbab51cd4fb4
        // 0088db84f1d09ff47b3f85b85c80c2e9
        // f9a417ef477ccb7c10d6f62f5a1d672fa94f8f1de50bc8419f5228fe9a52a7a9
        // bcc70ea5b2c97f6251966482afaaa39c
        // 28ad194de38e9d46a22b0d43187d71047a126e11245a6588990e5882fb1f5bd0
        // 6e6505b6aaa1fff1c8e4b07d21e4ba10
        // 04db99b4896903d42f5ffc0cf7c2b51b8f1ddaa6c362de8733a106409b1677e6

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
