rule chatsdk
{
    meta:
        description = "Auto-generated stub for chatsdk based on 3 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-22"
        version     = "1.0"
        source      = "OTX"
        family      = "chatsdk"
        hash_count  = "3"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // ead90362e3f9feb4fd6dbc186a2f7a4d79c84b63416b1140fba5a135c429ddd2
        // e62495e1e7195c1dbcec684d15e62944d4986fb2d1d05e1523c3f723ec7f3038
        // d75cbe861f66224023c73af9d8173b02f554eee52b7979953869d99aa56c31d0

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
