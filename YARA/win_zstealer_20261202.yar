rule win_zstealer_20261202
{
    meta:
        description = "Auto-generated stub for win.zstealer based on 2 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-02"
        version     = "1.0"
        source      = "ThreatFox"
        family      = "win.zstealer"
        hash_count  = "2"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // 7d04c5c99722aeed78edc818ec64dc29
        // 62b9746160f7446d06398ae0735e32552719d751db959c8faefe1f87a554b631

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
