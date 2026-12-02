rule win_pure_rat_20261202
{
    meta:
        description = "Auto-generated stub for win.pure_rat based on 2 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-02"
        version     = "1.0"
        source      = "ThreatFox"
        family      = "win.pure_rat"
        hash_count  = "2"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // 0b1ba3b819ddfaa800295051b59d745d
        // 827211c75ef54225762a17b0fab96a093eb57c4f10978a5d1939d543460a2293

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
