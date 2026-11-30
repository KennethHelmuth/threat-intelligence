rule win_stealc_20261130
{
    meta:
        description = "Auto-generated stub for win.stealc based on 2 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-11-30"
        version     = "1.0"
        source      = "ThreatFox"
        family      = "win.stealc"
        hash_count  = "2"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // 8615035c81c0ea14c8a8f4b4b85e7fc1e3113942357179dd7b3ae22dafc48cb3
        // a8959f1f5b12bfadb29f13e819a6bc9c705d19aee26f0ecf3d54536846ba0966

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
