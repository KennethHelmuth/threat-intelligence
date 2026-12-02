rule win_hellobot
{
    meta:
        description = "Auto-generated stub for win.hellobot based on 2 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-02"
        version     = "1.0"
        source      = "ThreatFox"
        family      = "win.hellobot"
        hash_count  = "2"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // 1a8ea1b940ff4b9f4a7ac1b45e386caecbc8bcc48fd7296fee0b54cc2e62279a
        // cc0a85264a7ff146ce12bbbde622e2a0

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
