rule backdoor_multi_gl
{
    meta:
        description = "Auto-generated stub for backdoor_multi_gl based on 1 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-26"
        version     = "1.0"
        source      = "MalwareBazaar"
        family      = "backdoor_multi_gl"
        hash_count  = "1"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // 983b47be9428cec6986d3756747d0183c260f0344754383c29f06f115c037af3

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
