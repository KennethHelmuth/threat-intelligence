rule phishing_20261224
{
    meta:
        description = "Auto-generated stub for phishing based on 2 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-24"
        version     = "1.0"
        source      = "OTX"
        family      = "phishing"
        hash_count  = "2"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // c402c1f8871b4cbd2a0eed7f871c8433
        // 93b59898b5c5561f5a4458cc88efe269

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
