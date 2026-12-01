rule nsis_injector_exz_trojan
{
    meta:
        description = "Auto-generated stub for nsis/injector_exz_trojan based on 1 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-01"
        version     = "1.0"
        source      = "MalwareBazaar"
        family      = "nsis/injector_exz_trojan"
        hash_count  = "1"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // 9a3dff840695b9f85a980926d9fd8071b4d5cffc508a42777719bd65b69b857e

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
