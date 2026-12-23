rule randreaper
{
    meta:
        description = "Auto-generated stub for randreaper based on 2 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-23"
        version     = "1.0"
        source      = "OTX"
        family      = "randreaper"
        hash_count  = "2"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // f0900a55abbc0ceaca9954127bc3ba60309ad3c6
        // eed5dd20ba44c51d284a76604c30a731b0907b01

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
