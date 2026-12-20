rule linux_hacktool_portscan
{
    meta:
        description = "Auto-generated stub for linux_hacktool_portscan based on 2 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-20"
        version     = "1.0"
        source      = "MalwareBazaar"
        family      = "linux_hacktool_portscan"
        hash_count  = "2"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // bd7b70d4e008d6430d36977faec4f1d30f2446ad891d10fd59366e2eb008c4db
        // 504393347593eb0b0eb68efbddd76539a6c499a308189a60fd262cdc667e16ef

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
