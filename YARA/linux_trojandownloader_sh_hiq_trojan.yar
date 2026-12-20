rule linux_trojandownloader_sh_hiq_trojan
{
    meta:
        description = "Auto-generated stub for linux/trojandownloader_sh_hiq_trojan based on 1 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-20"
        version     = "1.0"
        source      = "MalwareBazaar"
        family      = "linux/trojandownloader_sh_hiq_trojan"
        hash_count  = "1"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // 5b1c9b0ded3bcb504eb3ed3a788a9e38c2d29875bbfe74cf1d8125fc8595b086

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
