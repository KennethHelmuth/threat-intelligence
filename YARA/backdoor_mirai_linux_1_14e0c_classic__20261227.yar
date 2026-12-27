rule backdoor_mirai_linux_1_14e0c_classic__20261227
{
    meta:
        description = "Auto-generated stub for backdoor_mirai/linux!1_14e0c_(classic) based on 4 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-27"
        version     = "1.0"
        source      = "MalwareBazaar"
        family      = "backdoor_mirai/linux!1_14e0c_(classic)"
        hash_count  = "4"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // a8f06f54c1550c0204d1b38fa10098d450178d0fe74a3c119f0d583f404fda37
        // 58497e69b28be36aac9f1d9ac4724159f8d034038261b0f0f3d410d2d4a65e23
        // c5c93837edd504ab41c0b05da0710ca9c1e968a30b735de48bbba96356bc09b4
        // 9b572d77f3c3783c873a854817266e0f454068f07b7d47d1da3c8ccad03bf84c

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
