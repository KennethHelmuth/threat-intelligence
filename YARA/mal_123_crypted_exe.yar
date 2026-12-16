rule mal_123_crypted_exe
{
    meta:
        description = "Auto-generated stub for 123_crypted.exe based on 3 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-16"
        version     = "1.0"
        source      = "OTX"
        family      = "123_crypted.exe"
        hash_count  = "3"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // 785c70fcdd82813983cb4fa69e82f5e0a88ae1da8f5f8ba1f542a48e53654f7b
        // 6edc10179631b295ade4dbaed42888d7d673ecc09d8030fe0817e5d7628a0356
        // 1adce50988e21bdb0ece4b7d27190e0ce4ba3dc1b556a8f9cf33869c6b37694a

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
