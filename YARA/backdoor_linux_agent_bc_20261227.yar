rule backdoor_linux_agent_bc_20261227
{
    meta:
        description = "Auto-generated stub for backdoor/linux_agent_bc based on 1 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-27"
        version     = "1.0"
        source      = "MalwareBazaar"
        family      = "backdoor/linux_agent_bc"
        hash_count  = "1"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // 7aa3e6e88b8910b3bc09f8a9479d1615f43a69454dcc9c7c3578dc37b879e35f

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
