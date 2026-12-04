rule linux_hacktool_agent_ho_trojan
{
    meta:
        description = "Auto-generated stub for linux/hacktool_agent_ho_trojan based on 1 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-04"
        version     = "1.0"
        source      = "MalwareBazaar"
        family      = "linux/hacktool_agent_ho_trojan"
        hash_count  = "1"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // dab05c9d7ec66718fa363c0c46a17e45b9b7a217846774c2b059390f242eb12b

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
