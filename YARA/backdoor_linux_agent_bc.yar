rule backdoor_linux_agent_bc
{
    meta:
        description = "Auto-generated stub for backdoor/linux_agent_bc based on 1 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-21"
        version     = "1.0"
        source      = "MalwareBazaar"
        family      = "backdoor/linux_agent_bc"
        hash_count  = "1"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // 78dd3a2b3d3858dcadbcefe5b3e0e101929f901eb3116454e60a1572265bfcc4

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
