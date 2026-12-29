rule heur_trojan_linux_agent_yv
{
    meta:
        description = "Auto-generated stub for heur:trojan_linux_agent_yv based on 2 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-29"
        version     = "1.0"
        source      = "MalwareBazaar"
        family      = "heur:trojan_linux_agent_yv"
        hash_count  = "2"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // c10fe42ae7a9d90e67d0116f54c6b84cc676222ded500c452e328d025ef58304
        // b3a35a19a21ea6a3871f75bcb9e4b3cc19311a3749618170fe045189f1ecf14b

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
