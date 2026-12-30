rule heur_trojan_downloader_shell_agent_bc
{
    meta:
        description = "Auto-generated stub for heur:trojan-downloader_shell_agent_bc based on 1 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-30"
        version     = "1.0"
        source      = "MalwareBazaar"
        family      = "heur:trojan-downloader_shell_agent_bc"
        hash_count  = "1"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // 37a13964648f10ad3aa3a5aa0e8cd982ea90eb99516e47699541b905e5dab81c

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
