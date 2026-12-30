rule backdoor_linux_agent_bc_20261230
{
    meta:
        description = "Auto-generated stub for backdoor/linux_agent_bc based on 1 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-30"
        version     = "1.0"
        source      = "MalwareBazaar"
        family      = "backdoor/linux_agent_bc"
        hash_count  = "1"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // 6a045ba88dc6a120e6404ea9e8289065f4300097c1b341c45d09299e90872f4b

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
