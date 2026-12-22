rule bv_agent_bko_trj_
{
    meta:
        description = "Auto-generated stub for bv:agent-bko_[trj] based on 1 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-22"
        version     = "1.0"
        source      = "MalwareBazaar"
        family      = "bv:agent-bko_[trj]"
        hash_count  = "1"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // c4de7d641a49bb71e0e40041f3b64d4c39fc4900d4156ae8da9b66e226c3a2ad

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
