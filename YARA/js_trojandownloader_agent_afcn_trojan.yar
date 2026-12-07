rule js_trojandownloader_agent_afcn_trojan
{
    meta:
        description = "Auto-generated stub for js/trojandownloader_agent_afcn_trojan based on 2 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-07"
        version     = "1.0"
        source      = "MalwareBazaar"
        family      = "js/trojandownloader_agent_afcn_trojan"
        hash_count  = "2"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // 162001fcee2749bf7f759becb94e5315020bea93db16ccafff42186e5e30a445
        // 98c75a46361a7a469e5e7525370ec03e3ffb6bf997d86a336d08ba2941715098

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
