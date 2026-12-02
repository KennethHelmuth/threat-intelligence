rule heur_backdoor_win32_stealc_gen
{
    meta:
        description = "Auto-generated stub for heur:backdoor_win32_stealc_gen based on 1 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-02"
        version     = "1.0"
        source      = "MalwareBazaar"
        family      = "heur:backdoor_win32_stealc_gen"
        hash_count  = "1"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // 978fa30a400882fd9541c2e559aab971c53d521abb76ef987cf39de041a01750

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
