rule win_agent_tesla_20261215
{
    meta:
        description = "Auto-generated stub for win.agent_tesla based on 6 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-15"
        version     = "1.0"
        source      = "ThreatFox"
        family      = "win.agent_tesla"
        hash_count  = "6"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // 65b41a67edd0a2604725c63ff525f7ea
        // 622572ef4b763a8629cd7c0a807aebe7e2acb469f40d50622a7fba7a8599c332
        // 3ddba27baf3fc12ef5869061d91a8f47
        // 928a839563d39e1b4b3b43c91ac0bea4
        // ca015e6cd1b3d776c1e12a3579a9048f45140c26f7e42d21f1677238e9e5fb9e
        // f35443081629139d1db4124c28c53f5adc817ad1b39057f5f9d5cabf04b9f64d

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
