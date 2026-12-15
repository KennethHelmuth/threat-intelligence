rule win_stealc_20261215
{
    meta:
        description = "Auto-generated stub for win.stealc based on 10 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-15"
        version     = "1.0"
        source      = "ThreatFox"
        family      = "win.stealc"
        hash_count  = "10"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // 9f9aac1507a6b8e6ba15f557699a8edb
        // ee7db9c1cd9ef68c65735bfb276b2e998bbf4887e838a6aec303c5a3dc659f0c
        // e89e38ef577913c9e7aa1a1f03b2fa022c3f56b55e2bcf20de3f326321461b74
        // 49eba203ec8e480dcde93cbefed50a05
        // fc4bf26a430d2380c217d5d5a239e47b
        // d4463cfdc55c38bf9c045325188597921640421671cb9472c38a029dd32f8ba2
        // 428458a2871fd2f66fca0da3de43a0fab6c7e6786b1f6de82e9959b9f6457439
        // 0e2d13da4f970ec2e86f587693704f02
        // c537f3450a68a1b5fdc72bf62ca48b96481958e2457212697fe9ba2ba81cb700
        // c4d14541df3313f69de5536a2a982e6e

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
