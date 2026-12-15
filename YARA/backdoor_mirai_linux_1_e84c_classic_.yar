rule backdoor_mirai_linux_1_e84c_classic_
{
    meta:
        description = "Auto-generated stub for backdoor_mirai/linux!1_e84c_(classic) based on 6 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-15"
        version     = "1.0"
        source      = "MalwareBazaar"
        family      = "backdoor_mirai/linux!1_e84c_(classic)"
        hash_count  = "6"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // 90c7494f5f5baa23a59831425202ad07eaac5172730f8a287a17e105e8df3746
        // fb621f6575f93ab801b813c26193083dcd8d67fc7e45d726a482509f1cda99fe
        // be52cc11aaf74309c40cef2aaaa7b9931a21f7f9557cabde6748e957ca90499a
        // 0490e982e08cab0b17ebf6496de33a7e82c59d45b4efb3a9a8c607ca7b107e7d
        // 1eb62e2092a4f57acbd0ae16910bcc53027001e2adcfcc251fedabb614b3181e
        // b37893cfcae36bc319c95bb44204fb2a1a1e48343797a25103e4a76a852c87ee

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
