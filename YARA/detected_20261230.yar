rule detected_20261230
{
    meta:
        description = "Auto-generated stub for detected based on 2 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-30"
        version     = "1.0"
        source      = "MalwareBazaar"
        family      = "detected"
        hash_count  = "2"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // 63857895f92821dd96f30b3c87b0328d7dcb20592c943e9a294aad53dd735382
        // 36d3005ebd0dd33e6db50aafc345b750c03312dfbf4da3d472a67d01cf43ece6

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
