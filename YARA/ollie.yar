rule ollie
{
    meta:
        description = "Auto-generated stub for ollie based on 14 hashes"
        author      = "ti-pipeline (auto-generated)"
        date        = "2026-12-02"
        version     = "1.0"
        source      = "OTX"
        family      = "ollie"
        hash_count  = "14"

    strings:
        // Hashes (SHA-256) – reference only; add byte-strings/imphash conditions below
        // fafd6dd22e1375e6613a3038c1a4a8c1b554544c1d423cfc570a81192865c841
        // da22856f95ee24f8ace4ad1ab04acbd818fd6c3042bc3cf8f1d7cc3fa3edcb2b
        // c7170a39c92b3dca10bcb23b81014cfc4a1c1429be83b427ba6b23a4ecdf09a1
        // c3d72696afe76e0dedf4adf10ef7ea09634d23416c9601b0462ce528fb4a89ab
        // ba5158d7065e581de821c44ac29df0b815ec40b89c11008917a627cba072632b
        // a95f9e00a5062b2f55a7d089696833965643765f40b2eae3b962d5952492f221
        // 9d88149b7777a1ca0210e8dc6b2e5a0d9bb7b5971d305025f5b2731cf8a39cf9
        // 90bbb476eadf0edb28f7042204cbf90065b1112f4152e4f335e85dd76788bf68
        // 6037244a718f2afc2e9eabf6ab253f53fe7b9552792b3533956d63e43e4ac058
        // 5f605529d4dcf7fda106313a54f350a07015678457cd6021b1a8922a60e40b9c
        // b19ea132497d5eb8c2d114e043830403967fcec5
        // 17ae13862f1f7a576aab4737143ac2a36dd742d1
        // e75ee088c7c8a805c0ec849a3f4327be
        // 1255e57ef00f1a2e69d76319bd21c8cf

    condition:
        // TODO: replace with byte-level strings, pe.imphash(), or hash.sha256() checks
        // Example: pe.imphash() == "aabbccdd..."
        false  // stub – analyst must complete this rule
}
