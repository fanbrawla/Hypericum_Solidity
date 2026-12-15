// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

library HypericumParamsM25620 {
    uint256 internal constant N_BYTES = 32;
    uint256 internal constant N_BITS = 256;
    uint256 internal constant ADRS_BYTES = 28;
    uint256 internal constant HYP_L = 64;
    uint256 internal constant W = 16;
    uint256 internal constant W_BITS = 4;
    uint256 internal constant HYP_H = 26;
    uint256 internal constant HYP_D = 2;
    uint256 internal constant HYP_B = 18;
    uint256 internal constant HYP_K = 15;
    uint256 internal constant HYP_K_HATCH = HYP_K - 1;
    uint256 internal constant HYP_H_PRIME = HYP_H / HYP_D;
    uint256 internal constant H_NONCE_BYTES = 4;
    uint256 internal constant H_NONCE_BITS = H_NONCE_BYTES * 8;

    uint256 internal constant PUBLIC_KEY_BYTES = 2 * N_BYTES;
    uint256 internal constant SECRET_KEY_BYTES = 2 * N_BYTES + PUBLIC_KEY_BYTES;

    // Secret/public key serialization offsets (32-byte words).
    uint256 internal constant SK_SEED_OFFSET = 0;
    uint256 internal constant SK_PRF_OFFSET = N_BYTES;
    uint256 internal constant SK_PK_SEED_OFFSET = 2 * N_BYTES;
    uint256 internal constant SK_PK_ROOT_OFFSET = 3 * N_BYTES;
    uint256 internal constant PK_SEED_OFFSET = 0;
    uint256 internal constant PK_ROOT_OFFSET = N_BYTES;

    uint256 internal constant FORS_TREE_COUNT = HYP_K_HATCH;
    uint256 internal constant FORS_SIGNATURE_BYTES =
        (HYP_B + 1) * HYP_K_HATCH * N_BYTES;
    uint256 internal constant XMSSMT_LAYER_SIGNATURE_BYTES =
        (HYP_L + HYP_H_PRIME) * N_BYTES + H_NONCE_BYTES;
    uint256 internal constant XMSSMT_SIGNATURE_BYTES =
        HYP_D * XMSSMT_LAYER_SIGNATURE_BYTES;

    uint256 internal constant SIG_R_OFFSET = 0;
    uint256 internal constant SIG_S_OFFSET = N_BYTES;
    uint256 internal constant SIG_FORS_OFFSET = N_BYTES + H_NONCE_BYTES;
    uint256 internal constant SIG_HT_OFFSET =
        SIG_FORS_OFFSET + FORS_SIGNATURE_BYTES;
    uint256 internal constant SIGNATURE_BYTES =
        SIG_HT_OFFSET + XMSSMT_SIGNATURE_BYTES;

    uint256 internal constant MAX_ITERATIONS = 186731;
    uint256 internal constant SIGN_MAX_ITERATIONS = 23258071;
    bytes32 internal constant OPT =
        0x5475726368656e6b6f7c4b5544494e4f567c477265626e65767c514150500d0a;

    function digestCondition(bytes memory digest) internal pure returns (bool) {
        if (digest.length != 64) return false;
        uint256 bad =
            (uint8(digest[31]) & 0x0f) |
            uint8(digest[32]) |
            (uint8(digest[33]) & 0xfc);
        return bad == 0;
    }

    function signatureBytes() internal pure returns (uint256) {
        return SIGNATURE_BYTES;
    }

    function publicKeyBytes() internal pure returns (uint256) { return PUBLIC_KEY_BYTES; }
    function secretKeyBytes() internal pure returns (uint256) { return SECRET_KEY_BYTES; }
    function forsSignatureBytes() internal pure returns (uint256) { return FORS_SIGNATURE_BYTES; }
    function xmssmtSignatureBytes() internal pure returns (uint256) { return XMSSMT_SIGNATURE_BYTES; }
    function sigHtOffset() internal pure returns (uint256) { return SIG_HT_OFFSET; }
    function skSeedOffset() internal pure returns (uint256) { return SK_SEED_OFFSET; }
    function skPrfOffset() internal pure returns (uint256) { return SK_PRF_OFFSET; }
    function skPkSeedOffset() internal pure returns (uint256) { return SK_PK_SEED_OFFSET; }
    function skPkRootOffset() internal pure returns (uint256) { return SK_PK_ROOT_OFFSET; }
    function pkSeedOffset() internal pure returns (uint256) { return PK_SEED_OFFSET; }
    function pkRootOffset() internal pure returns (uint256) { return PK_ROOT_OFFSET; }
}
