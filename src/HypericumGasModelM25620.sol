// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

contract HypericumGasModelM25620 {
    uint256 public constant XMSS_LEAVES = 1 << 13;
    uint256 public constant FORS_TREE_SIZE = 1 << 18;
    uint256 public constant FORS_TREES = 14;
    uint256 public constant XMSS_LAYERS = 2;
    uint256 public constant XMSS_AUTH_HEIGHT = 13;
    uint256 public constant FORS_AUTH_HEIGHT = 18;
    uint256 public constant EXPECTED_HMSG_ATTEMPTS = 1 << 18;
    uint256 public constant VERIFICATION_HASH_CALLS = 1302;

    struct PrimitiveCounts {
        uint256 prf;
        uint256 f;
        uint256 hNode;
        uint256 thL;
        uint256 thK;
        uint256 hSelect;
        uint256 prfMsg;
        uint256 hMsg;
    }

    struct PrimitiveGas {
        uint256 prf;
        uint256 f;
        uint256 hNode;
        uint256 thL;
        uint256 thK;
        uint256 hSelect;
        uint256 prfMsg;
        uint256 hMsg;
    }

    function estimateVerificationGas(uint256 averageHashGas)
        external
        pure
        returns (uint256)
    {
        return VERIFICATION_HASH_CALLS * averageHashGas;
    }


    function keygenCounts() public pure returns (PrimitiveCounts memory c) {
        uint256 leaves = XMSS_LEAVES;
        c.prf = leaves * 64;
        c.f = leaves * 64 * 15;
        c.thL = leaves;
        c.hNode = leaves - 1;
    }

    function signingCounts(uint256 hMsgAttempts, uint256 wotsSaltAttempts)
        public
        pure
        returns (PrimitiveCounts memory c)
    {
        uint256 forsLeaves = FORS_TREE_SIZE - 1;
        c.prf += FORS_TREES * (forsLeaves + 1);
        c.f += FORS_TREES * forsLeaves;
        c.hNode += FORS_TREES * (forsLeaves - FORS_AUTH_HEIGHT);
        uint256 xmssAuthLeaves = XMSS_LEAVES - 1;
        c.prf += XMSS_LAYERS * xmssAuthLeaves * 64;
        c.f += XMSS_LAYERS * xmssAuthLeaves * 64 * 15;
        c.thL += XMSS_LAYERS * xmssAuthLeaves;
        c.hNode += XMSS_LAYERS * (xmssAuthLeaves - XMSS_AUTH_HEIGHT);
        c.prf += XMSS_LAYERS * 64;
        c.f += XMSS_LAYERS * 480;
        c.hSelect += wotsSaltAttempts;
        c.hSelect += 1;
        c.f += 480;
        c.thL += 1;
        c.hNode += XMSS_AUTH_HEIGHT;

        c.f += FORS_TREES;
        c.hNode += FORS_TREES * FORS_AUTH_HEIGHT;
        c.thK += 1;

        c.prfMsg = 1;
        c.hMsg = hMsgAttempts;
    }

    function estimateKeygenGas(PrimitiveGas calldata g)
        external
        pure
        returns (uint256 estimatedGas)
    {
        PrimitiveCounts memory c = keygenCounts();
        estimatedGas = _weighted(c, g);
    }

    function estimateSigningGas(
        PrimitiveGas calldata g,
        uint256 hMsgAttempts,
        uint256 wotsSaltAttempts
    ) external pure returns (uint256 estimatedGas) {
        PrimitiveCounts memory c = signingCounts(hMsgAttempts, wotsSaltAttempts);
        estimatedGas = _weighted(c, g);
    }

    function expectedSigningCounts()
        external
        pure
        returns (PrimitiveCounts memory)
    {
        return signingCounts(EXPECTED_HMSG_ATTEMPTS, 186);
    }

    function _weighted(PrimitiveCounts memory c, PrimitiveGas calldata g)
        private
        pure
        returns (uint256)
    {
        return c.prf * g.prf + c.f * g.f + c.hNode * g.hNode +
            c.thL * g.thL + c.thK * g.thK + c.hSelect * g.hSelect +
            c.prfMsg * g.prfMsg + c.hMsg * g.hMsg;
    }
}
