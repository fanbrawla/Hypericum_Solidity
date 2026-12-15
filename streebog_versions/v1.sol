// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;


contract Streebog256 {
    bytes private constant SBOX = hex"FCEEDD11CF6E3116FBC4FADA23C5044DE977F0DB932E99BA1736F1BB14CD5FC1F918655AE25CEF21811C3C428B018E4F058402AEE36A8FA0060BED987FD4D31FEB342C51EAC848ABF22A68A2FD3ACECCB5700E56080C7612BF7213479CB75D8715A19629107B9AC7F391786F9D9EB2B13275193DFF358A7E6D54C680C3BD0D57DFF524A93EA843C9D779D6F67C22B903E00FECDE7A94B0BCDCE828504E330A4AA79760731E0062441AB83882649F2641AD454692275E552F8CA3A57D69D5953B0758B34086AC1DF730376BE488D9E789E11B83494C3FF8FE8D53AA90CAD88561207167A42D2B095BCB9B25D0BEE56C5259A674D2E6F4B4C0D166AFC2394B63B6";

    bytes private constant A_BYTES = hex"8e20faa72ba0b47047107ddd9b505a38ad08b0e0c3282d1cd8045870ef14980e6c022c38f90a4c073601161cf205268d1b8e0b0e798c13c883478b07b2468764a011d380818e8f405086e740ce47c9202843fd2067adea1014aff010bdd875080ad97808d06cb40405e23c0468365a028c711e02341b2d0146b60f011a83988e90dab52a387ae76f486dd4151c3dfdb924b86a840e90f0d2125c354207487869092e94218d243cba8a174a9ec8121e5d4585254f64090fa0accc9ca9328a89509d4df05d5f661451c0a878a0a1330aa660543c50de970553302a1e286fc58ca718150f14b9ec46dd0c84890ad27623e00642ca05693b9f700321658cba93c13886275df09ce8aaa8439da0784e745554afc0503c273aa42ad960281e9d1d5215e230140fc080298471180a8960409a42b60c05ca30204d215b068c651810a89e456c34887a3805b9ac361a443d1c8cd2561b0d22900e46692b838811480723ba9bcf4486248d9f5dc3e9224312c8c1a0effa11af0964ee50f97d86d98a327728e4fa2054a80b329c727d102a548b194e39b008152acb82279258048415eb419d492c024284fbaec0aa16012142f35760550b8e9e21f7a530a48b474f9ef5dc1870a6a56e2440598e3853dc371220a2471ca76e95091051ad0edd37c48a08a6d807e095624504536c8d70c431ac02a736c83862965601dd1b641c314b2b8ee083";

    bytes private constant C = hex"b1085bda1ecadae9ebcb2f81c0657c1f2f6a76432e45d016714eb88d7585c4fc4b7ce09192676901a2422a08a460d31505767436cc744d23dd806559f2a645076fa3b58aa99d2f1a4fe39d460f70b5d7f3feea720a232b9861d55e0f16b501319ab5176b12d699585cb561c2db0aa7ca55dda21bd7cbcd56e679047021b19bb7f574dcac2bce2fc70a39fc286a3d843506f15e5f529c1f8bf2ea7514b1297b7bd3e20fe490359eb1c1c93a376062db09c2b6f443867adb31991e96f50aba0ab2ef1fdfb3e81566d2f948e1a05d71e4dd488e857e335c3c7d9d721cad685e353fa9d72c82ed03d675d8b71333935203be3453eaa193e837f1220cbebc84e3d12e4bea6bacad4747999a3f410c6ca923637f151c1f1686104a359e35d7800fffbdbfcd1747253af5a3dfff00b723271a167a56a27ea9ea63f5601758fd7c6cfe57ae4faeae1d3ad3d96fa4c33b7a3039c02d66c4f95142a46c187f9ab49af08ec6cffaa6b71c9ab7b40af21f66c2bec6b6bf71c57236904f35fa68407a46647d6ef4c70e16eeaac5ec51ac86febf240954399ec6c7e6bf87c9d3473e33197a93c90992abc52d822c3706476983284a05043517454ca23c4af38886564d3a14d4939b1f5b424d93c9a703e7aa020c6e41414eb7f8719c36de1e89b4443b4ddbc49af4892bcb929b069069d18d2bd1a5c42f36acc2355951a8d9a47f0dd4bf02e71e378f5a541631229b944c9ad8ec165fde3a7d3a1b258942243cd955b7e00d0984800a440bdbb2ceb17b2b8a9aa6079c540e38dc92cb1f2a607261445183235adbabbedea680056f52382ae548b2e4f3f38941e71cff8a78db1fffe18a1b3361039fe76702af69334b7a1e6c303b7652f43698fad1153bb6c374b4c7fb98459ced7bcd9ed0efc889fb3002c6cd635afe94d8fa6bbbebab076120018021148466798a1d71efea48b9caefbacd1d7d476e98dea2594ac06fd85d6bcaa4cd81f32d1b378ee767f11631bad21380b00449b17acda43c32bcdf1d77f82012d430219f9b5d80ef9d1891cc86e71da4aa88e12852faf417d5d9b21b9948bc924af11bd720";

    function hash(bytes memory message) public pure returns (bytes32) {
        bytes memory h = new bytes(64);
        for (uint256 i = 0; i < 64; i++) {
            h[i] = 0x01;
        }

        bytes memory N = new bytes(64);
        bytes memory Sigma = new bytes(64);

        uint256 pos = 0;

        while (message.length - pos >= 64) {
            bytes memory blockData = _slice(message, pos, 64);

            h = _gN(h, N, blockData);
            N = _add512(N, _uintToBytes64(512));
            Sigma = _add512(Sigma, blockData);

            pos += 64;
        }

        uint256 remaining = message.length - pos;
        bytes memory lastBlock = new bytes(64);

        for (uint256 i = 0; i < remaining; i++) {
            lastBlock[64 - remaining + i] = message[pos + i];
        }
        lastBlock[63 - remaining] = 0x01;

        h = _gN(h, N, lastBlock);
        N = _add512(N, _uintToBytes64(remaining * 8));
        Sigma = _add512(Sigma, lastBlock);

        bytes memory zeroN = new bytes(64);
        h = _gN(h, zeroN, N);
        h = _gN(h, zeroN, Sigma);

        bytes32 result;
        for (uint256 i = 0; i < 32; i++) {
            result = (result << 8) | bytes32(uint256(uint8(h[i])));
        }

        return result;
    }

    function debug_initialH() public pure returns (bytes memory) {
        bytes memory h = new bytes(64);
        for (uint256 i = 0; i < 64; i++) {
            h[i] = 0x01;
        }
        return h;
    }

    function debug_initialK() public pure returns (bytes memory) {
        bytes memory h = new bytes(64);
        for (uint256 i = 0; i < 64; i++) {
            h[i] = 0x01;
        }
        bytes memory N = new bytes(64);
        return _LPS(_xor64(h, N));
    }

    function debug_S(bytes memory input) public pure returns (bytes memory) {
        return _S(input);
    }

    function debug_P(bytes memory input) public pure returns (bytes memory) {
        return _P(input);
    }

    function debug_L(bytes memory input) public pure returns (bytes memory) {
        return _L(input);
    }

    function debug_K(
        bytes memory h,
        bytes memory N
    ) public pure returns (bytes memory) {
        require(h.length == 64 && N.length == 64, "invalid 512-bit input");
        return _LPS(_xor64(h, N));
    }

    function debug_Eround(
        bytes memory state,
        bytes memory K,
        uint256 round
    ) public pure returns (bytes memory, bytes memory) {
        require(state.length == 64 && K.length == 64, "invalid 512-bit input");
        require(round < 12, "round out of range");

        bytes memory state2 = _LPS(_xor64(state, K));
        bytes memory K2 = _LPS(_xor64(K, _slice(C, round * 64, 64)));

        return (state2, K2);
    }

    function _gN(
        bytes memory h,
        bytes memory N,
        bytes memory m
    ) internal pure returns (bytes memory) {
        bytes memory K = _LPS(_xor64(h, N));
        bytes memory state = m;

        for (uint256 i = 0; i < 12; i++) {
            state = _LPS(_xor64(state, K));
            K = _LPS(_xor64(K, _slice(C, i * 64, 64)));
        }

        bytes memory encrypted = _xor64(state, K);
        return _xor64(_xor64(encrypted, h), m);
    }

    function _LPS(bytes memory blockData) internal pure returns (bytes memory) {
        return _L(_P(_S(blockData)));
    }

    function _S(bytes memory blockData) internal pure returns (bytes memory) {
        require(blockData.length == 64, "S expects 64 bytes");

        bytes memory out = new bytes(64);
        for (uint256 i = 0; i < 64; i++) {
            out[i] = SBOX[uint8(blockData[i])];
        }
        return out;
    }

    function _P(bytes memory blockData) internal pure returns (bytes memory) {
        require(blockData.length == 64, "P expects 64 bytes");

        bytes memory out = new bytes(64);
        for (uint256 i = 0; i < 8; i++) {
            for (uint256 j = 0; j < 8; j++) {
                out[j * 8 + i] = blockData[i * 8 + j];
            }
        }
        return out;
    }

    function _L(
        bytes memory blockData
    ) internal pure returns (bytes memory out) {
        require(blockData.length == 64, "L expects 64 bytes");

        out = new bytes(64);
        bytes memory a = A_BYTES;

        assembly {
            let aPtr := add(a, 32)
            let blockPtr := add(blockData, 32)
            let outPtr := add(out, 32)

            for { let i := 0 } lt(i, 8) { i := add(i, 1) } {
                let val := shr(192, mload(add(blockPtr, mul(i, 8))))
                let res := 0

                for { let j := 0 } lt(j, 64) { j := add(j, 1) } {
                    if and(shr(j, val), 1) {
                        let idx := sub(63, j)
                        res := xor(
                            res,
                            shr(192, mload(add(aPtr, mul(idx, 8))))
                        )
                    }
                }

                for { let k := 0 } lt(k, 8) { k := add(k, 1) } {
                    mstore8(
                        add(outPtr, add(mul(i, 8), k)),
                        byte(k, shl(192, res))
                    )
                }
            }
        }
    }

    function _xor64(
        bytes memory a,
        bytes memory b
    ) internal pure returns (bytes memory out) {
        require(a.length == 64 && b.length == 64, "xor expects 64 bytes");

        out = new bytes(64);
        for (uint256 i = 0; i < 64; i++) {
            out[i] = bytes1(uint8(a[i]) ^ uint8(b[i]));
        }
    }

    function _add512(
        bytes memory a,
        bytes memory b
    ) internal pure returns (bytes memory out) {
        require(a.length == 64 && b.length == 64, "add expects 64 bytes");

        out = new bytes(64);
        uint256 carry = 0;

        for (uint256 i = 0; i < 64; i++) {
            uint256 idx = 63 - i;

            uint256 sum =
                uint256(uint8(a[idx])) +
                uint256(uint8(b[idx])) +
                carry;

            out[idx] = bytes1(uint8(sum & 0xff));
            carry = sum >> 8;
        }
    }

    function _uintToBytes64(
        uint256 value
    ) internal pure returns (bytes memory out) {
        out = new bytes(64);

        for (uint256 i = 0; i < 32; i++) {
            out[63 - i] = bytes1(uint8(value >> (8 * i)));
        }
    }

    function _slice(
        bytes memory data,
        uint256 start,
        uint256 length
    ) internal pure returns (bytes memory out) {
        require(start <= data.length, "slice start out of bounds");
        require(length <= data.length - start, "slice length out of bounds");

        out = new bytes(length);
        for (uint256 i = 0; i < length; i++) {
            out[i] = data[start + i];
        }
    }

    function debug_tableLengths()
        public
        pure
        returns (uint256 sboxLength, uint256 aLength, uint256 cLength)
    {
        return (SBOX.length, A_BYTES.length, C.length);
    }
}
