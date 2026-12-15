// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

contract Streebog256 {
    bytes private constant SBOX = hex"FCEEDD11CF6E3116FBC4FADA23C5044DE977F0DB932E99BA1736F1BB14CD5FC1F918655AE25CEF21811C3C428B018E4F058402AEE36A8FA0060BED987FD4D31FEB342C51EAC848ABF22A68A2FD3ACECCB5700E56080C7612BF7213479CB75D8715A19629107B9AC7F391786F9D9EB2B13275193DFF358A7E6D54C680C3BD0D57DFF524A93EA843C9D779D6F67C22B903E00FECDE7A94B0BCDCE828504E330A4AA79760731E0062441AB83882649F2641AD454692275E552F8CA3A57D69D5953B0758B34086AC1DF730376BE488D9E789E11B83494C3FF8FE8D53AA90CAD88561207167A42D2B095BCB9B25D0BEE56C5259A674D2E6F4B4C0D166AFC2394B63B6";
    bytes private constant A_BYTES = hex"8e20faa72ba0b47047107ddd9b505a38ad08b0e0c3282d1cd8045870ef14980e6c022c38f90a4c073601161cf205268d1b8e0b0e798c13c883478b07b2468764a011d380818e8f405086e740ce47c9202843fd2067adea1014aff010bdd875080ad97808d06cb40405e23c0468365a028c711e02341b2d0146b60f011a83988e90dab52a387ae76f486dd4151c3dfdb924b86a840e90f0d2125c354207487869092e94218d243cba8a174a9ec8121e5d4585254f64090fa0accc9ca9328a89509d4df05d5f661451c0a878a0a1330aa660543c50de970553302a1e286fc58ca718150f14b9ec46dd0c84890ad27623e00642ca05693b9f700321658cba93c13886275df09ce8aaa8439da0784e745554afc0503c273aa42ad960281e9d1d5215e230140fc080298471180a8960409a42b60c05ca30204d215b068c651810a89e456c34887a3805b9ac361a443d1c8cd2561b0d22900e46692b838811480723ba9bcf4486248d9f5dc3e9224312c8c1a0effa11af0964ee50f97d86d98a327728e4fa2054a80b329c727d102a548b194e39b008152acb82279258048415eb419d492c024284fbaec0aa16012142f35760550b8e9e21f7a530a48b474f9ef5dc1870a6a56e2440598e3853dc371220a2471ca76e95091051ad0edd37c48a08a6d807e095624504536c8d70c431ac02a736c83862965601dd1b641c314b2b8ee083";
    bytes private constant C = hex"b1085bda1ecadae9ebcb2f81c0657c1f2f6a76432e45d016714eb88d7585c4fc4b7ce09192676901a2422a08a460d31505767436cc744d23dd806559f2a645076fa3b58aa99d2f1a4fe39d460f70b5d7f3feea720a232b9861d55e0f16b501319ab5176b12d699585cb561c2db0aa7ca55dda21bd7cbcd56e679047021b19bb7f574dcac2bce2fc70a39fc286a3d843506f15e5f529c1f8bf2ea7514b1297b7bd3e20fe490359eb1c1c93a376062db09c2b6f443867adb31991e96f50aba0ab2ef1fdfb3e81566d2f948e1a05d71e4dd488e857e335c3c7d9d721cad685e353fa9d72c82ed03d675d8b71333935203be3453eaa193e837f1220cbebc84e3d12e4bea6bacad4747999a3f410c6ca923637f151c1f1686104a359e35d7800fffbdbfcd1747253af5a3dfff00b723271a167a56a27ea9ea63f5601758fd7c6cfe57ae4faeae1d3ad3d96fa4c33b7a3039c02d66c4f95142a46c187f9ab49af08ec6cffaa6b71c9ab7b40af21f66c2bec6b6bf71c57236904f35fa68407a46647d6ef4c70e16eeaac5ec51ac86febf240954399ec6c7e6bf87c9d3473e33197a93c90992abc52d822c3706476983284a05043517454ca23c4af38886564d3a14d4939b1f5b424d93c9a703e7aa020c6e41414eb7f8719c36de1e89b4443b4ddbc49af4892bcb929b069069d18d2bd1a5c42f36acc2355951a8d9a47f0dd4bf02e71e378f5a541631229b944c9ad8ec165fde3a7d3a1b258942243cd955b7e00d0984800a440bdbb2ceb17b2b8a9aa6079c540e38dc92cb1f2a607261445183235adbabbedea680056f52382ae548b2e4f3f38941e71cff8a78db1fffe18a1b3361039fe76702af69334b7a1e6c303b7652f43698fad1153bb6c374b4c7fb98459ced7bcd9ed0efc889fb3002c6cd635afe94d8fa6bbbebab076120018021148466798a1d71efea48b9caefbacd1d7d476e98dea2594ac06fd85d6bcaa4cd81f32d1b378ee767f11631bad21380b00449b17acda43c32bcdf1d77f82012d430219f9b5d80ef9d1891cc86e71da4aa88e12852faf417d5d9b21b9948bc924af11bd720";

    bytes private constant L4_TABLE = hex"0000000000000000d8045870ef14980ead08b0e0c3282d1c750ce8902c3cb51247107ddd9b505a389f1425ad7444c236ea18cd3d58787724321c954db76cef2a8e20faa72ba0b4705624a2d7c4b42c7e23284a47e888996cfb2c1237079c0162c930877ab0f0ee481134df0a5fe476466438379a73d8c354bc3c6fea9ccc5b5a000000000000000083478b07b24687641b8e0b0e798c13c898c98009cbca94ac3601161cf205268db5469d1b4043a1e92d8f1d128b893545aec8961539cfb2216c022c38f90a4c07ef45a73f4b4ccb63778c273680865fcff4cbac3132c0d8ab5a033a240b0f6a8ad944b123b949edee418d312a72837942c2caba2dc0c5fe26000000000000000014aff010bdd875082843fd2067adea103cec0d30da759f185086e740ce47c92044291750739fbc2878c51a60a9ea23306c6aea7014325638a011d380818e8f40b4be23903c56fa4888522ea0e62365509cfddeb05bfb1058f09734c04fc94660e438c4d0f2113368d8d4c9e02864ac70cc7b39f095bcd978000000000000000046b60f011a83988e8c711e02341b2d01cac711032e98b58f05e23c0468365a024354330572b5c28c899322065c2d7703cf252d0746aeef8d0ad97808d06cb4044c6f7709caef2c8a86a8660ae4779905c01e690bfef4018b0f3b440cb85aee06498d4b0da2d97688834a5a0e8c41c307c5fc550f96c25b890000000000000000125c35420748786924b86a840e90f0d236e45fc609d888bb486dd4151c3dfdb95a31e1571b7585d06cd5be9112ad0d6b7e898bd315e5750290dab52a387ae76f828680683f329f06b462dfae36ea17bda63eeaec31a26fd4d8b7613f24471ad6caeb547d230f62bffc0f0bbb2ad7ea04ee533ef92d9f926d0000000000000000accc9ca9328a89504585254f64090fa0e949b9e6568386f08a174a9ec8121e5d26dbd637fa98970dcf926fd1ac1b11fd635ef3789e9198ad092e94218d243cbaa5e20888bfaeb5ea4cabb16ee92d331ae0672dc7dba7ba4a8339debf453622e72ff5421677bcabb7c6bcfbf0213f2d476a70675913b5a4170000000000000000302a1e286fc58ca760543c50de970553507e2278b15289f4c0a878a0a1330aa6f0826688cef68601a0fc44f07fa40ff590d65ad8106183529d4df05d5f661451ad67ee7530a398f6fd19cc0d81f11102cd33d225ee349da55de588fdfe551ef76dcf96d5919092503db1b4ad20c21ba40d9baa854f07970300000000000000000321658cba93c1380642ca05693b9f700563af89d3a85e480c84890ad27623e00fa5ec8668e5e2d80ac6430fbb4dbc9009e7268301de7da818150f14b9ec46dd1b346a98037f87e51e57c511d0d7d9ad1d76a09d6a4418951491861e6b9a653d17b0e392d109a40512d34c1b02a1fa4d11f22997b8323b750000000000000000d960281e9d1d5215afc0503c273aa42a76a07822ba27f63f439da0784e7455549afd8866d3690741ec5df044694ef17e353dd85af453a36b86275df09ce8aaa85f4775ee01f5f8bd29e70dccbbd20e82f08725d226cf5c97c5bafd88d29cfffc1cdad5964f81ade96a7aadb4f5a65bd6b31a85aa68bb09c300000000000000005b068c651810a89eb60c05ca30204d21ed0a89af2830e5bf71180a8960409a422a1e86ec785032dcc7140f435060d7639c12832648707ffde230140fc0802984b936986ad890811a543c11c5f0a064a50f3a9da0e8b0cc3b93281e86a0c0b3c6c82e92e3b8d01b5825241b4c90e0fee77e22972988f0567900000000000000002b838811480723ba561b0d22900e46697d988533d80965d3ac361a443d1c8cd287b59255751baf68fa2d1766ad12cabbd1ae9f77e515e901456c34887a3805b96eefbc99323f2603137739aaea3643d038f4b1bba231606ae95a2ecc4724896bc2d9a6dd0f23aad1bf4123eed72acf0294c2abff9f2decb80000000000000000f97d86d98a327728effa11af0964ee501687977683569978c3e9224312c8c1a03a94a49a98fab6882c1333ec1bac2ff0d56eb535919e58d89bcf4486248d9f5d62b2c25faebfe875743555292de9710d8d48d3f0a7db0625582666c536455efda15be01cbc7729d5b7dc776a3f21b0ad4ea1f1b3b513c78500000000000000009258048415eb419d39b008152acb8227abe80c913f20c3ba727d102a548b194ee02514ae416058d34bcd183f7e409b69d9951cbb6babdaf4e4fa2054a80b329c76a224d0bde07301dd4a284182c0b0bb4f122cc5972bf1269687307efc802bd204df34fae96b6a4faf37386bd64ba9f53d6f3cefc3a0e8680000000000000000a48b474f9ef5dc18550b8e9e21f7a530f180c9d1bf027928aa16012142f357600e9d466edc068b78ff1d8fbf6304f2505b96c8f0fdf12e48492c024284fbaec0eda7450d1a0e72d81c278cdca50c0bf0b8accb933bf9d7e8e33a0363c608f9a047b1442c58fd25b8b6318dfde7ff5c9012bacab2790a808800000000000000000edd37c48a08a6d81ca76e95091051ad127a59518318f7753853dc371220a247368eebf39828049f24f4b2a21b30f3ea2a2985669138553270a6a56e2440598e7e7b92aaae48ff566c01cbfb2d50082362dcfc3fa758aefb48f579593660fbc946284e9dbc685d11545217cc3f70aa645a8f2008b5780cbc0000000000000000641c314b2b8ee083c83862965601dd1bac2453dd7d8f3d988d70c431ac02a736e96cf57a878c47b54548a6a7fa037a2d215497ecd18d9aae07e095624504536c63fca4296e8ab3efcfd8f7f413058e77abc4c6bf388b6ef48a905153e906f45aee8c6018c28814d942a833c5bf07294126b4028e9489c9c2";

    struct Workspace {
        bytes sbox;
        bytes l4;
        bytes constants;
        bytes keyA;
        bytes keyB;
        bytes stateA;
        bytes stateB;
    }

    function hash(bytes calldata message) external pure returns (bytes32 result) {
        bytes memory h = new bytes(64);
        bytes memory n = new bytes(64);
        bytes memory sigma = new bytes(64);
        bytes memory blockData = new bytes(64);
        bytes memory zero = new bytes(64);

        Workspace memory w;
        w.sbox = SBOX;
        w.l4 = L4_TABLE;
        w.constants = C;
        w.keyA = new bytes(64);
        w.keyB = new bytes(64);
        w.stateA = new bytes(64);
        w.stateB = new bytes(64);

        assembly ("memory-safe") {
            let hp := add(h, 32)
            mstore(hp, 0x0101010101010101010101010101010101010101010101010101010101010101)
            mstore(add(hp, 32), 0x0101010101010101010101010101010101010101010101010101010101010101)
        }

        uint256 pos = 0;
        uint256 messageLength = message.length;

        while (messageLength - pos >= 64) {
            assembly ("memory-safe") {
                calldatacopy(add(blockData, 32), add(message.offset, pos), 64)
            }

            _gNInto(h, n, blockData, h, w);
            _addSmall512(n, 512);
            _add512InPlace(sigma, blockData);
            unchecked { pos += 64; }
        }

        uint256 remaining = messageLength - pos;
        assembly ("memory-safe") {
            let bp := add(blockData, 32)
            mstore(bp, 0)
            mstore(add(bp, 32), 0)
            calldatacopy(add(bp, sub(64, remaining)), add(message.offset, pos), remaining)
            mstore8(add(bp, sub(63, remaining)), 1)
        }

        _gNInto(h, n, blockData, h, w);
        _addSmall512(n, remaining * 8);
        _add512InPlace(sigma, blockData);

        _gNInto(h, zero, n, h, w);
        _gNInto(h, zero, sigma, h, w);

        assembly ("memory-safe") {
            result := mload(add(h, 32))
        }
    }

    function _lpsXor(
        bytes memory x,
        bytes memory y,
        uint256 yOffset,
        bytes memory out,
        bytes memory sbox,
        bytes memory l4
    ) private pure {
        assembly ("memory-safe") {
            let xp := add(x, 32)
            let yp := add(add(y, 32), yOffset)
            let op := add(out, 32)
            let sp := add(sbox, 32)
            let tp := add(l4, 32)

            let x0 := mload(xp)
            let x1 := mload(add(xp, 32))
            let y0 := mload(yp)
            let y1 := mload(add(yp, 32))

            let out0 := 0
            let out1 := 0

            for { let i := 0 } lt(i, 8) { i := add(i, 1) } {
                let lane := 0

                for { let j := 0 } lt(j, 8) { j := add(j, 1) } {

                    let bytePos := add(mul(and(j, 3), 8), i)
                    let xWord := x0
                    let yWord := y0
                    if iszero(lt(j, 4)) {
                        xWord := x1
                        yWord := y1
                    }
                    let xByte := byte(bytePos, xWord)
                    let yByte := byte(bytePos, yWord)
                    let v := xor(xByte, yByte)
                    let s := byte(and(v, 31), mload(add(sp, and(v, not(31)))))

                    let hi := shr(4, s)
                    let lo := and(s, 15)

                    let hiOff := add(mul(j, 256), mul(hi, 8))
                    let loOff := add(mul(j, 256), add(128, mul(lo, 8)))

                    let hiWord := mload(add(tp, and(hiOff, not(31))))
                    let loWord := mload(add(tp, and(loOff, not(31))))
                    let hiPart := and(shr(sub(192, mul(8, and(hiOff, 31))), hiWord), 0xffffffffffffffff)
                    let loPart := and(shr(sub(192, mul(8, and(loOff, 31))), loWord), 0xffffffffffffffff)

                    lane := xor(lane, xor(hiPart, loPart))
                }

                let shift := mul(64, sub(3, and(i, 3)))
                let packed := shl(shift, lane)
                switch lt(i, 4)
                case 1 { out0 := or(out0, packed) }
                default { out1 := or(out1, packed) }
            }

            mstore(op, out0)
            mstore(add(op, 32), out1)
        }
    }

    function _gNInto(
        bytes memory h,
        bytes memory n,
        bytes memory m,
        bytes memory out,
        Workspace memory w
    ) private pure {
        _lpsXor(h, n, 0, w.keyA, w.sbox, w.l4);
        _copy64(m, w.stateA);

        bytes memory keyCurrent = w.keyA;
        bytes memory keyNext = w.keyB;
        bytes memory stateCurrent = w.stateA;
        bytes memory stateNext = w.stateB;

        for (uint256 i = 0; i < 12; ) {
            _lpsXor(stateCurrent, keyCurrent, 0, stateNext, w.sbox, w.l4);
            _lpsXor(keyCurrent, w.constants, i * 64, keyNext, w.sbox, w.l4);

            bytes memory tempState = stateCurrent;
            stateCurrent = stateNext;
            stateNext = tempState;

            bytes memory tempKey = keyCurrent;
            keyCurrent = keyNext;
            keyNext = tempKey;

            unchecked { ++i; }
        }

        assembly ("memory-safe") {
            let op := add(out, 32)
            let sp := add(stateCurrent, 32)
            let kp := add(keyCurrent, 32)
            let hp := add(h, 32)
            let mp := add(m, 32)

            mstore(op, xor(xor(mload(sp), mload(kp)), xor(mload(hp), mload(mp))))
            mstore(add(op, 32), xor(xor(mload(add(sp, 32)), mload(add(kp, 32))), xor(mload(add(hp, 32)), mload(add(mp, 32)))))
        }
    }

    function _copy64(bytes memory src, bytes memory dst) private pure {
        assembly ("memory-safe") {
            let sp := add(src, 32)
            let dp := add(dst, 32)
            mstore(dp, mload(sp))
            mstore(add(dp, 32), mload(add(sp, 32)))
        }
    }

    function _add512InPlace(bytes memory a, bytes memory b) private pure {
        assembly ("memory-safe") {
            let ap := add(a, 32)
            let bp := add(b, 32)
            let alo := mload(add(ap, 32))
            let blo := mload(add(bp, 32))
            let lo := add(alo, blo)
            let carry := lt(lo, alo)
            mstore(add(ap, 32), lo)
            mstore(ap, add(add(mload(ap), mload(bp)), carry))
        }
    }

    function _addSmall512(bytes memory a, uint256 value) private pure {
        assembly ("memory-safe") {
            let ap := add(a, 32)
            let oldLo := mload(add(ap, 32))
            let newLo := add(oldLo, value)
            let carry := lt(newLo, oldLo)
            mstore(add(ap, 32), newLo)
            mstore(ap, add(mload(ap), carry))
        }
    }

    function debug_initialH() public pure returns (bytes memory) {
        bytes memory h = new bytes(64);
        for (uint256 i = 0; i < 64; i++) h[i] = 0x01;
        return h;
    }

    function debug_initialK() public pure returns (bytes memory) {
        bytes memory h = new bytes(64);
        for (uint256 i = 0; i < 64; i++) h[i] = 0x01;
        bytes memory n = new bytes(64);
        return _LPS(_xor64(h, n));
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

    function debug_LPS_fast(bytes memory input) public pure returns (bytes memory) {
        require(input.length == 64, "LPS expects 64 bytes");
        bytes memory zero = new bytes(64);
        bytes memory out = new bytes(64);
        bytes memory sbox = SBOX;
        bytes memory l4 = L4_TABLE;
        _lpsXor(input, zero, 0, out, sbox, l4);
        return out;
    }

    function debug_K(bytes memory h, bytes memory n) public pure returns (bytes memory) {
        require(h.length == 64 && n.length == 64, "invalid 512-bit input");
        return _LPS(_xor64(h, n));
    }

    function debug_Eround(
        bytes memory state,
        bytes memory k,
        uint256 round
    ) public pure returns (bytes memory, bytes memory) {
        require(state.length == 64 && k.length == 64, "invalid 512-bit input");
        require(round < 12, "round out of range");
        bytes memory state2 = _LPS(_xor64(state, k));
        bytes memory k2 = _LPS(_xor64(k, _slice(C, round * 64, 64)));
        return (state2, k2);
    }

    function debug_tableLengths() public pure returns (uint256, uint256, uint256) {
        return (SBOX.length, A_BYTES.length, C.length);
    }

    function _LPS(bytes memory blockData) internal pure returns (bytes memory) {
        return _L(_P(_S(blockData)));
    }

    function _S(bytes memory blockData) internal pure returns (bytes memory) {
        require(blockData.length == 64, "S expects 64 bytes");
        bytes memory out = new bytes(64);
        for (uint256 i = 0; i < 64; i++) out[i] = SBOX[uint8(blockData[i])];
        return out;
    }

    function _P(bytes memory blockData) internal pure returns (bytes memory) {
        require(blockData.length == 64, "P expects 64 bytes");
        bytes memory out = new bytes(64);
        for (uint256 i = 0; i < 8; i++) {
            for (uint256 j = 0; j < 8; j++) out[j * 8 + i] = blockData[i * 8 + j];
        }
        return out;
    }

    function _L(bytes memory blockData) internal pure returns (bytes memory out) {
        require(blockData.length == 64, "L expects 64 bytes");
        out = new bytes(64);
        bytes memory a = A_BYTES;
        assembly ("memory-safe") {
            let aPtr := add(a, 32)
            let blkPtr := add(blockData, 32)
            let outPtr := add(out, 32)
            for { let i := 0 } lt(i, 8) { i := add(i, 1) } {
                let val := shr(192, mload(add(blkPtr, mul(i, 8))))
                let res := 0
                for { let j := 0 } lt(j, 64) { j := add(j, 1) } {
                    let bit := and(shr(j, val), 1)
                    let idx := sub(63, j)
                    let coeff := shr(192, mload(add(aPtr, mul(idx, 8))))
                    res := xor(res, and(coeff, sub(0, bit)))
                }
                for { let k := 0 } lt(k, 8) { k := add(k, 1) } {
                    mstore8(add(outPtr, add(mul(i, 8), k)), byte(k, shl(192, res)))
                }
            }
        }
    }

    function _xor64(bytes memory a, bytes memory b) internal pure returns (bytes memory out) {
        require(a.length == 64 && b.length == 64, "xor expects 64 bytes");
        out = new bytes(64);
        assembly ("memory-safe") {
            let ap := add(a, 32)
            let bp := add(b, 32)
            let op := add(out, 32)
            mstore(op, xor(mload(ap), mload(bp)))
            mstore(add(op, 32), xor(mload(add(ap, 32)), mload(add(bp, 32))))
        }
    }

    function _slice(bytes memory data, uint256 start, uint256 length) internal pure returns (bytes memory out) {
        require(start <= data.length, "slice start out of bounds");
        require(length <= data.length - start, "slice length out of bounds");
        out = new bytes(length);
        for (uint256 i = 0; i < length; i++) out[i] = data[start + i];
    }
}
