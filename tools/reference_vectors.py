#!/usr/bin/env python3
from __future__ import annotations
import ctypes
import json
from pathlib import Path

lib = ctypes.CDLL("libgcrypt.so.20")
lib.gcry_check_version.restype = ctypes.c_char_p
lib.gcry_check_version(None)
lib.gcry_md_map_name.argtypes = [ctypes.c_char_p]
lib.gcry_md_map_name.restype = ctypes.c_int
ALG = lib.gcry_md_map_name(b"STRIBOG256")
if ALG == 0:
    raise RuntimeError("libgcrypt STRIBOG256 algorithm is unavailable")
lib.gcry_md_hash_buffer.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]

def gost256(data: bytes) -> bytes:
    out = (ctypes.c_ubyte * 32)()
    src = ctypes.create_string_buffer(data, len(data))
    lib.gcry_md_hash_buffer(ALG, out, src, len(data))
    return bytes(out)

def adrs(layer: int, tree: int, typ: int, keypair: int, a: int=0, b: int=0) -> bytes:
    return (layer.to_bytes(4, 'big') + tree.to_bytes(8, 'big') + typ.to_bytes(4, 'big') +
            keypair.to_bytes(4, 'big') + a.to_bytes(4, 'big') + b.to_bytes(4, 'big'))

def hsel(pkseed: bytes, a: bytes, salt: bytes, msg: bytes) -> bytes:
    return gost256(pkseed + bytes(32) + a + salt + msg)

def f(pkseed: bytes, a: bytes, msg: bytes) -> bytes:
    return gost256(pkseed + bytes(32) + a + msg)

def hnode(pkseed: bytes, a: bytes, left: bytes, right: bytes) -> bytes:
    return gost256(pkseed + bytes(32) + a + left + right)

def thl(pkseed: bytes, a: bytes, nodes: bytes) -> bytes:
    return gost256(pkseed + bytes(32) + a + nodes)

def thk(pkseed: bytes, a: bytes, roots: bytes) -> bytes:
    return gost256(pkseed + bytes(32) + a + roots)

pkseed = bytes.fromhex('11' * 32)
layer = 0
tree = 0x0102030405060708
keypair = 0x090a0b0c
msg = bytes.fromhex('22' * 32)
sel_adrs = adrs(layer, tree, 5, keypair)
valid_salt = None
valid_digest = None
for s in range(186731):
    salt = s.to_bytes(4, 'big')
    d = hsel(pkseed, sel_adrs, salt, msg)
    total = sum((b >> 4) + (b & 15) for b in d)
    if total == 480:
        valid_salt, valid_digest = salt, d
        break
if valid_salt is None:
    raise RuntimeError('No valid WOTS salt found within QApp max iteration limit')
invalid_salt = bytes(4)
invalid_digest = hsel(pkseed, sel_adrs, invalid_salt, msg)
invalid_sum = sum((b >> 4) + (b & 15) for b in invalid_digest)
chain_elements = b''.join(bytes([i]) * 32 for i in range(64))
chain_adrs = bytearray(adrs(layer, tree, 0, keypair))
recovered = []
for i in range(64):
    digit = (valid_digest[i // 2] >> 4) if (i % 2 == 0) else (valid_digest[i // 2] & 15)
    chain_adrs[20:24] = i.to_bytes(4, 'big')
    element = chain_elements[i*32:(i+1)*32]
    for step in range(digit, 15):
        chain_adrs[24:28] = step.to_bytes(4, 'big')
        element = f(pkseed, bytes(chain_adrs[:28]), element)
    recovered.append(element)
wots_pk_adrs = adrs(layer, tree, 1, keypair)
wots_leaf = thl(pkseed, wots_pk_adrs, b''.join(recovered))
xmss_leaf_index = 0x1234
xmss_sel_adrs = adrs(0, tree, 5, xmss_leaf_index)
xmss_salt = None
xmss_digest = None
for s in range(186731):
    salt = s.to_bytes(4, 'big')
    d = hsel(pkseed, xmss_sel_adrs, salt, msg)
    if sum((b >> 4) + (b & 15) for b in d) == 480:
        xmss_salt, xmss_digest = salt, d
        break
if xmss_salt is None:
    raise RuntimeError('No valid XMSS WOTS salt found')
xmss_elements = b''.join(bytes([i]) * 32 for i in range(64))
xmss_chain_adrs = bytearray(adrs(0, tree, 0, xmss_leaf_index))
xmss_recovered = []
for i in range(64):
    digit = (xmss_digest[i // 2] >> 4) if (i % 2 == 0) else (xmss_digest[i // 2] & 15)
    xmss_chain_adrs[20:24] = i.to_bytes(4, 'big')
    element = xmss_elements[i*32:(i+1)*32]
    for step in range(digit, 15):
        xmss_chain_adrs[24:28] = step.to_bytes(4, 'big')
        element = f(pkseed, bytes(xmss_chain_adrs), element)
    xmss_recovered.append(element)
xmss_leaf = thl(pkseed, adrs(0, tree, 1, xmss_leaf_index), b''.join(xmss_recovered))
xmss_root = xmss_leaf
for level in range(13):
    auth = bytes([0xa0 + level]) * 32
    ix = xmss_leaf_index >> (level + 1)
    a = adrs(0, tree, 2, 0, level + 1, ix)
    if ((xmss_leaf_index >> level) & 1) == 0:
        xmss_root = hnode(pkseed, a, xmss_root, auth)
    else:
        xmss_root = hnode(pkseed, a, auth, xmss_root)

rnd = bytes.fromhex('33' * 32)
pkroot = bytes.fromhex('22' * 32)
sig_s = bytes.fromhex('01020304')
full_message = b'Hypericum full verifier invalid fixture'
hmsg_input = rnd + bytes(32) + pkseed + pkroot + sig_s + full_message
lib.gcry_md_map_name.restype = ctypes.c_int
ALG512 = lib.gcry_md_map_name(b'STRIBOG512')
lib.gcry_md_hash_buffer.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
out512 = (ctypes.c_ubyte * 64)()
src512 = ctypes.create_string_buffer(hmsg_input, len(hmsg_input))
lib.gcry_md_hash_buffer(ALG512, out512, src512, len(hmsg_input))
hmsg_digest = bytes(out512)

fors_digest = bytes.fromhex('0123456789abcdef' * 4)
fors_sig = bytes((i * 13 + 7) & 255 for i in range(14 * 19 * 32))
fors_roots = []
for tree_no in range(14):
    bit_off = tree_no * 18
    leaf_idx = int.from_bytes(fors_digest, 'big') >> (256 - bit_off - 18) & ((1 << 18) - 1)
    abs_idx = tree_no * (1 << 18) + leaf_idx
    record_off = tree_no * 19 * 32
    secret = fors_sig[record_off:record_off+32]
    node_adrs = bytearray(adrs(0, 0x0102030405060708, 3, 0x090a0b0c, 0, abs_idx))
    node = f(pkseed, bytes(node_adrs), secret)
    node_idx = abs_idx
    for level in range(18):
        auth = fors_sig[record_off + (level+1)*32:record_off + (level+2)*32]
        node_idx >>= 1
        node_adrs[20:24] = (level+1).to_bytes(4, 'big')
        node_adrs[24:28] = node_idx.to_bytes(4, 'big')
        if ((leaf_idx >> level) & 1) == 0:
            node = hnode(pkseed, bytes(node_adrs), node, auth)
        else:
            node = hnode(pkseed, bytes(node_adrs), auth, node)
    fors_roots.append(node)
fors_pk = thk(pkseed, adrs(0, 0x0102030405060708, 4, 0x090a0b0c), b''.join(fors_roots))

result = {
    'description': 'Deterministic component-level test fixtures, not a complete QApp-generated key/signature KAT.',
    'wotsChainAddressNote': 'For each WOTS element i, ADRS.wots_hash.chain_address is set to i before the hash chain, matching QApp wotsc.c.',
    'hash': 'libgcrypt STRIBOG256, verified against QApp Streebog KAT values used in HypericumHashPrimitives tests',
    'pkSeed': pkseed.hex(),
    'layer': layer,
    'treeAddress': f'0x{tree:016x}',
    'keypairAddress': f'0x{keypair:08x}',
    'wots': {
        'message': msg.hex(),
        'salt': valid_salt.hex(),
        'hSelectDigest': valid_digest.hex(),
        'digitSum': 480,
        'invalidSalt': invalid_salt.hex(),
        'invalidDigest': invalid_digest.hex(),
        'invalidDigitSum': invalid_sum,
        'signatureElements': chain_elements.hex(),
        'expectedLeaf': wots_leaf.hex(),
    },
    'xmssLayer': {
        'leafIndex': xmss_leaf_index,
        'salt': xmss_salt.hex(),
        'hSelectDigest': xmss_digest.hex(),
        'signatureElements': xmss_elements.hex(),
        'authenticationNodesPattern': 'byte[level] = 0xa0 + level, repeated 32 times',
        'expectedWotsLeaf': xmss_leaf.hex(),
        'expectedXmssRoot': xmss_root.hex(),
    },
    'hMsg': {
        'rnd': rnd.hex(), 'pkRoot': pkroot.hex(), 'sigS': sig_s.hex(),
        'message': full_message.hex(), 'digest': hmsg_digest.hex(),
        'digestConditionPasses': ((hmsg_digest[31] & 0x0f) == 0 and hmsg_digest[32] == 0 and (hmsg_digest[33] & 0xfc) == 0),
    },
    'fors': {
        'digest': fors_digest.hex(),
        'signaturePattern': 'byte[i] = (i * 13 + 7) mod 256',
        'signatureLength': len(fors_sig),
        'expectedForsPublicKey': fors_pk.hex(),
        'treeIndices': [int.from_bytes(fors_digest, 'big') >> (256 - i*18 - 18) & ((1 << 18)-1) for i in range(14)],
    },
}
path = Path(__file__).resolve().parents[1] / 'test' / 'vectors' / 'component_vectors.json'
path.write_text(json.dumps(result, indent=2) + '\n')
print(f'Wrote {path.relative_to(Path(__file__).resolve().parents[1])}')
print(json.dumps(result, indent=2))
