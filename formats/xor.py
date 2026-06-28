import os
import math
from typing import Optional, Tuple, List

class XORDecoder:
    """
    Stage 6 & 55: Smart Encryption Analyzer
    Supports standard, rolling, ADD/XOR, bit rotation, and custom transformations.
    """
    
    @staticmethod
    def decrypt(data: bytes, key: bytes) -> bytes:
        if not key: return data
        return bytes([data[i] ^ key[i % len(key)] for i in range(len(data))])

    @staticmethod
    def decrypt_rolling(data: bytes, key: int) -> bytes:
        """Implements rolling XOR often found in mobile game assets."""
        res = bytearray()
        last = key
        for b in data:
            val = b ^ (last & 0xFF)
            res.append(val)
            last = (last + val) & 0xFFFFFFFF
        return bytes(res)

    @staticmethod
    def decrypt_add_xor(data: bytes, add_val: int, xor_val: int) -> bytes:
        """Stage 55: ADD/XOR transformation."""
        return bytes([(b + add_val) ^ xor_val for b in data])

    @staticmethod
    def decrypt_rotate(data: bytes, n: int) -> bytes:
        """Stage 55: Bit rotation (ROR)."""
        return bytes([((b >> n) | (b << (8 - n))) & 0xFF for b in data])

    @staticmethod
    def heuristic_scan(data: bytes) -> Tuple[bool, Optional[bytes], Optional[str], Optional[dict]]:
        """
        Stage 55: Advanced heuristic encryption analysis.
        Detects possible encoding patterns and report them.
        """
        from config import Config
        if len(data) < 16: return False, None, None, None
        
        # Test standard signatures with various encryption patterns
        for name, sig in Config.SIGNATURES.items():
            # 1. Standard XOR
            key = bytes([data[i] ^ sig[i] for i in range(len(sig))])
            if all(data[i] ^ key[i % len(key)] == sig[i] for i in range(len(sig))):
                return True, key, name, {"type": "XOR"}
            
            # 2. ADD/XOR (Simple check for fixed values)
            for add_val in range(256):
                xor_val = (data[0] + add_val) ^ sig[0]
                if all((data[i] + add_val) ^ xor_val == sig[i] for i in range(len(sig))):
                    return True, bytes([add_val, xor_val]), name, {"type": "ADD_XOR", "add": add_val, "xor": xor_val}
            
            # 3. Bit Rotation
            for n in range(1, 8):
                if all(((data[i] >> n) | (data[i] << (8 - n))) & 0xFF == sig[i] for i in range(len(sig))):
                    return True, bytes([n]), name, {"type": "ROR", "bits": n}
                
        return False, None, None, None

    @staticmethod
    def analyze_entropy(data: bytes) -> float:
        """Stage 13: Basic entropy check to detect compressed or encrypted data."""
        if not data: return 0.0
        entropy = 0
        for x in range(256):
            p_x = data.count(x) / len(data)
            if p_x > 0:
                entropy += - p_x * math.log(p_x, 2)
        return entropy
