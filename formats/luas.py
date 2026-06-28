import struct

class LuaSFormat:
    """
    LuaS is a common header for secured or modified Lua bytecode in mobile games.
    Often contains additional metadata or encrypted sections.
    """
    SIGNATURE = b"LuaS"
    
    @staticmethod
    def validate(header: bytes) -> bool:
        return header.startswith(LuaSFormat.SIGNATURE)

    @staticmethod
    def parse_metadata(data: bytes) -> dict:
        metadata = {
            "type": "LuaS (Secured)",
            "version": "Unknown",
            "secure_flag": False
        }
        
        if len(data) >= 8:
            # Common pattern: LuaS followed by 4-byte version or flags
            metadata["version_code"] = struct.unpack("<I", data[4:8])[0]
            metadata["secure_flag"] = True
            
        return metadata

    @staticmethod
    def get_confidence(data: bytes) -> float:
        if LuaSFormat.validate(data):
            return 1.0
        # Partial match or obfuscated LuaS detection could go here
        return 0.0
