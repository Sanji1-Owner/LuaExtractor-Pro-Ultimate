class Lua53Format:
    SIGNATURE = b"\x1bLua\x53"
    
    @staticmethod
    def validate(header: bytes) -> bool:
        return header.startswith(Lua53Format.SIGNATURE)

    @staticmethod
    def parse_metadata(data: bytes) -> dict:
        if len(data) < 12:
            return {}
        return {
            "version": "5.3",
            "format": data[4],
            "endian": "little" if data[5] == 1 else "big",
            "int_size": data[6],
            "size_t_size": data[7],
            "instr_size": data[8],
            "lua_number_size": data[9],
            "integral": data[10]
        }

    @staticmethod
    def get_confidence(data: bytes) -> float:
        return 1.0 if Lua53Format.validate(data) else 0.0
