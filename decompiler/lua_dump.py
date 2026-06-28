from .parser import BytecodeParser
from .disassembler import LuaDisassembler
from .decompiler import LuaDecompiler

class LuaDump:
    """
    Helper wrapper for the LuaExtractor analysis suite.
    Unifies parser, disassembler, and decompiler into a single interface.
    """
    def __init__(self, data: bytes, version: str, logger=None):
        self.data = data
        self.version = version
        self.logger = logger
        self.parser = BytecodeParser(data, version, logger)

    def analyze(self):
        if not self.parser.parse_header():
            return None
        return self.parser.parse_prototype()

    def get_disassembly(self) -> str:
        dis = LuaDisassembler(self.data, self.version, self.logger)
        return dis.disassemble()

    def get_source(self) -> str:
        dec = LuaDecompiler(self.data, self.version, self.logger)
        return dec.decompile()
