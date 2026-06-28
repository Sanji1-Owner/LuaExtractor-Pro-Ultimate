from typing import List, Dict, Any, Optional
from .parser import BytecodeParser
from database import LuaDatabase

class LuaDisassembler:
    """
    Stage 8: Disassembler
    Converts parsed bytecode into human-readable opcode listings with constant resolution.
    Uses LuaDatabase for version-specific opcode naming.
    """
    def __init__(self, bytecode: bytes, format_name: str, logger=None):
        self.parser = BytecodeParser(bytecode, format_name, logger)
        self.logger = logger
        self.format_name = format_name

    def disassemble(self) -> str:
        if not self.parser.parse_header():
            return "-- [Error] Failed to parse Lua header"

        root_proto = self.parser.parse_prototype()
        
        output = []
        output.append("--- LuaExtractor Pro Disassembly ---")
        output.append(f"Format: {self.format_name}")
        output.append(f"Header: {self.parser.header}")
        output.append("-" * 40)
        
        output.append(self._format_proto(root_proto))
        return "\n".join(output)

    def _format_proto(self, proto: Dict[str, Any], level: int = 0) -> str:
        indent = "  " * level
        lines = []
        
        source = proto.get('source', 'unknown')
        lines.append(f"{indent}[Function] {source} ({proto.get('line_start')}-{proto.get('line_end')})")
        lines.append(f"{indent}  Params: {proto.get('num_params')}, Stack: {proto.get('max_stack')}, Upvalues: {len(proto.get('upvalues', []))}")
        
        # Constants
        if proto.get('constants'):
            lines.append(f"{indent}  Constants:")
            for i, c in enumerate(proto.get('constants', [])):
                lines.append(f"{indent}    K[{i}] = {repr(c)}")
            
        # Instructions (Stage 8)
        if proto.get('instructions'):
            lines.append(f"{indent}  Instructions:")
            for i, instr in enumerate(proto.get('instructions', [])):
                # Opcode Decoding
                opcode_num = instr & 0x3F 
                opname = LuaDatabase.get_opname(self.format_name, opcode_num)
                
                # Fields (Standard Lua 5.1-5.3 layout)
                a = (instr >> 6) & 0xFF
                c = (instr >> 14) & 0x1FF
                b = (instr >> 23) & 0x1FF
                bx = (instr >> 14) & 0x3FFFF
                sbx = bx - 131071
                
                instr_str = f"[{i:04d}] {instr:08X} | {opname:<10} A={a:<3}"
                if opname in ["JMP", "FORLOOP", "FORPREP"]:
                    instr_str += f" sBx={sbx}"
                elif "K" in opname or opname in ["CLOSURE"]:
                    instr_str += f" Bx={bx}"
                else:
                    instr_str += f" B={b:<3} C={c}"
                
                lines.append(f"{indent}    {instr_str}")

        # Local Variables
        if proto.get('locvars'):
            lines.append(f"{indent}  Locals:")
            for loc in proto['locvars']:
                lines.append(f"{indent}    {loc['name']} (PC {loc['startpc']} to {loc['endpc']})")

        # Nested Prototypes
        if proto.get('prototypes'):
            lines.append(f"{indent}  Sub-Functions:")
            for i, p in enumerate(proto['prototypes']):
                lines.append(f"{indent}  -- Prototype {i}")
                lines.append(self._format_proto(p, level + 1))
                
        return "\n".join(lines)
