from typing import Dict, Any, List, Optional
from .parser import BytecodeParser

class LuaDecompiler:
    """
    Stage 9: Decompiler Engine
    Attempts to reconstruct readable Lua source code from parsed bytecode.
    This implementation performs structural analysis of prototypes and constants.
    """
    def __init__(self, bytecode: bytes, format_name: str, logger=None):
        self.parser = BytecodeParser(bytecode, format_name, logger)
        self.logger = logger
        self.indent_step = "    "

    def decompile(self) -> str:
        if not self.parser.parse_header():
            return "-- [Error] Failed to parse Lua header\n"
        
        root_proto = self.parser.parse_prototype()
        
        lines = []
        lines.append("-- LuaExtractor Pro - Decompiled Source")
        lines.append(f"-- Format: {self.parser.version}")
        if root_proto.get("source"):
            lines.append(f"-- Original Source: {root_proto['source']}")
        lines.append("\n")
        
        lines.append(self._process_proto(root_proto, 0))
        return "\n".join(lines)

    def _process_proto(self, proto: Dict[str, Any], level: int) -> str:
        indent = self.indent_step * level
        sub_indent = self.indent_step * (level + 1)
        lines = []

        # Function definition
        params = [f"arg{i}" for i in range(proto.get("num_params", 0))]
        if proto.get("is_vararg"):
            params.append("...")
        
        header = f"function({', '.join(params)})"
        if level == 0:
            # Root function is usually the global chunk
            lines.append(f"-- Global Chunk")
        
        # Nested Functions (Prototypes)
        for i, sub in enumerate(proto.get("prototypes", [])):
            lines.append(f"{indent}local function proto_{i}{self._process_proto(sub, level + 1).strip()}")
            lines.append(f"{indent}end\n")

        # Constants as local variable hints
        # Real decompilers map these to GETK or LOADK instructions
        constants = proto.get("constants", [])
        if constants:
            lines.append(f"{indent}-- Constants recovered:")
            for i, c in enumerate(constants):
                if isinstance(c, str):
                    lines.append(f"{indent}-- K[{i}] = \"{c}\"")
                else:
                    lines.append(f"{indent}-- K[{i}] = {repr(c)}")
            lines.append("")

        # Instructions / Logic Reconstruction
        # Note: Full opcode-to-Lua reconstruction is a massive task.
        # We provide a clean pseudo-code structure based on the parsed data.
        num_instr = len(proto.get("instructions", []))
        lines.append(f"{indent}-- Logic Summary: {num_instr} instructions, {len(proto.get('upvalues', []))} upvalues")
        
        # Placeholder for actual control flow graph (CFG) reconstruction
        lines.append(f"{indent}-- [Bytecode logic would be reconstructed here]")
        
        # Footer
        if level > 0:
            # For nested protos, we just return the body
            return "\n".join(lines)
        
        return "\n".join(lines)
