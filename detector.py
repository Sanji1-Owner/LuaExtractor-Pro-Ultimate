from formats.lua51 import Lua51Format
from formats.lua52 import Lua52Format
from formats.lua53 import Lua53Format
from formats.lua54 import Lua54Format
from formats.luas import LuaSFormat
from typing import Optional, Tuple, Any

class FormatDetector:
    """
    Stage 3 & 4: File Detection & Version Support
    Identifies Lua bytecode versions and provides confidence scores.
    """
    FORMATS = [
        Lua51Format,
        Lua52Format,
        Lua53Format,
        Lua54Format,
        LuaSFormat
    ]

    @staticmethod
    def detect(data: bytes) -> Tuple[Optional[Any], float]:
        best_format = None
        max_confidence = 0.0

        for fmt in FormatDetector.FORMATS:
            confidence = fmt.get_confidence(data)
            if confidence > max_confidence:
                max_confidence = confidence
                best_format = fmt
        
        return best_format, max_confidence

    @staticmethod
    def get_format_name(fmt: Any) -> str:
        if not fmt:
            return "UNKNOWN"
        # Return canonical name used by database (e.g., LUA51, LUA53)
        name = fmt.__name__.replace("Format", "").upper()
        return name
