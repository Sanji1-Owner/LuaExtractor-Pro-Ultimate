import re

class LuaCleaner:
    """
    Stage 29: Clean Lua Reconstruction Engine
    Implements code formatting, indentation restoration, and variable normalization.
    """
    @staticmethod
    def clean(source: str) -> str:
        if not source: return ""
        
        # 1. Basic formatting: Remove excessive whitespace
        source = re.sub(r'\n\s*\n', '\n\n', source)
        
        # 2. Variable Normalization (Rename temp variables like L0_1 to var_1)
        # Often decompilers produce L0, R0, etc.
        source = re.sub(r'([LR])(\d+)_(\d+)', r'var_\2_\3', source)
        source = re.sub(r'([LR])(\d+)', r'reg_\2', source)
        
        # 3. Indentation Restoration
        lines = source.splitlines()
        clean_lines = []
        indent_level = 0
        
        # Simple keywords that change indentation
        increase_keywords = {'if', 'while', 'for', 'function', 'do', 'repeat'}
        decrease_keywords = {'end', 'until'}
        middle_keywords = {'else', 'elseif'}
        
        for line in lines:
            line = line.strip()
            if not line:
                clean_lines.append("")
                continue
            
            # Decrease before printing for 'end'
            first_word = line.split()[0] if line.split() else ""
            if first_word in decrease_keywords or first_word in middle_keywords:
                indent_level = max(0, indent_level - 1)
            
            clean_lines.append("    " * indent_level + line)
            
            # Increase after printing
            last_word = line.split()[-1] if line.split() else ""
            if first_word in increase_keywords and last_word != 'end':
                # Note: This is a simplification, 'then' and 'do' are better indicators
                if 'then' in line or 'do' in line or 'function' in line:
                    indent_level += 1
            elif first_word in middle_keywords:
                indent_level += 1
                
        return "\n".join(clean_lines)
