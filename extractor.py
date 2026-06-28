import os
import zipfile
import io
from typing import Optional, Dict, Any
from logger import LuaLogger
from formats.xor import XORDecoder

class LuaExtractor:
    """
    Stage 1 & 2: Professional Binary Carving Engine
    Stage 11: Memory scanning support
    Handles high-precision extraction from huge files, memory dumps, and nested containers.
    Supports on-the-fly decryption and exact byte range carving.
    """
    def __init__(self, output_root: str, logger: LuaLogger):
        self.output_root = output_root
        self.extracted_dir = os.path.join(output_root, "extracted")
        self.logger = logger
        
        if not os.path.exists(self.extracted_dir):
            try:
                os.makedirs(self.extracted_dir, exist_ok=True)
            except PermissionError:
                # Fallback for restricted Android environments
                self.extracted_dir = "extracted"
                os.makedirs(self.extracted_dir, exist_ok=True)

    def extract_from_source(self, item: Dict[str, Any]) -> Optional[bytes]:
        """
        Extracts raw bytecode data from the source (file or container).
        Stage 11: Support for carving from memory dumps or binaries.
        """
        file_path = item['file']
        inner_path = item['inner']
        offset = item['offset']
        extra = item.get('extra', {})
        
        try:
            raw_data = None
            if inner_path:
                # Carving from within a container member (Stage 12)
                container_data = self._extract_recursive_zip(file_path, inner_path)
                if container_data:
                    raw_data = container_data[offset:]
            else:
                # Direct file carving (Stage 11 support)
                file_size = os.path.getsize(file_path)
                # Read up to 10MB for analysis. Parser will determine actual size later.
                read_size = min(file_size - offset, 20 * 1024 * 1024) 
                with open(file_path, "rb") as f:
                    f.seek(offset)
                    raw_data = f.read(read_size)
            
            if not raw_data:
                return None

            # Stage 6: Handle XOR Decryption Layer
            if extra and 'xor_key' in extra:
                key = extra['xor_key']
                self.logger.info(f"[DECRYPT] Carving with XOR key: {key.hex()}")
                raw_data = XORDecoder.decrypt(raw_data, key)
            
            return raw_data
            
        except Exception as e:
            self.logger.error(f"[ERROR] Extraction failed for {file_path}: {e}")
            return None

    def _extract_recursive_zip(self, zip_path: str, inner_path: str) -> Optional[bytes]:
        """Stage 12: Recursively traverses nested containers (APK!assets/data.zip!...)"""
        parts = inner_path.split('!')
        try:
            current_data = None
            # First part is always a physical file
            with open(zip_path, "rb") as f:
                current_data = f.read()
                
            for part in parts:
                with zipfile.ZipFile(io.BytesIO(current_data)) as z:
                    if part not in z.namelist():
                        matches = [n for n in z.namelist() if n.lower() == part.lower()]
                        if not matches: return None
                        part = matches[0]
                    
                    with z.open(part) as member:
                        current_data = member.read()
            return current_data
        except Exception as e:
            self.logger.debug(f"Nested container error: {e}")
            return None

    def save_chunk(self, data: bytes, source_file: str, offset: int, format_name: str, actual_size: int = -1) -> str:
        """
        Stage 4: Saves exactly carved bytecode to the output directory.
        Removes garbage after the chunk end.
        """
        safe_name = "".join([c if c.isalnum() or c in "._-" else "_" for c in source_file])
        if len(safe_name) > 64: safe_name = safe_name[:64]
        
        filename = f"{safe_name}_0x{offset:X}_{format_name}.luac"
        save_path = os.path.join(self.extracted_dir, filename)
        
        try:
            chunk_to_save = data
            if actual_size > 0:
                chunk_to_save = data[:actual_size]
                
            with open(save_path, "wb") as f:
                f.write(chunk_to_save)
            return save_path
        except Exception as e:
            self.logger.error(f"[ERROR] IO Error saving {save_path}: {e}")
            return ""
