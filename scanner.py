import os
import zipfile
import io
import threading
import hashlib
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Tuple, Optional, Generator, Dict, Any
from config import Config
from logger import LuaLogger
from formats.xor import XORDecoder
from database import LuaDatabase

class LuaScanner:
    """
    Stage 2, 11, 12 & 54: Professional Binary Carving & Container Scanner
    Supports streaming reads for 4GB+ files, nested containers (APK, ZIP, OBB, PAK),
    and advanced binary carving intelligence.
    """
    def __init__(self, logger: LuaLogger):
        self.logger = logger
        self.signatures = Config.SIGNATURES
        self.chunk_size = Config.CHUNK_SIZE
        self.found_items = []
        self._lock = threading.Lock()
        self.max_workers = Config.MAX_WORKERS
        self.scanned_count = 0
        self.file_hashes = {}

    def scan(self, path: str):
        self.logger.info(f"[SCAN] Initializing professional recursive scan on: {path}")
        files_to_scan = []
        
        if os.path.isdir(path):
            for root, _, files in os.walk(path):
                for file in files:
                    files_to_scan.append(os.path.join(root, file))
        elif os.path.isfile(path):
            files_to_scan.append(path)
        else:
            self.logger.error(f"[!] Path not found: {path}")
            return

        self.logger.info(f"[*] Queued {len(files_to_scan)} files for analysis.")

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = [executor.submit(self._process_file, f) for f in files_to_scan]
            for future in as_completed(futures):
                try:
                    future.result()
                except Exception as e:
                    self.logger.error(f"[!] Worker thread error: {e}")

    def _process_file(self, file_path: str, inner_path: str = ""):
        try:
            # Stage 54: Handle large files (4GB+) and containers
            file_size = os.path.getsize(file_path)
            if file_size == 0: return

            ext = os.path.splitext(file_path)[1].lower()
            
            # Container detection (Stage 54)
            if ext in Config.CONTAINER_EXTENSIONS or zipfile.is_zipfile(file_path):
                self._scan_container(file_path, inner_path)
            else:
                self._scan_stream_path(file_path, inner_path)
        except Exception as e:
            self.logger.debug(f"Error processing {file_path}: {e}")

    def _scan_container(self, container_path: str, parent_inner: str = ""):
        """Stage 12 & 54: Deep container analysis."""
        try:
            with zipfile.ZipFile(container_path, 'r') as z:
                for name in z.namelist():
                    if name.endswith('/'): continue
                    
                    full_inner = f"{parent_inner}!{name}" if parent_inner else name
                    is_inner_container = any(name.lower().endswith(e) for e in Config.CONTAINER_EXTENSIONS)
                    
                    try:
                        with z.open(name) as f:
                            if is_inner_container:
                                nested_data = f.read()
                                if zipfile.is_zipfile(io.BytesIO(nested_data)):
                                    self._scan_nested_zip_data(nested_data, container_path, full_inner)
                                else:
                                    self._scan_binary_stream(io.BytesIO(nested_data), container_path, full_inner)
                            else:
                                # Stream from member (memory efficient if we don't .read())
                                self._scan_binary_stream(f, container_path, full_inner)
                    except Exception as e:
                        self.logger.debug(f"Could not read member {name}: {e}")
        except Exception as e:
            self._scan_stream_path(container_path, parent_inner)

    def _scan_nested_zip_data(self, data: bytes, original_path: str, inner_path: str):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for name in z.namelist():
                    if name.endswith('/'): continue
                    full_inner = f"{inner_path}!{name}"
                    with z.open(name) as f:
                        self._scan_binary_stream(f, original_path, full_inner)
        except: pass

    def _scan_stream_path(self, file_path: str, inner_path: str = ""):
        try:
            with open(file_path, "rb") as f:
                self._scan_binary_stream(f, file_path, inner_path)
        except Exception as e:
            self.logger.error(f"[!] Error opening {file_path}: {e}")

    def _scan_binary_stream(self, stream, file_path: str, inner_path: str):
        """
        Stage 54: Streaming signature scanning with hash tracking.
        """
        offset = 0
        overlap = 128
        buffer = b""
        hasher = hashlib.md5()

        while True:
            chunk = stream.read(self.chunk_size)
            if not chunk: break
            
            hasher.update(chunk)
            search_data = buffer + chunk
            
            # Stage 55: Smart Encryption Analysis on start
            if offset == 0:
                self._check_advanced_encryption(search_data[:8192], file_path, inner_path, 0)
                # Stage 51 & 52: VM Signature Check
                self._check_vm_signatures(search_data[:8192], file_path, inner_path)
            
            self._search_signatures(search_data, file_path, inner_path, offset - len(buffer))
            
            offset += len(chunk)
            buffer = chunk[-overlap:] if overlap > 0 else b""

        full_hash = hasher.hexdigest()
        with self._lock:
            self.file_hashes[f"{file_path}{'!' + inner_path if inner_path else ''}"] = full_hash
            self.scanned_count += 1
            if self.scanned_count % 100 == 0:
                self.logger.info(f"[*] Scanned {self.scanned_count} files...")

    def _search_signatures(self, data: bytes, file_path: str, inner_path: str, base_offset: int):
        """Stage 3 & 51: Multi-version and custom signature detection."""
        # Check standard signatures
        for sig_name, sig in self.signatures.items():
            pos = 0
            while True:
                pos = data.find(sig, pos)
                if pos == -1: break
                abs_offset = base_offset + pos
                self._register_found(file_path, inner_path, abs_offset, data[pos : pos + 128], sig_name)
                pos += 1
        
        # Stage 51: Learned signatures from database
        for vm_name, sig in LuaDatabase.CUSTOM_VM_SIGS.items():
            pos = 0
            while True:
                pos = data.find(sig, pos)
                if pos == -1: break
                abs_offset = base_offset + pos
                self._register_found(file_path, inner_path, abs_offset, data[pos : pos + 128], vm_name)
                pos += 1

    def _check_advanced_encryption(self, data: bytes, file_path: str, inner_path: str, offset: int):
        """Stage 55: Smart Encryption Analyzer."""
        is_encrypted, key, fmt, info = XORDecoder.heuristic_scan(data)
        if is_encrypted and key:
            loc = f"{file_path}{' -> ' + inner_path if inner_path else ''}"
            self.logger.warning(f"[ENCRYPT] Detected {info['type']} encrypted {fmt} at {loc}")
            
            # Decrypt header for registration
            decrypted_header = data[:128]
            if info['type'] == "XOR":
                decrypted_header = XORDecoder.decrypt(data[:128], key)
            elif info['type'] == "ADD_XOR":
                decrypted_header = XORDecoder.decrypt_add_xor(data[:128], info['add'], info['xor'])
            elif info['type'] == "ROR":
                decrypted_header = XORDecoder.decrypt_rotate(data[:128], info['bits'])
            
            self._register_found(file_path, inner_path, offset, decrypted_header, f"{fmt}_ENCRYPTED", {"xor_key": key, "encryption_info": info})

    def _check_vm_signatures(self, data: bytes, file_path: str, inner_path: str):
        """Stage 51 & 52: VM Fingerprinting."""
        # Behavior based analysis could go here
        pass

    def _register_found(self, file_path: str, inner_path: str, offset: int, header: bytes, sig_name: str, extra: Dict = None):
        with self._lock:
            # Avoid dupes
            for item in self.found_items:
                if item['file'] == file_path and item['inner'] == inner_path and abs(item['offset'] - offset) < 16:
                    return
            
            item = {
                'file': file_path,
                'inner': inner_path,
                'offset': offset,
                'header': header,
                'sig_name': sig_name,
                'extra': extra or {}
            }
            self.found_items.append(item)

    def get_results(self) -> List[Dict[str, Any]]:
        return self.found_items
