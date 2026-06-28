import os

class Config:
    """
    Configuration management for LuaExtractor Pro Ultimate.
    Defines output paths, scanning parameters, and supported signatures.
    """
    PROJECT_NAME = "LuaExtractor Pro"
    VERSION = "6.0.0-ULTIMATE"
    
    DEFAULT_OUTPUT_BASE = "/storage/emulated/0/Android/media-dumper"
    PC_FALLBACK_BASE = "output"
    
    CHUNK_SIZE = 1024 * 1024
    MAX_WORKERS = 8
    
    SIGNATURES = {
        "LUA51": b"\x1bLua\x51",
        "LUA52": b"\x1bLua\x52",
        "LUA53": b"\x1bLua\x53",
        "LUA54": b"\x1bLua\x54",
        "LUAS": b"LuaS",
    }
    
    CONTAINER_EXTENSIONS = {
        '.apk', '.zip', '.jar', '.pak', '.obb', 
        '.bundle', '.unity3d', '.assets', '.resS', 
        '.resource', '.bin', '.dat'
    }
    
    MIN_CONFIDENCE = 0.4
    
    @classmethod
    def get_output_path(cls):
        if os.path.exists("/storage/emulated/0"):
            return cls.DEFAULT_OUTPUT_BASE
        return os.path.join(os.getcwd(), cls.PC_FALLBACK_BASE)

    @classmethod
    def get_dir(cls, sub_dir):
        base = cls.get_output_path()
        path = os.path.join(base, sub_dir)
        try:
            if not os.path.exists(path):
                os.makedirs(path, exist_ok=True)
        except PermissionError:
            base = os.path.join(os.getcwd(), cls.PC_FALLBACK_BASE)
            path = os.path.join(base, sub_dir)
            os.makedirs(path, exist_ok=True)
        return path

    @classmethod
    def get_log_dir(cls): return cls.get_dir("logs")
    @classmethod
    def get_extracted_dir(cls): return cls.get_dir("extracted")
    @classmethod
    def get_report_dir(cls): return cls.get_dir("reports")
    @classmethod
    def get_project_dir(cls): return cls.get_dir("project")
    @classmethod
    def get_database_dir(cls): return cls.get_dir("database")
    @classmethod
    def get_workspace_dir(cls): return cls.get_dir("workspace")
    @classmethod
    def get_signatures_dir(cls): return cls.get_dir("signatures")
    @classmethod
    def get_recovered_lua_dir(cls): return cls.get_dir("recovered_lua")
