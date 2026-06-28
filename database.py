import json
import os
import sqlite3
from config import Config

class LuaDatabase:
    """
    Stage 7, 17, 42, 48 & 51: Advanced Analysis Database & Signature Intelligence
    Manages opcode mappings, learned signatures, VM fingerprints, and persistent history.
    """
    DB_FILE = "analysis.sqlite"
    SIG_FILE = "signatures/database.json"
    
    # Opcode mappings (5.1-5.4)
    OPCODES_51 = {0: "MOVE", 1: "LOADK", 2: "LOADBOOL", 3: "LOADNIL", 4: "GETUPVAL", 5: "GETGLOBAL", 6: "GETTABLE", 7: "SETGLOBAL", 8: "SETUPVAL", 9: "SETTABLE", 10: "NEWTABLE", 11: "SELF", 12: "ADD", 13: "SUB", 14: "MUL", 15: "DIV", 16: "MOD", 17: "POW", 18: "UNM", 19: "NOT", 20: "LEN", 21: "CONCAT", 22: "JMP", 23: "EQ", 24: "LT", 25: "LE", 26: "TEST", 27: "TESTSET", 28: "CALL", 29: "TAILCALL", 30: "RETURN", 31: "FORLOOP", 32: "FORPREP", 33: "TFORLOOP", 34: "SETLIST", 35: "CLOSE", 36: "CLOSURE", 37: "VARARG"}
    OPCODES_52 = {0: "MOVE", 1: "LOADK", 2: "LOADKX", 3: "LOADBOOL", 4: "LOADNIL", 5: "GETUPVAL", 6: "GETTABUP", 7: "GETTABLE", 8: "SETTABUP", 9: "SETUPVAL", 10: "SETTABLE", 11: "NEWTABLE", 12: "SELF", 13: "ADD", 14: "SUB", 15: "MUL", 16: "DIV", 17: "MOD", 18: "POW", 19: "UNM", 20: "NOT", 21: "LEN", 22: "CONCAT", 23: "JMP", 24: "EQ", 25: "LT", 26: "LE", 27: "TEST", 28: "TESTSET", 29: "CALL", 30: "TAILCALL", 31: "RETURN", 32: "FORLOOP", 33: "FORPREP", 34: "TFORCALL", 35: "TFORLOOP", 36: "SETLIST", 37: "CLOSURE", 38: "VARARG", 39: "EXTRAARG"}
    OPCODES_53 = {0: "MOVE", 1: "LOADK", 2: "LOADKX", 3: "LOADBOOL", 4: "LOADNIL", 5: "GETUPVAL", 6: "GETTABUP", 7: "GETTABLE", 8: "GETI", 9: "GETFIELD", 10: "SETTABUP", 11: "SETUPVAL", 12: "SETTABLE", 13: "SETI", 14: "SETFIELD", 15: "NEWTABLE", 16: "SELF", 17: "ADD", 18: "SUB", 19: "MUL", 20: "MOD", 21: "POW", 22: "DIV", 23: "IDIV", 24: "BAND", 25: "BOR", 26: "BXOR", 27: "SHL", 28: "SHR", 29: "UNM", 30: "BNOT", 31: "NOT", 32: "LEN", 33: "CONCAT", 34: "JMP", 35: "EQ", 36: "LT", 37: "LE", 38: "TEST", 39: "TESTSET", 40: "CALL", 41: "TAILCALL", 42: "RETURN", 43: "FORLOOP", 44: "FORPREP", 45: "TFORCALL", 46: "TFORLOOP", 47: "SETLIST", 48: "CLOSURE", 49: "VARARG", 50: "EXTRAARG"}
    OPCODES_54 = {0: "MOVE", 1: "LOADI", 2: "LOADF", 3: "LOADK", 4: "LOADKX", 5: "LOADFALSE", 6: "LFALSESKIP", 7: "LOADTRUE", 8: "LOADNIL", 9: "GETUPVAL", 10: "SETUPVAL", 11: "GETTABUP", 12: "GETTABLE", 13: "GETI", 14: "GETFIELD", 15: "SETTABUP", 16: "SETTABLE", 17: "SETI", 18: "SETFIELD", 19: "NEWTABLE", 20: "SELF", 21: "ADDI", 22: "ADDK", 23: "SUBK", 24: "MULK", 25: "MODK", 26: "POWK", 27: "DIVK", 28: "IDIVK", 29: "BANDK", 30: "BORK", 31: "BXORK", 32: "SHRI", 33: "SHLI", 34: "ADD", 35: "SUB", 36: "MUL", 37: "MOD", 38: "POW", 39: "DIV", 40: "IDIV", 41: "BAND", 42: "BOR", 43: "BXOR", 44: "SHL", 45: "SHR", 46: "MMBIN", 47: "MMBINI", 48: "MMBINK", 49: "UNM", 50: "BNOT", 51: "NOT", 52: "LEN", 53: "CONCAT", 54: "CLOSE", 55: "TBC", 56: "JMP", 57: "EQ", 58: "LT", 59: "LE", 60: "EQK", 61: "EQI", 62: "LTI", 63: "LEI", 64: "GTI", 65: "GEI", 66: "TEST", 67: "TESTSET", 68: "CALL", 69: "TAILCALL", 70: "RETURN", 71: "RETURN0", 72: "RETURN1", 73: "FORLOOP", 74: "FORPREP", 75: "TFORPREP", 76: "TFORCALL", 77: "TFORLOOP", 78: "SETLIST", 79: "CLOSURE", 80: "VARARG", 81: "VARARGPREP", 82: "EXTRAARG"}

    CUSTOM_VM_SIGS = {}

    @classmethod
    def get_opname(cls, version, opcode):
        if version == "LUA51": return cls.OPCODES_51.get(opcode, f"OP_{opcode}")
        if version == "LUA52": return cls.OPCODES_52.get(opcode, f"OP_{opcode}")
        if version == "LUA53": return cls.OPCODES_53.get(opcode, f"OP_{opcode}")
        if version == "LUA54": return cls.OPCODES_54.get(opcode, f"OP_{opcode}")
        return f"OP_{opcode}"

    @classmethod
    def init_db(cls):
        db_path = os.path.join(Config.get_database_dir(), cls.DB_FILE)
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        # Stage 48 & 60: Persistent analysis storage
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                game_path TEXT,
                hash TEXT,
                engine TEXT,
                lua_version TEXT,
                recovery_score REAL,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS signatures (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE,
                sig_hex TEXT,
                type TEXT,
                description TEXT
            )
        """)
        conn.commit()
        conn.close()
        cls._load_signatures()

    @classmethod
    def _load_signatures(cls):
        """Stage 51: Load advanced signatures from JSON database."""
        sig_dir = Config.get_signatures_dir()
        db_path = os.path.join(sig_dir, "database.json")
        if os.path.exists(db_path):
            try:
                with open(db_path, 'r') as f:
                    data = json.load(f)
                    cls.CUSTOM_VM_SIGS = {k: bytes.fromhex(v) for k, v in data.items() if isinstance(v, str)}
            except Exception as e:
                print(f"[DB] Error loading signatures: {e}")

    @classmethod
    def log_scan(cls, game_path, hash_val, engine, lua_version, recovery_score=0.0):
        db_path = os.path.join(Config.get_database_dir(), cls.DB_FILE)
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        cursor.execute("INSERT INTO scans (game_path, hash, engine, lua_version, recovery_score) VALUES (?, ?, ?, ?, ?)",
                       (game_path, hash_val, engine, lua_version, recovery_score))
        conn.commit()
        conn.close()

    @classmethod
    def learn_signature(cls, name, sig_hex, sig_type="lua_header"):
        """Stage 17 & 51: Automatic signature learning and storage."""
        sig_dir = Config.get_signatures_dir()
        db_path = os.path.join(sig_dir, "database.json")
        data = {}
        if os.path.exists(db_path):
            with open(db_path, 'r') as f: data = json.load(f)
        
        data[name] = sig_hex
        with open(db_path, 'w') as f: json.dump(data, f, indent=4)
        
        # Also store in SQLite for faster querying
        sql_db_path = os.path.join(Config.get_database_dir(), cls.DB_FILE)
        conn = sqlite3.connect(sql_db_path)
        cursor = conn.cursor()
        cursor.execute("INSERT OR REPLACE INTO signatures (name, sig_hex, type) VALUES (?, ?, ?)",
                       (name, sig_hex, sig_type))
        conn.commit()
        conn.close()
        cls._load_signatures()
