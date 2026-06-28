# LuaExtractor Pro Ultimate Architecture

This document outlines the internal architecture and pipeline of the LuaExtractor Pro Ultimate framework.

## 1. Pipeline Overview
The recovery process follows a linear, modular pipeline (Stage 60):
`SCAN -> DETECT -> EXTRACT -> DECRYPT -> PARSE -> DISASSEMBLE -> RECOVER -> CLEAN -> RECONSTRUCT -> ANALYZE -> REPORT`

## 2. Core Components

### Scanner (`scanner.py`)
- **Streaming Engine**: Uses a sliding-window buffer to scan files of any size (4GB+) without high memory usage.
- **Container Support**: Recursively enters APK, ZIP, OBB, and PAK files.
- **Carving Intelligence**: Identifies potential bytecode starts using binary signatures.

### Detector (`detector.py`)
- **Version Analysis**: Identifies Lua 5.1, 5.2, 5.3, 5.4, and LuaS.
- **Confidence Scoring**: Assigns scores based on header validity and structure matches.

### Extractor (`extractor.py`)
- **Precision Carving**: Uses the parser's calculated size to extract only the valid bytecode, avoiding trailing garbage.
- **Decryption Layer**: Integrates with `formats/xor.py` to handle XOR, Rolling XOR, ADD/XOR, and Bit Rotation.

### Formats (`formats/`)
- Contains version-specific logic for header validation and version-specific metadata.

### Decompiler & Parser (`decompiler/`)
- **Parser**: A recursive VM structure interpreter that extracts prototypes, constants, and instructions.
- **Disassembler**: Converts instructions into human-readable opcodes with jump target resolution.
- **Decompiler**: Reconstructs pseudo-Lua source code from the bytecode structure.

### Reconstructor (`reconstructor/`)
- **Project Intelligence**: Categorizes files into logical modules (UI, Network, etc.) based on API usage.
- **Dependency Graph**: Maps `require()` and `import()` calls to rebuild the project's loading order.
- **Cleaner**: Post-processes recovered Lua to restore indentation and normalize variable naming.

### Database (`database.py`)
- **SQLite Tracker**: Maintains a persistent history of analyzed games and hashes.
- **Signature DB**: A learned signature engine that allows users to add custom VM headers without code changes.

## 3. Storage & Workspace
- **Extracted**: Stores raw `.luac` files.
- **Recovered**: Stores individual recovered `.lua` files.
- **Project**: Contains the finalized, organized Lua project workspace.
- **Analysis**: Contains metadata like dependency trees and API maps.
