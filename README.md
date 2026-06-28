# LuaExtractor Pro Ultimate

**LuaExtractor Pro Ultimate** is a professional-grade, high-precision Lua bytecode analysis and recovery framework. Designed for security researchers and reverse engineers, it provides a complete pipeline from binary carving to project-level reconstruction.

## Features

- **Advanced Binary Carving**: Recursive scanning of directories and nested containers (APK, ZIP, OBB, PAK, etc.).
- **Streaming Engine**: Efficiently handles 4GB+ files using a sliding-window buffer to ensure no signature is missed while maintaining low RAM usage.
- **Multi-Version Support**: Full support for Lua 5.1, 5.2, 5.3, and 5.4.
- **LuaS Detection**: Specialized handling for mobile-specific secured Lua formats.
- **Smart Encryption Analysis**: Heuristic detection and bypass for XOR, Rolling XOR, ADD/XOR, and Bit Rotation (ROR).
- **Deep Bytecode Parsing**: Recursive extraction of prototypes, constants, upvalues, and debug information.
- **Project Reconstruction**: Automatically organizes recovered files into logical categories (UI, Network, Config, etc.) and resolves module dependencies.
- **Professional Reports**: Generates detailed JSON/HTML reports, function call graphs, and cross-reference maps.

## Supported Formats

- Standard Lua Bytecode (5.1 - 5.4)
- LuaS (Mobile Secured Lua)
- Encrypted Bytecode (Custom XOR/Rolling patterns)
- Nested Containers (APK, ZIP, PAK, OBB, Assets, Bundles)

## Architecture Overview

The framework is built on a modular pipeline:
1. **Scanner**: Detects binary signatures in streams.
2. **Detector**: Validates headers and determines Lua version/confidence.
3. **Extractor**: Carves exact byte ranges and handles decryption.
4. **Parser**: Interprets the VM structure and extracts metadata.
5. **Decompiler**: Generates pseudo-Lua source and disassembly.
6. **Reconstructor**: Builds a readable project workspace.

## Installation

### Requirements
- Python 3.8+
- Android Termux or PC (Windows/Linux/macOS)

### Setup
```bash
git clone https://github.com/Sanji1-Owner/LuaExtractor-Pro-Ultimate.git
cd LuaExtractor-Pro-Ultimate
python -m pip install -r requirements.txt
```

## Usage

### Basic Scan
```bash
python main.py /path/to/game/data
```

### Ultimate Pipeline (Recommended)
Performs scanning, extraction, decryption, decompilation, and project reconstruction.
```bash
python main.py /path/to/game/data --ultimate
```

### Android Termux Setup
1. Install Termux from F-Droid.
2. Grant storage permissions: `termux-setup-storage`.
3. Install Python: `pkg install python`.
4. Run the tool on an Android package:
```bash
python main.py /storage/emulated/0/Android/data/com.game.package --ultimate
```

## Output Structure

Results are stored in `/storage/emulated/0/Android/media-dumper/` (Android) or `./output/` (PC):
- `extracted/`: Raw carved `.luac` chunks.
- `recovered_lua/`: Individual recovered source files.
- `project/`: The reconstructed workspace organized by module.
- `reports/`: HTML dashboard and deep analysis JSON files.
- `logs/`: Execution logs for troubleshooting.

## Troubleshooting

- **Permission Denied**: On Android, ensure `termux-setup-storage` was executed and the app has "All Files Access".
- **Unknown Format**: Some games use heavily modified VMs. Use the `signatures/database.json` to add custom VM headers.

## Roadmap
- [ ] Integration of symbolic execution for advanced de-obfuscation.
- [ ] Automated opcode mapping for unknown custom VMs.
- [ ] GUI-based workspace viewer.

## License
Copyright (C) 2026 Sanji1-Owner. Distributed under the MIT License.
