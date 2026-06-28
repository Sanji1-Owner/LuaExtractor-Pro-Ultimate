# Building and Testing LuaExtractor Pro Ultimate

This document provides instructions for setting up the environment, installing dependencies, and running tests for the LuaExtractor Pro Ultimate framework.

## Requirements

- **Python**: Version 3.8 or higher is required.
- **Operating System**: 
  - Windows 10/11
  - Linux (Ubuntu, Debian, Fedora, etc.)
  - Android (via Termux)
  - macOS

## Installation

### 1. Clone the Repository
```bash
git clone https://github.com/Sanji1-Owner/LuaExtractor-Pro-Ultimate.git
cd LuaExtractor-Pro-Ultimate
```

### 2. Create a Virtual Environment (Recommended)
```bash
python -m venv venv
# On Windows:
venv\Scripts\activate
# On Linux/macOS/Termux:
source venv/bin/activate
```

### 3. Install Dependencies
This project primarily uses Python standard libraries to ensure maximum compatibility across platforms.
```bash
python -m pip install --upgrade pip
# If a requirements.txt is provided:
# pip install -r requirements.txt
```

## Build Instructions

### Android (Termux)
1. Install Termux from F-Droid.
2. Update packages: `pkg update && pkg upgrade`.
3. Install Python: `pkg install python`.
4. Grant storage permission: `termux-setup-storage`.
5. Follow the general installation steps above.

### Windows/Linux
No special build steps are required as the tool is a script-based Python framework.

## Testing

To verify the installation, run the help command:
```bash
python main.py --help
```

To run a test scan on a sample file:
```bash
python main.py ./tests/sample_data --ultimate
```

## Troubleshooting
- **Missing Module**: Ensure you are in the correct directory and your virtual environment is active.
- **Permission Denied (Android)**: Run `termux-setup-storage` and ensure the terminal has access to the `/storage/emulated/0` directory.
