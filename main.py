import os
import sys
import argparse
import json
import hashlib
from config import Config
from logger import LuaLogger
from scanner import LuaScanner
from detector import FormatDetector
from extractor import LuaExtractor
from decompiler.parser import BytecodeParser
from decompiler.decompiler import LuaDecompiler
from reconstructor.reconstructor import ProjectReconstructor
from database import LuaDatabase

def print_banner():
    banner = f"""
============================================================
    {Config.PROJECT_NAME} v{Config.VERSION}
    ULTIMATE Lua Analysis & Recovery Framework
============================================================
"""
    print(banner)

def get_file_hash(path):
    hasher = hashlib.md5()
    try:
        if os.path.isfile(path):
            with open(path, 'rb') as f:
                while chunk := f.read(8192):
                    hasher.update(chunk)
            return hasher.hexdigest()
    except Exception:
        pass
    return "unknown"

def generate_html_report(summary_data, output_dir):
    html_path = os.path.join(output_dir, "index.html")
    content = f"<html><head><title>{Config.PROJECT_NAME} Report</title><style>body{{font-family:sans-serif;margin:20px;background:#f4f4f4}} .card{{background:white;padding:15px;margin-bottom:10px;border-radius:5px;box-shadow:0 2px 5px rgba(0,0,0,0.1)}} h1{{color:#2c3e50}}</style></head><body>"
    content += f"<h1>Ultimate Analysis Report</h1><p>Total Files: {len(summary_data)}</p>"
    for item in summary_data:
        content += f"<div class='card'><h3>{item.get('project_path', 'Extracted Chunk')}</h3>"
        content += f"<p>Format: {item['format']} | Size: {item['size']} bytes | Offset: {item['offset']}</p>"
        content += f"<p>Engine: {item.get('vm_info', {}).get('engine', 'Unknown')}</p></div>"
    content += "</body></html>"
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(content)

def main():
    parser = argparse.ArgumentParser(description=f"{Config.PROJECT_NAME} Ultimate Edition")
    parser.add_argument("path", help="Path to scan")
    parser.add_argument("--ultimate", action="store_true", help="Run full ultimate pipeline")
    parser.add_argument("--deep", action="store_true", help="Enable deep entropy scanning")
    
    args = parser.parse_args()
    if args.ultimate:
        args.deep = True

    print_banner()
    logger = LuaLogger(Config.get_log_dir())
    LuaDatabase.init_db()
    
    scanner = LuaScanner(logger)
    extractor = LuaExtractor(Config.get_output_path(), logger)
    
    scanner.scan(args.path)
    found_items = scanner.get_results()
    if not found_items:
        logger.info("No Lua signatures detected.")
        return

    summary_data = []
    game_hash = get_file_hash(args.path)

    for item in found_items:
        header = item['header']
        fmt_class, confidence = FormatDetector.detect(header)
        format_name = FormatDetector.get_format_name(fmt_class)
        
        if confidence < Config.MIN_CONFIDENCE:
            continue

        logger.info(f"Processing {format_name} at {item['offset']}")
        bytecode = extractor.extract_from_source(item)
        if not bytecode:
            continue

        parser = BytecodeParser(bytecode, format_name, logger)
        if parser.parse_header():
            root_proto = parser.parse_prototype()
            item_report_dir = os.path.join(Config.get_report_dir(), f"chunk_{item['offset']}")
            os.makedirs(item_report_dir, exist_ok=True)

            with open(os.path.join(item_report_dir, "parser_validation.json"), "w") as f:
                json.dump(parser.validation_report, f, indent=4)
            
            vm_report = {"engine": "Modified" if confidence < 1.0 else "Standard", "format": format_name}
            with open(os.path.join(item_report_dir, "vm_report.json"), "w") as f:
                json.dump(vm_report, f, indent=4)

            saved_path = extractor.save_chunk(bytecode, os.path.basename(item['file']), item['offset'], format_name, actual_size=parser.chunk_size)
            
            string_pool = parser.extract_all_strings(root_proto)
            
            decomp = LuaDecompiler(bytecode, format_name, logger)
            recovered_lua = os.path.join(item_report_dir, "recovered.lua")
            with open(recovered_lua, "w", encoding="utf-8") as f:
                f.write(decomp.decompile())

            item_summary = {
                "offset": item['offset'],
                "format": format_name,
                "size": parser.chunk_size,
                "saved_path": saved_path,
                "recovered_lua": recovered_lua,
                "report": item_report_dir,
                "strings": string_pool["normal"],
                "all_strings": string_pool,
                "vm_info": vm_report,
                "internal_source": root_proto.get("source", ""),
                "recovery_score": parser.calculate_recovery_score()
            }
            summary_data.append(item_summary)
            LuaDatabase.log_scan(args.path, game_hash, vm_report["engine"], format_name, item_summary["recovery_score"])

    if args.ultimate:
        reconstructor = ProjectReconstructor(summary_data, Config.get_output_path(), logger)
        reconstructor.run(full_mode=True)
        generate_html_report(summary_data, Config.get_report_dir())

    logger.info(f"Task completed. Results: {Config.get_output_path()}")

if __name__ == "__main__":
    main()
