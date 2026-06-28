import os
import json
import shutil
import re
from typing import List, Dict, Any
from .cleaner import LuaCleaner

class ProjectReconstructor:
    """
    Stages 21-50: Advanced Project Reconstruction & Categorization Engine.
    Implements automated script classification, dependency mapping, and workspace export.
    """
    def __init__(self, summary_data: List[Dict[str, Any]], output_root: str, logger):
        self.summary_data = summary_data
        self.output_root = output_root
        self.logger = logger
        
        # Directory Structure (Stage 50)
        self.project_dir = os.path.join(output_root, "project")
        self.lua_dir = os.path.join(self.project_dir, "Lua")
        self.workspace_dir = os.path.join(output_root, "workspace")
        self.analysis_dir = os.path.join(self.project_dir, "analysis")
        self.reports_dir = os.path.join(output_root, "reports")
        
        # Categories (Stage 46)
        self.categories = ["client", "server", "network", "ui", "config", "system", "unknown"]
        
        # Analysis Repositories
        self.workspace_index = {"files": [], "modules": {}}
        self.dependency_tree = {}
        self.api_mapping = {c.upper(): [] for c in self.categories}
        self.functions_report = []
        self.reference_graph = {"calls": [], "inheritance": []}
        self.classes = {}
        self.obfuscation_issues = []
        
    def run(self, full_mode: bool = False):
        self.logger.info("[RECONSTRUCT] Starting Ultimate Reconstruction Engine...")
        
        for d in [self.lua_dir, self.analysis_dir, self.reports_dir, self.workspace_dir]:
            os.makedirs(d, exist_ok=True)

        # Stage 46: Categorization and Organization
        self._reconstruct_and_categorize()
        
        # Stage 31-35: Indexing and Deep Analysis
        self._build_workspace_index()
        self._analyze_dependencies()
        self._analyze_metadata()
        
        if full_mode:
            self._deep_function_scan()

        self._export_final_workspace()
        self.logger.info(f"[RECONSTRUCT] Workspace Exported: {self.project_dir}")

    def _reconstruct_and_categorize(self):
        """Stage 46: Automatic Script Categorization."""
        for item in self.summary_data:
            strings = item.get('strings', [])
            all_strings = item.get('all_strings', {}).get('normal', [])
            source_hint = item.get('internal_source', "").lower()
            
            # Heuristic Categorization
            category = "unknown"
            if any(kw in source_hint or any(kw in s.lower() for s in strings) for kw in ["ui", "view", "panel", "window", "gui"]):
                category = "ui"
            elif any(kw in source_hint or any(kw in s.lower() for s in strings) for kw in ["net", "socket", "proto", "msg", "packet"]):
                category = "network"
            elif any(kw in source_hint or any(kw in s.lower() for s in strings) for kw in ["config", "setting", "const", "data"]):
                category = "config"
            elif any(kw in source_hint or any(kw in s.lower() for s in strings) for kw in ["system", "core", "util", "manager"]):
                category = "system"
            elif "server" in source_hint:
                category = "server"
            elif "client" in source_hint:
                category = "client"

            # Rebuild Path
            filename = os.path.basename(item['saved_path']).replace('.luac', '.lua')
            rel_path = os.path.join(category, filename)
            
            target_path = os.path.join(self.lua_dir, rel_path)
            os.makedirs(os.path.dirname(target_path), exist_ok=True)
            
            # Stage 47: Format and Save
            recovered_path = item.get('recovered_lua')
            if recovered_path and os.path.exists(recovered_path):
                with open(recovered_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                
                # Format with cleaner (Stage 47)
                formatted = LuaCleaner.clean(content)
                with open(target_path, 'w', encoding='utf-8') as f:
                    f.write(formatted)
                item['project_path'] = rel_path
            else:
                shutil.copy(item['saved_path'], target_path.replace('.lua', '.luac'))

    def _build_workspace_index(self):
        for item in self.summary_data:
            if 'project_path' in item:
                self.workspace_index["files"].append({
                    "path": item['project_path'],
                    "format": item['format'],
                    "size": item['size']
                })

    def _analyze_dependencies(self):
        req_pattern = re.compile(r'require\s*\(?["\']([\w\./\\]+)["\']\)?')
        for item in self.summary_data:
            p = item.get('project_path')
            if not p: continue
            
            full_p = os.path.join(self.lua_dir, p)
            if os.path.exists(full_p):
                with open(full_p, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                    deps = req_pattern.findall(content)
                    self.dependency_tree[p] = list(set(deps))

    def _analyze_metadata(self):
        """Stage 24-28: Extract classes, configs, and globals."""
        class_pattern = re.compile(r'class\s*\(?["\'](\w+)["\']')
        for item in self.summary_data:
            p = item.get('project_path')
            if not p: continue
            
            full_p = os.path.join(self.lua_dir, p)
            if os.path.exists(full_p):
                with open(full_p, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                    classes = class_pattern.findall(content)
                    for c in classes:
                        self.classes[c] = p

    def _deep_function_scan(self):
        func_pattern = re.compile(r'function\s+([\w\.:]+)\s*\(')
        for item in self.summary_data:
            p = item.get('project_path')
            if not p: continue
            
            full_p = os.path.join(self.lua_dir, p)
            if os.path.exists(full_p):
                with open(full_p, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                    funcs = func_pattern.findall(content)
                    for f_name in funcs:
                        self.functions_report.append({"name": f_name, "file": p})

    def _export_final_workspace(self):
        """Stage 40 & 50: Professional Workspace Export."""
        with open(os.path.join(self.analysis_dir, "workspace_index.json"), "w") as f:
            json.dump(self.workspace_index, f, indent=4)
        with open(os.path.join(self.analysis_dir, "dependency_tree.json"), "w") as f:
            json.dump(self.dependency_tree, f, indent=4)
        with open(os.path.join(self.reports_dir, "functions.json"), "w") as f:
            json.dump(self.functions_report, f, indent=4)
        with open(os.path.join(self.reports_dir, "classes.json"), "w") as f:
            json.dump(self.classes, f, indent=4)
