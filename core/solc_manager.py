import re
import os
import glob

class SolcVersionManager:
    """
    Manages Solidity compiler versions for multi-threaded execution.
    Adapts to LOCALLY INSTALLED versions found in solc-select artifacts.
    """
    
    SOLC_SELECT_BASE_PATH = os.path.expanduser("~/.solc-select/artifacts")
    
    _INSTALLED_VERSIONS = None

    @staticmethod
    def get_installed_versions():
        if SolcVersionManager._INSTALLED_VERSIONS is not None:
            return SolcVersionManager._INSTALLED_VERSIONS
            
        versions = []
        if os.path.exists(SolcVersionManager.SOLC_SELECT_BASE_PATH):
            dirs = os.listdir(SolcVersionManager.SOLC_SELECT_BASE_PATH)
            for d in dirs:
                if d.startswith("solc-"):
                    ver = d.replace("solc-", "")
                    if re.match(r'^\d+\.\d+\.\d+$', ver):
                        versions.append(ver)
        
        versions.sort(key=lambda s: list(map(int, s.split('.'))))
        
        if not versions:
            # Fallback list if detection fails
            return ["0.4.24", "0.4.25", "0.4.26", "0.5.17", "0.6.12", "0.7.6", "0.8.20"]
            
        SolcVersionManager._INSTALLED_VERSIONS = versions
        return versions

    @staticmethod
    def extract_version(source_code: str) -> str:
        """
        Extracts version and maps it to the BEST AVAILABLE INSTALLED version.
        PREFERS 0.4.24 for 0.4.x series if available.
        """
        installed = SolcVersionManager.get_installed_versions()
        
        # Default fallback
        best_match = "0.4.24" if "0.4.24" in installed else (installed[0] if installed else "0.4.24")

        # Match: pragma solidity ^0.4.18;
        pattern = re.compile(r'pragma\s+solidity\s+([^;]+);')
        match = pattern.search(source_code)
        
        if match:
            version_str = match.group(1).strip()
            clean_ver_match = re.search(r'([0-9]+\.[0-9]+\.[0-9]+)', version_str)
            
            if clean_ver_match:
                base_ver = clean_ver_match.group(1)  # e.g. 0.6.11
                base_minor = base_ver.split('.')[1]  # e.g. "6"
                has_caret = "^" in version_str

                # 精确版本（无 ^）：优先使用与 pragma 完全一致的版本
                if not has_caret:
                    if base_ver in installed:
                        return base_ver
                    # 如果没有安装精确版本，再按照“稍高一点的稳定版”策略兜底

                # 以下逻辑适用于有 ^ 的情况，或精确版本未安装时的兜底

                # Filter installed versions for same minor series (0.base_minor.x)
                candidates = [v for v in installed if v.split('.')[1] == base_minor]
                
                if not candidates:
                    # 没有同一小版本系列，选择“稍高一点”的稳定版：
                    # 在已安装版本中寻找 >= base_ver 的第一个；否则返回最高已安装版本。
                    def ver_tuple(s): return tuple(map(int, s.split(".")))
                    base_t = ver_tuple(base_ver)
                    higher = [v for v in installed if ver_tuple(v) >= base_t]
                    if higher:
                        return higher[0]
                    return installed[-1] if installed else base_ver
                
                # [CRITICAL FIX] Special Preference for 0.4.24
                # 仅在使用 ^0.4.x 时优先 0.4.24，精确版 0.4.x 仍优先返回本身。
                if has_caret and base_minor == '4' and "0.4.24" in candidates:
                    return "0.4.24"

                # 否则，取同一小版本系列中的最高版本（例如 ^0.6.11 -> 0.6.12）
                return candidates[-1]

        return best_match

    @staticmethod
    def get_solc_path(version: str) -> str:
        """
        Constructs absolute path. Checks multiple naming conventions.
        """
        base_dir = os.path.join(SolcVersionManager.SOLC_SELECT_BASE_PATH, f"solc-{version}")
        
        # Option A: solc-0.4.24/solc-0.4.24 (Standard solc-select on Linux)
        path_a = os.path.join(base_dir, f"solc-{version}")
        if os.path.exists(path_a): return path_a
        
        # Option B: solc-0.4.24/solc (Common alternative)
        path_b = os.path.join(base_dir, "solc")
        if os.path.exists(path_b): return path_b
        
        return "solc"

    @staticmethod
    def get_next_version(current_version: str, attempt_count: int) -> str:
        """
        Returns the next available installed version for retry.
        """
        installed = SolcVersionManager.get_installed_versions()
        
        if current_version not in installed:
            return None
            
        idx = installed.index(current_version)
        
        # Try next version in the installed list
        next_idx = idx + 1
        
        if next_idx >= len(installed):
            return None
            
        new_version = installed[next_idx]
        
        curr_major = current_version.split('.')[1]
        new_major = new_version.split('.')[1]
        
        if curr_major != new_major:
            return None
            
        return new_version