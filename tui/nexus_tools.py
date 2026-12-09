"""Local workspace & filesystem tools for Nexus AI (Terminal TUI & CLI)."""

from __future__ import annotations

import base64
import concurrent.futures
import datetime
import fnmatch
import html
import json
import os
import re
import shlex
import shutil
import signal
import sqlite3
import subprocess
import threading
import time
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Callable

TUI_DIR = Path(__file__).resolve().parent
HOME_DIR = Path.home()
DEFAULT_WORKSPACE = Path(os.environ.get("NEXUS_WORKSPACE_ROOT", str(HOME_DIR)))
NET_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/126 Safari/537.36"

IGNORED_DIRS = {
    "node_modules",
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    ".cache",
    "snap",
    ".npm",
    ".nvm",
    ".ollama",
    ".rustup",
    ".cargo",
    ".mozilla",
    "dist",
    "build",
    ".next",
}

BLOCKED_WRITE_PREFIXES = [
    Path("/etc"),
    Path("/usr"),
    Path("/bin"),
    Path("/sbin"),
    Path("/boot"),
    Path("/sys"),
    Path("/proc"),
    Path("/dev"),
    Path("/lib"),
    Path("/lib64"),
    HOME_DIR / ".ssh",
]

DANGEROUS_CMD_PATTERNS = [
    re.compile(r"\brm\s+-[^\n]*r[^\n]*f[^\n]*\s+(/|~|\$HOME|\*)\b", re.I),
    re.compile(r"\brm\s+-[^\n]*f[^\n]*r[^\n]*\s+(/|~|\$HOME|\*)\b", re.I),
    re.compile(r"\bmkfs(\.[a-z0-9]+)?\b", re.I),
    re.compile(r"\bdd\s+if=", re.I),
    re.compile(r":\(\)\s*\{"),
    re.compile(r"\b(shutdown|reboot|poweroff|halt|init\s+0|init\s+6)\b", re.I),
    re.compile(r"\bchmod\s+-R\s+777\s+/\b", re.I),
    re.compile(r">\s*/dev/(sd|nvme|hd|vd)", re.I),
]

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "list_dir",
            "description": "List files/dirs in a path.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Dir path (default: cwd)"},
                    "max_depth": {"type": "integer", "description": "Depth 1-3"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "find_files",
            "description": "Find files/dirs by name or glob.",
            "parameters": {
                "type": "object",
                "properties": {
                    "pattern": {"type": "string", "description": "Name/glob e.g. *.py"},
                    "dir": {"type": "string", "description": "Search root"},
                    "max_results": {"type": "integer"},
                },
                "required": ["pattern"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_in_files",
            "description": "Grep text inside files.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Search text/regex"},
                    "dir": {"type": "string", "description": "Search root"},
                    "file_pattern": {"type": "string", "description": "Optional glob e.g. *.js"},
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": "Read text file with line numbers.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "start_line": {"type": "integer"},
                    "end_line": {"type": "integer"},
                },
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "write_file",
            "description": "Create, overwrite, or append file.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "content": {"type": "string"},
                    "append": {"type": "boolean"},
                },
                "required": ["path", "content"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "edit_file",
            "description": "Replace exact target text in file.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "target": {"type": "string"},
                    "replacement": {"type": "string"},
                },
                "required": ["path", "target", "replacement"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_command",
            "description": "Run Linux bash command and get output (no hard timeout by default; runs until finished or cancelled, supports background mode).",
            "parameters": {
                "type": "object",
                "properties": {
                    "command": {"type": "string"},
                    "cwd": {"type": "string"},
                    "timeout": {"type": "integer", "description": "Optional timeout in seconds (0 = unlimited, default 0)"},
                    "background": {
                        "type": "boolean",
                        "description": "Set true to run detached in background and return job_id + log file path immediately",
                    },
                },
                "required": ["command"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "job_status",
            "description": "Check status, read recent log output, list, or stop background jobs launched via run_command(background=true).",
            "parameters": {
                "type": "object",
                "properties": {
                    "job_id": {"type": "string", "description": "Background job ID (omit to list recent jobs)"},
                    "action": {
                        "type": "string",
                        "enum": ["status", "tail", "kill"],
                        "description": "Action: status/tail output or kill running job (default: status)",
                    },
                    "tail_lines": {"type": "integer", "description": "Number of recent log lines to return (default 60)"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_pipeline",
            "description": "Run multiple tools in a single batch/pipeline (sequential or parallel), auto-save to SQLite KB, and export complete results to a Markdown report. Ideal for multi-tool recon/audit such as http_headers + deep_scan + nikto_scan + nuclei_scan without losing context.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Target URL, domain, or IP automatically mapped to each step's parameter (url/target/domain)",
                    },
                    "steps": {
                        "type": "array",
                        "description": "Ordered list of tool names (e.g. ['http_headers','deep_scan','nikto_scan','nuclei_scan']) or {name, arguments} objects",
                        "items": {},
                    },
                    "preset": {
                        "type": "string",
                        "enum": ["quick_recon", "web_audit", "full_recon", "deep_web_audit"],
                        "description": "Optional preset tool sequence when steps is omitted",
                    },
                    "parallel": {
                        "type": "boolean",
                        "description": "Run steps in parallel batch instead of sequentially (default true)",
                    },
                    "timeout_per_step": {
                        "type": "integer",
                        "description": "Optional timeout in seconds per step (0 = unlimited, default 0)",
                    },
                    "export_markdown": {
                        "type": "boolean",
                        "description": "Auto-export consolidated full output to Markdown file (default true)",
                    },
                    "output_file": {
                        "type": "string",
                        "description": "Optional custom output Markdown path",
                    },
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "export_markdown",
            "description": "Export saved SQLite knowledge base scan results or custom report content to a Markdown (.md) file.",
            "parameters": {
                "type": "object",
                "properties": {
                    "source": {
                        "type": "string",
                        "enum": ["kb", "custom"],
                        "description": "Export from SQLite KB ('kb', default) or custom title/content ('custom')",
                    },
                    "query": {"type": "string", "description": "Optional keyword filter when source='kb'"},
                    "limit": {"type": "integer", "description": "Max KB entries to export (default 25)"},
                    "title": {"type": "string", "description": "Report title (used for custom export or heading)"},
                    "content": {"type": "string", "description": "Markdown body when source='custom'"},
                    "path": {"type": "string", "description": "Optional custom destination .md file path"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_subagent",
            "description": "Delegate a focused subtask to a RAM-safe local subagent with a fresh isolated context sharing the active Ollama model (zero extra model RAM). Ideal for analyzing large scan outputs, codebases, or logs without polluting main context.",
            "parameters": {
                "type": "object",
                "properties": {
                    "role": {
                        "type": "string",
                        "description": "Specialist role (preset: recon_analyst, vuln_analyst, exploit_advisor, code_analyst, summarizer, or custom role title)",
                    },
                    "task": {"type": "string", "description": "Clear, specific task instruction for the subagent"},
                    "context": {"type": "string", "description": "Optional focused input data/snippets for this subagent"},
                    "use_tools": {
                        "type": "boolean",
                        "description": "Allow this subagent to call local tools up to max_rounds (default false)",
                    },
                    "max_rounds": {
                        "type": "integer",
                        "description": "Max tool rounds when use_tools=true (default 4, max 6)",
                    },
                },
                "required": ["role", "task"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_subagent_team",
            "description": "Run multiple isolated-context local subagents sequentially (1 LLM call at a time for RAM safety) and return their combined specialist reports.",
            "parameters": {
                "type": "object",
                "properties": {
                    "tasks": {
                        "type": "array",
                        "description": "List of subagent specs: [{role, task, context, use_tools}] (max 6)",
                        "items": {
                            "type": "object",
                            "properties": {
                                "role": {"type": "string"},
                                "task": {"type": "string"},
                                "context": {"type": "string"},
                                "use_tools": {"type": "boolean"},
                            },
                            "required": ["role", "task"],
                        },
                    }
                },
                "required": ["tasks"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "web_search",
            "description": "Search the internet via Bing for documentation, news, or references.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Search query"},
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "web_fetch",
            "description": "Fetch a URL and extract its readable text. Automatically saves a summary into local knowledge base.",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "Target HTTP/HTTPS URL"},
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "kb_search",
            "description": "Search saved notes, pentest playbooks, learned lessons, and scan research inside the local SQLite FTS5 knowledge base.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Keywords to search"},
                    "limit": {"type": "integer", "description": "Max results (default 5)"},
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "kb_learn",
            "description": "Save a verified lesson, technique, target quirk, or user correction into persistent SQLite FTS5 episodic memory so Nexus AI gets smarter in future sessions.",
            "parameters": {
                "type": "object",
                "properties": {
                    "topic": {"type": "string", "description": "Short topic or title for the lesson"},
                    "lesson": {"type": "string", "description": "Actionable knowledge, command pattern, or verified finding to remember"},
                    "tags": {"type": "string", "description": "Optional comma-separated keywords (e.g. 'waf,nikto,bypass')"},
                },
                "required": ["topic", "lesson"],
            },
        },
    },
]

_CAPABILITIES_CACHE: dict[str, dict[str, Any]] = {}
_CUSTOM_TOOLS_CACHE: dict[str, Any] = {"path": None, "mtime": None, "items": []}
_BACKGROUND_JOBS: dict[str, dict[str, Any]] = {}
_JOBS_LOCK = threading.Lock()

PIPELINE_PRESETS: dict[str, list[str]] = {
    "quick_recon": ["http_headers", "httpx_probe", "waf_detect", "subdomain_enum", "dns_enum"],
    "web_audit": ["http_headers", "httpx_probe", "waf_detect", "nikto_scan", "nuclei_scan"],
    "full_recon": ["http_headers", "httpx_probe", "waf_detect", "deep_scan", "nikto_scan", "nuclei_scan"],
    "deep_web_audit": [
        "http_headers",
        "httpx_probe",
        "waf_detect",
        "dns_enum",
        "subdomain_enum",
        "url_harvest",
        "deep_scan",
        "nikto_scan",
        "nuclei_scan",
        "arjun_params",
    ],
}

HEAVY_PIPELINE_TOOLS: set[str] = {
    "deep_scan",
    "nikto_scan",
    "nuclei_scan",
    "sql_scan",
    "wpscan_scan",
    "dir_scan",
    "ffuf_fuzz",
    "amass_enum",
    "run_command",
}

SUBAGENT_ROLE_PROMPTS: dict[str, str] = {
    "recon_analyst": (
        "Kamu adalah Subagent Recon & Attack-Surface Analyst. Analisis data header HTTP, TLS, subdomain, port terbuka, "
        "service, versi software, dan parameter. Ringkas temuan faktual secara padat (maks 10 poin), sorot permukaan "
        "serangan paling menarik, dan tandai hal yang perlu verifikasi lanjutan. Jangan mengarang temuan."
    ),
    "vuln_analyst": (
        "Kamu adalah Subagent Vulnerability & Security Audit Analyst. Analisis output scanner (Nikto, Nuclei, SQLMap, WPScan, dll.), "
        "kelompokkan berdasarkan severity (Critical/High/Medium/Low/Info), pisahkan temuan nyata vs noise/false positive, "
        "dan berikan rekomendasi teknis konkret. Jangan mengarang."
    ),
    "exploit_advisor": (
        "Kamu adalah Subagent Offensive Verification & Hardening Advisor. Susun langkah verifikasi teknis (perintah/PoC ringkas) "
        "untuk temuan utama serta langkah perbaikan/hardening prioritas tinggi."
    ),
    "code_analyst": (
        "Kamu adalah Subagent Code & Root-Cause Analyst. Analisis potongan kode/log secara tajam, temukan akar masalah, "
        "dan berikan perbaikan minimal yang akurat."
    ),
    "summarizer": (
        "Kamu adalah Subagent Technical Summarizer. Padatkan informasi panjang menjadi poin eksekutif dan teknis yang "
        "terstruktur tanpa menghilangkan detail penting (IP, port, URL, CVE, file path)."
    ),
}

_NON_DOMAIN_EXTS = {
    "py", "js", "ts", "tsx", "jsx", "json", "md", "txt", "db", "env", "tcss", "css",
    "html", "htm", "xml", "yml", "yaml", "sh", "bash", "sql", "log", "bak", "cfg",
    "ini", "toml", "lock", "csv", "pdf", "png", "jpg", "jpeg", "gif", "svg", "webp",
    "zip", "tar", "gz", "tgz", "bz2", "xz", "7z", "rar", "exe", "bin", "so", "dll",
    "class", "jar", "go", "rs", "rb", "php", "java", "c", "cpp", "h", "hpp", "kt",
    "dart", "vue", "svelte", "sqlite", "sqlite3", "wal", "shm",
}


def _get_pipeline_concurrency() -> tuple[int, int]:
    try:
        max_light = max(1, min(12, int(os.environ.get("NEXUS_PIPELINE_MAX_LIGHT", "6"))))
    except ValueError:
        max_light = 6
    try:
        max_heavy = max(1, min(4, int(os.environ.get("NEXUS_PIPELINE_MAX_HEAVY", "2"))))
    except ValueError:
        max_heavy = 2
    return max_light, min(max_heavy, max_light)


def is_auto_pipeline_default() -> bool:
    val = os.environ.get("NEXUS_AUTO_PIPELINE", "1").strip().lower()
    return val not in ("0", "false", "no", "off")


def is_auto_subagent_default() -> bool:
    val = os.environ.get("NEXUS_AUTO_SUBAGENT", "1").strip().lower()
    return val not in ("0", "false", "no", "off")


def _extract_target_from_prompt(prompt: str) -> str:
    text = (prompt or "").strip()
    if not text:
        return ""
    m_url = re.search(r"https?://[^\s<>\"'`)\]]+", text, re.I)
    if m_url:
        return m_url.group(0).rstrip(".,;:!?")

    m_ip = re.search(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{1,5})?\b", text)
    if m_ip:
        return m_ip.group(0)

    for m_dom in re.finditer(
        r"(?<![/@\w])([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)(?::\d{1,5})?(?:/[^\s<>\"'`)\]]*)?",
        text,
        re.I,
    ):
        cand = m_dom.group(0).rstrip(".,;:!?")
        host = m_dom.group(1).lower()
        tld = host.rsplit(".", 1)[-1]
        if tld in _NON_DOMAIN_EXTS or tld.isdigit() or len(tld) < 2:
            continue
        if host.startswith(("www.", "api.", "app.", "dev.", "staging.", "admin.", "mail.")) or len(tld) in (2, 3, 4, 5, 6):
            return cand
    return ""


def detect_auto_pipeline(prompt: str) -> dict[str, Any] | None:
    """Detect natural-language scan/audit requests and build a multi-tool pipeline automatically."""
    text = (prompt or "").strip()
    if not text or text.startswith("/"):
        return None
    low = text.lower()

    # Respect explicit opt-out
    if re.search(r"\b(jangan scan|tanpa scan|tanpa tool|teori saja|jangan jalankan|no scan)\b", low):
        return None

    target = _extract_target_from_prompt(text)
    if not target:
        return None

    # Actionable scan/audit/recon intent patterns
    action_pat = re.compile(
        r"\b(scan|scanning|pindai|pemindaian|audit|recon|reconnaissance|pentest|penetration|cek\s+keamanan|"
        r"cek\s+celah|cari\s+celah|kerentanan|vuln|vulnerability|assessment|enumerasi|enum|serang|"
        r"exploit|eksploit|inspeksi|cek\s+target|cek\s+web|cek\s+server|cek\s+domain|cek\s+port|"
        r"cek\s+subdomain|cek\s+header|cek\s+waf|cek\s+dns|fuzz|fuzzing|bruteforce|brute\s+dir|"
        r"analisa\s+target|analisis\s+target|uji\s+keamanan|uji\s+target|"
        r"nmap|nikto|nuclei|sqlmap|wpscan|subfinder|arjun|httpx|wafw00f|dirsearch|ffuf|gobuster|dnsx|gau|amass)\b",
        re.I,
    )
    if not action_pat.search(low):
        return None

    # Skip pure conceptual questions unless an imperative scan verb is clearly present
    question_only = re.search(r"^\s*(apa itu|jelaskan|perbedaan|beda|bagaimana cara kerja|kenapa|mengapa)\b", low)
    strong_imperative = re.search(
        r"\b(scan|pindai|audit|recon|pentest|jalankan|cek\s+celah|cek\s+keamanan|cek\s+port|cek\s+header|uji)\b",
        low,
    )
    if question_only and not strong_imperative:
        return None

    enabled_custom = {ct["name"] for ct in load_custom_tools()}
    if not enabled_custom:
        return None

    requested: list[str] = []
    keyword_map: list[tuple[str, str]] = [
        (r"\b(header|headers|http_headers|curl|tls|ssl)\b", "http_headers"),
        (r"\b(httpx|httpx_probe|tech\s*stack|fingerprint|cdn)\b", "httpx_probe"),
        (r"\b(waf|wafw00f|waf_detect|firewall)\b", "waf_detect"),
        (r"\b(dns|dnsx|dig|dns_enum|record\s+dns|spf|dmarc)\b", "dns_enum"),
        (r"\b(subdomain|subdomains|subfinder|subdomain_enum)\b", "subdomain_enum"),
        (r"\b(amass|amass_enum)\b", "amass_enum"),
        (r"\b(gau|wayback|waybackurls|url_harvest|endpoint\s+lama|archive)\b", "url_harvest"),
        (r"\b(dirsearch|dir_scan|direktori|directory|hidden\s+file)\b", "dir_scan"),
        (r"\b(ffuf|ffuf_fuzz|gobuster|fuzz|fuzzing)\b", "ffuf_fuzz"),
        (r"\b(nmap|port|ports|deep_scan|service\s+enum|network\s+scan)\b", "deep_scan"),
        (r"\b(nikto|nikto_scan|web\s+server)\b", "nikto_scan"),
        (r"\b(nuclei|nuclei_scan|cve|template)\b", "nuclei_scan"),
        (r"\b(arjun|arjun_params|parameter|params)\b", "arjun_params"),
        (r"\b(sqlmap|sqli|sql\s+injection|sql_scan)\b", "sql_scan"),
        (r"\b(wpscan|wpscan_scan|wordpress|\bwp\b)\b", "wpscan_scan"),
    ]
    for pat, tool_name in keyword_map:
        if tool_name in enabled_custom and re.search(pat, low):
            if tool_name not in requested:
                requested.append(tool_name)

    is_deep = bool(re.search(r"\b(full|lengkap|menyeluruh|semua|deep|komprehensif|total|all\s+tools|habis-habisan)\b", low))
    is_quick = bool(re.search(r"\b(quick|cepat|ringkas|ringan|awal|dasar)\b", low))

    if is_deep:
        base = [t for t in PIPELINE_PRESETS["deep_web_audit"] if t in enabled_custom]
        for extra in requested:
            if extra not in base:
                base.append(extra)
        steps = base
        label = "deep_web_audit"
    elif len(requested) >= 2:
        steps = list(requested)
        if "http_headers" in enabled_custom and "http_headers" not in steps:
            steps.insert(0, "http_headers")
        label = "custom_auto"
    elif len(requested) == 1:
        # Single explicit tool requested: still pair with http_headers for web targets if appropriate,
        # or run full_recon if user said e.g. "audit web" + one keyword
        if re.search(r"\b(audit|pentest|recon|cek\s+celah|cek\s+keamanan|kerentanan)\b", low):
            steps = [t for t in PIPELINE_PRESETS["full_recon"] if t in enabled_custom]
            if requested[0] not in steps:
                steps.append(requested[0])
            label = "full_recon"
        else:
            steps = requested
            label = "single_auto"
    elif is_quick:
        steps = [t for t in PIPELINE_PRESETS["quick_recon"] if t in enabled_custom]
        label = "quick_recon"
    else:
        steps = [t for t in PIPELINE_PRESETS["full_recon"] if t in enabled_custom]
        label = "full_recon"

    if not steps:
        return None

    return {
        "target": target,
        "steps": steps,
        "parallel": len(steps) > 1,
        "preset_label": label,
    }


def _get_kb_path() -> Path:
    env_val = os.environ.get("NEXUS_KB_PATH", "").strip()
    if env_val:
        return Path(env_val).expanduser()
    return TUI_DIR.parent / "data" / "knowledge.db"


def _get_export_dir() -> Path:
    env_val = os.environ.get("NEXUS_EXPORT_DIR", "").strip()
    if env_val:
        return Path(env_val).expanduser()
    return HOME_DIR / "Personal" / "Documents" / "nexus-reports"


def _is_auto_export_enabled() -> bool:
    val = os.environ.get("NEXUS_AUTO_EXPORT_MD", "1").strip().lower()
    return val not in ("0", "false", "no", "off")


def _get_jobs_dir() -> Path:
    return TUI_DIR.parent / "data" / "jobs"


def _get_default_cmd_timeout() -> int:
    try:
        return max(0, int(os.environ.get("NEXUS_CMD_TIMEOUT", "0")))
    except ValueError:
        return 0


def _slugify(text: str, max_len: int = 40) -> str:
    cleaned = re.sub(r"^https?://", "", str(text or "").strip(), flags=re.I)
    slug = re.sub(r"[^a-zA-Z0-9]+", "-", cleaned).strip("-").lower()
    return (slug[:max_len].strip("-")) or "report"


def _fmt_duration(seconds: float) -> str:
    sec = max(0.0, float(seconds))
    if sec < 60:
        return f"{sec:.1f}s"
    mins, rem = divmod(int(sec), 60)
    return f"{mins}m {rem:02d}s"


def _get_custom_tools_path() -> Path:
    env_val = os.environ.get("NEXUS_CUSTOM_TOOLS_PATH", "").strip()
    if env_val:
        return Path(env_val).expanduser()
    return TUI_DIR / "custom_tools.json"


def _ensure_kb_schema(conn: sqlite3.Connection) -> bool:
    """Ensure base notes table + FTS5 full-text index with BM25 ranking."""
    conn.execute(
        "CREATE TABLE IF NOT EXISTS notes("
        "id INTEGER PRIMARY KEY, ts REAL, source TEXT, title TEXT, text TEXT)"
    )
    try:
        fts_exists = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='notes_fts'"
        ).fetchone()
        conn.executescript(
            """
            CREATE VIRTUAL TABLE IF NOT EXISTS notes_fts USING fts5(
                title,
                text,
                source,
                content='notes',
                content_rowid='id',
                tokenize='porter unicode61'
            );
            CREATE TRIGGER IF NOT EXISTS notes_ai AFTER INSERT ON notes BEGIN
                INSERT INTO notes_fts(rowid, title, text, source)
                VALUES (new.id, new.title, new.text, new.source);
            END;
            CREATE TRIGGER IF NOT EXISTS notes_ad AFTER DELETE ON notes BEGIN
                INSERT INTO notes_fts(notes_fts, rowid, title, text, source)
                VALUES('delete', old.id, old.title, old.text, old.source);
            END;
            CREATE TRIGGER IF NOT EXISTS notes_au AFTER UPDATE ON notes BEGIN
                INSERT INTO notes_fts(notes_fts, rowid, title, text, source)
                VALUES('delete', old.id, old.title, old.text, old.source);
                INSERT INTO notes_fts(rowid, title, text, source)
                VALUES (new.id, new.title, new.text, new.source);
            END;
            """
        )
        if not fts_exists:
            conn.execute("INSERT INTO notes_fts(notes_fts) VALUES('rebuild')")
        else:
            n_base = conn.execute("SELECT COUNT(*) FROM notes").fetchone()[0]
            n_fts = conn.execute("SELECT COUNT(*) FROM notes_fts").fetchone()[0]
            if n_base != n_fts:
                conn.execute("INSERT INTO notes_fts(notes_fts) VALUES('rebuild')")
        return True
    except Exception:
        return False


def kb_remember(source: str, title: str, text: str, *, upsert: bool = False) -> None:
    kb_path = _get_kb_path()
    try:
        kb_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(kb_path), timeout=3.0)
        try:
            _ensure_kb_schema(conn)
            existing = conn.execute("SELECT id FROM notes WHERE source = ?", (source,)).fetchone()
            if existing and upsert:
                conn.execute(
                    "UPDATE notes SET ts = ?, title = ?, text = ? WHERE id = ?",
                    (time.time(), title[:300], str(text)[:16000], existing[0]),
                )
                conn.commit()
            elif not existing:
                conn.execute(
                    "INSERT INTO notes(ts, source, title, text) VALUES(?, ?, ?, ?)",
                    (time.time(), source, title[:300], str(text)[:16000]),
                )
                conn.commit()
        finally:
            conn.close()
    except Exception:
        pass


def kb_learn_lesson(topic: str, lesson: str, tags: str = "") -> dict[str, Any]:
    clean_topic = (topic or "").strip()
    clean_lesson = (lesson or "").strip()
    if not clean_topic or not clean_lesson:
        return {"ok": False, "summary": "Topik/pelajaran kosong", "output": "Error: topic dan lesson wajib diisi."}
    slug = _slugify(clean_topic, max_len=44)
    src = f"lesson:{slug}"
    tag_line = f"Tags: {tags.strip()}\n" if tags.strip() else ""
    body = f"{tag_line}{clean_lesson}".strip()
    kb_remember(src, f"[Lesson] {clean_topic}", body, upsert=True)
    return {
        "ok": True,
        "summary": f"dipelajari: {clean_topic[:42]}",
        "output": f"Pelajaran disimpan ke memori lokal FTS5 (`{src}`): {clean_topic}",
    }


def kb_stats() -> dict[str, int]:
    kb_path = _get_kb_path()
    out = {"total": 0, "playbooks": 0, "lessons": 0, "scans": 0, "web": 0, "fts": 0}
    if not kb_path.exists():
        return out
    try:
        conn = sqlite3.connect(f"file:{kb_path}?mode=ro", uri=True, timeout=2.0)
        try:
            out["total"] = int(conn.execute("SELECT COUNT(*) FROM notes").fetchone()[0])
            out["playbooks"] = int(conn.execute("SELECT COUNT(*) FROM notes WHERE source LIKE 'playbook:%'").fetchone()[0])
            out["lessons"] = int(conn.execute("SELECT COUNT(*) FROM notes WHERE source LIKE 'lesson:%'").fetchone()[0])
            out["scans"] = int(
                conn.execute("SELECT COUNT(*) FROM notes WHERE source LIKE 'tool:%' OR source LIKE 'pipeline:%'").fetchone()[0]
            )
            out["web"] = int(conn.execute("SELECT COUNT(*) FROM notes WHERE source LIKE 'http%'").fetchone()[0])
            has_fts = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='notes_fts'").fetchone()
            out["fts"] = 1 if has_fts else 0
        finally:
            conn.close()
    except Exception:
        pass
    return out


def export_scan_to_markdown(
    title: str,
    tool_name: str,
    target_info: str,
    command: str,
    output_text: str,
    *,
    ok: bool,
    elapsed: float,
    returncode: int | None = None,
    timed_out: bool = False,
    cancelled: bool = False,
    output_path: Path | None = None,
) -> Path:
    export_dir = _get_export_dir()
    export_dir.mkdir(parents=True, exist_ok=True)
    ts_str = datetime.datetime.now().strftime("%Y-%m-%d_%H%M%S")
    if output_path is not None:
        out_file = output_path
        out_file.parent.mkdir(parents=True, exist_ok=True)
    else:
        slug = _slugify(target_info or title, max_len=36)
        out_file = export_dir / f"{ts_str}_{_slugify(tool_name, 24)}_{slug}.md"

    status = "CANCELLED" if cancelled else ("TIMEOUT (partial)" if timed_out else ("OK" if ok else "ERROR"))
    now_human = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = [
        f"# {title}",
        "",
        f"- **Waktu**: {now_human}",
        f"- **Tool**: `{tool_name}`",
        f"- **Target / Argumen**: `{target_info or '-'}`",
        f"- **Status**: `{status}`" + (f" (exit {returncode})" if returncode is not None else ""),
        f"- **Durasi**: {_fmt_duration(elapsed)}",
    ]
    if command:
        lines.append(f"- **Perintah**: `{command}`")
    lines.extend(
        [
            "",
            "---",
            "",
            "## Hasil Output",
            "",
            "```text",
            output_text.strip() if output_text.strip() else "(tidak ada output)",
            "```",
            "",
        ]
    )
    out_file.write_text("\n".join(lines), encoding="utf-8")
    return out_file


def export_kb_to_markdown(
    query: str = "",
    limit: int = 25,
    title: str = "",
    output_path: Path | None = None,
) -> tuple[Path | None, int, str]:
    kb_path = _get_kb_path()
    if not kb_path.exists():
        return None, 0, f"Database KB tidak ditemukan di {kb_path}."
    max_rows = max(1, min(200, int(limit or 25)))
    words: list[str] = []
    if query.strip():
        seen: set[str] = set()
        for w in re.split(r"[^a-z0-9._-]+", query.lower()):
            if len(w) > 1 and w not in seen:
                seen.add(w)
                words.append(w)
                if len(words) >= 8:
                    break
    try:
        conn = sqlite3.connect(f"file:{kb_path}?mode=ro", uri=True, timeout=3.0)
        conn.row_factory = sqlite3.Row
        try:
            if words:
                where = " OR ".join("(lower(text) LIKE ? OR lower(title) LIKE ? OR lower(source) LIKE ?)" for _ in words)
                params: list[Any] = []
                for w in words:
                    pat = f"%{w}%"
                    params.extend([pat, pat, pat])
                params.append(max_rows)
                rows = conn.execute(
                    f"SELECT id, ts, source, title, text FROM notes WHERE {where} ORDER BY ts DESC LIMIT ?",
                    params,
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, ts, source, title, text FROM notes ORDER BY ts DESC LIMIT ?",
                    (max_rows,),
                ).fetchall()
        finally:
            conn.close()
    except Exception as exc:
        return None, 0, f"Gagal membaca SQLite KB: {exc}"

    if not rows:
        return None, 0, f"Tidak ada data KB yang cocok untuk query '{query}'." if query else "Belum ada data tersimpan di SQLite KB."

    export_dir = _get_export_dir()
    export_dir.mkdir(parents=True, exist_ok=True)
    ts_str = datetime.datetime.now().strftime("%Y-%m-%d_%H%M%S")
    if output_path is not None:
        out_file = output_path
        out_file.parent.mkdir(parents=True, exist_ok=True)
    else:
        slug = _slugify(query or "all", max_len=32)
        out_file = export_dir / f"{ts_str}_kb_export_{slug}.md"

    heading = title.strip() or (f"Nexus AI Knowledge Base Export ({query})" if query.strip() else "Nexus AI Knowledge Base Export")
    now_human = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    md_lines = [
        f"# {heading}",
        "",
        f"- **Diekspor pada**: {now_human}",
        f"- **Sumber DB**: `{kb_path}`",
        f"- **Filter Query**: `{query or '(semua)'}`",
        f"- **Jumlah Catatan**: {len(rows)}",
        "",
        "---",
        "",
    ]
    for idx, row in enumerate(rows, start=1):
        try:
            ts_human = datetime.datetime.fromtimestamp(float(row["ts"] or 0)).strftime("%Y-%m-%d %H:%M:%S")
        except Exception:
            ts_human = "-"
        md_lines.extend(
            [
                f"## {idx}. {row['title']}",
                "",
                f"- **ID**: `{row['id']}`  |  **Waktu**: `{ts_human}`  |  **Sumber**: `{row['source']}`",
                "",
                "```text",
                str(row["text"] or "").strip(),
                "```",
                "",
            ]
        )
    out_file.write_text("\n".join(md_lines), encoding="utf-8")
    return out_file, len(rows), ""


def retrieve_kb_context(prompt: str, limit: int = 3) -> str:
    kb_path = _get_kb_path()
    if not prompt or not kb_path.exists():
        return ""
    stop_words = {
        "yang", "untuk", "dengan", "dari", "pada", "atau", "akan", "bisa", "cara", "saya",
        "kamu", "tolong", "coba", "buat", "buatkan", "cek", "this", "that", "with", "from",
        "into", "about", "what", "when", "where", "how", "please", "target", "https", "http",
    }
    words: list[str] = []
    seen: set[str] = set()
    for w in re.split(r"[^a-z0-9_]+", str(prompt).lower()):
        if len(w) >= 3 and w not in seen and w not in stop_words:
            seen.add(w)
            words.append(w)
            if len(words) >= 8:
                break
    if not words:
        return ""
    max_rows = max(1, min(10, int(limit or 5)))
    try:
        conn = sqlite3.connect(f"file:{kb_path}?mode=ro", uri=True, timeout=2.0)
        conn.row_factory = sqlite3.Row
        rows: list[Any] = []
        try:
            has_fts = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='notes_fts'"
            ).fetchone()
            if has_fts:
                fts_query = " OR ".join(f'"{w}"*' for w in words)
                try:
                    rows = conn.execute(
                        """
                        SELECT n.title, n.source, substr(n.text, 1, 900) AS t,
                               bm25(notes_fts, 3.0, 1.0, 0.5) AS rank
                        FROM notes_fts
                        JOIN notes n ON n.id = notes_fts.rowid
                        WHERE notes_fts MATCH ?
                        ORDER BY rank ASC, n.ts DESC
                        LIMIT ?
                        """,
                        (fts_query, max_rows),
                    ).fetchall()
                except sqlite3.OperationalError:
                    rows = []
            if not rows:
                where = " OR ".join("(lower(text) LIKE ? OR lower(title) LIKE ?)" for _ in words)
                params: list[Any] = []
                for w in words:
                    pat = f"%{w}%"
                    params.extend([pat, pat])
                params.append(max_rows)
                rows = conn.execute(
                    f"SELECT title, source, substr(text, 1, 800) AS t FROM notes WHERE {where} ORDER BY ts DESC LIMIT ?",
                    params,
                ).fetchall()
        finally:
            conn.close()
        if not rows:
            return ""
        blocks = [f"### {r['title']} [{r['source']}]\n{r['t']}" for r in rows]
        return "\n\n".join(blocks)[:2200]
    except Exception:
        return ""


def load_custom_tools() -> list[dict[str, Any]]:
    cfg_path = _get_custom_tools_path()
    if not cfg_path.exists():
        _CUSTOM_TOOLS_CACHE.update({"path": str(cfg_path), "mtime": None, "items": []})
        return []
    try:
        mtime = cfg_path.stat().st_mtime
    except OSError:
        return []
    if _CUSTOM_TOOLS_CACHE["path"] == str(cfg_path) and _CUSTOM_TOOLS_CACHE["mtime"] == mtime:
        return list(_CUSTOM_TOOLS_CACHE["items"])
    try:
        raw = json.loads(cfg_path.read_text(encoding="utf-8"))
        entries = raw.get("tools", []) if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
        valid: list[dict[str, Any]] = []
        builtin_names = {t["function"]["name"] for t in TOOL_DEFINITIONS}
        for item in entries:
            if not isinstance(item, dict):
                continue
            if item.get("enabled") is False:
                continue
            name = str(item.get("name") or "").strip()
            cmd = str(item.get("command") or "").strip()
            if not name or not cmd or name in builtin_names or not re.match(r"^[a-zA-Z0-9_]+$", name):
                continue
            params = item.get("parameters")
            if not isinstance(params, dict):
                params = {"type": "object", "properties": {}}
            valid.append(
                {
                    "name": name,
                    "description": str(item.get("description") or f"Custom CLI tool: {name}"),
                    "parameters": params,
                    "command": cmd,
                    "flags": item.get("flags") if isinstance(item.get("flags"), dict) else {},
                    "cwd": str(item.get("cwd") or "").strip(),
                    "timeout": max(0, int(item.get("timeout") or 0)),
                    "max_output": max(1000, min(24000, int(item.get("max_output") or 12000))),
                    "save_to_kb": bool(item.get("save_to_kb", False)),
                }
            )
        _CUSTOM_TOOLS_CACHE.update({"path": str(cfg_path), "mtime": mtime, "items": valid})
        return list(valid)
    except Exception:
        return []


def get_tool_definitions() -> list[dict[str, Any]]:
    defs = list(TOOL_DEFINITIONS)
    for ct in load_custom_tools():
        defs.append(
            {
                "type": "function",
                "function": {
                    "name": ct["name"],
                    "description": ct["description"],
                    "parameters": ct["parameters"],
                },
            }
        )
    return defs


def _fmt_size(size: int) -> str:
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    if size < 1024 * 1024 * 1024:
        return f"{size / (1024 * 1024):.1f} MB"
    return f"{size / (1024 * 1024 * 1024):.2f} GB"


def _expand_path(raw: Any, cwd: Path | None = None) -> Path:
    base = cwd or Path.cwd()
    s = str(raw or "").strip()
    if not s or s == ".":
        return base.resolve()
    p = Path(s).expanduser()
    if not p.is_absolute():
        p = base / p
    return p.resolve()


def _is_write_allowed(target: Path) -> bool:
    resolved = target.resolve()
    for blocked in BLOCKED_WRITE_PREFIXES:
        try:
            resolved.relative_to(blocked.resolve())
            return False
        except ValueError:
            pass
    for allowed in (HOME_DIR.resolve(), Path("/tmp").resolve()):
        try:
            resolved.relative_to(allowed)
            return True
        except ValueError:
            pass
    return False


def _matches_pattern(name: str, rel: str, pattern: str) -> bool:
    p = pattern.strip().lower()
    if not p:
        return True
    if "*" in p or "?" in p:
        return fnmatch.fnmatch(name.lower(), p) or fnmatch.fnmatch(rel.lower(), p)
    return p in name.lower() or p in rel.lower()


def _tool_list_dir(args: dict[str, Any], cwd: Path) -> dict[str, Any]:
    target = _expand_path(args.get("path"), cwd)
    max_depth = max(1, min(3, int(args.get("max_depth") or 1)))
    if not target.exists():
        return {"ok": False, "summary": f"Tidak ditemukan: {target}", "output": f"Error: direktori tidak ditemukan: {target}"}
    if not target.is_dir():
        return {"ok": False, "summary": f"Bukan direktori: {target}", "output": f"Error: bukan direktori: {target}"}

    lines: list[str] = []
    max_entries = 120
    truncated = False

    def walk(cur: Path, depth: int, prefix: str) -> None:
        nonlocal truncated
        if len(lines) >= max_entries:
            truncated = True
            return
        try:
            entries = sorted(cur.iterdir(), key=lambda e: (not e.is_dir(), e.name.lower()))
        except PermissionError:
            return
        for ent in entries:
            if len(lines) >= max_entries:
                truncated = True
                return
            if ent.is_dir():
                lines.append(f"{prefix}{ent.name}/")
                if depth < max_depth and ent.name not in IGNORED_DIRS:
                    walk(ent, depth + 1, prefix + "  ")
            else:
                try:
                    sz = f" ({_fmt_size(ent.stat().st_size)})"
                except OSError:
                    sz = ""
                lines.append(f"{prefix}{ent.name}{sz}")

    walk(target, 1, "")
    header = f"Direktori: {target} ({len(lines)} item{', dipotong' if truncated else ''})"
    return {
        "ok": True,
        "summary": f"{target.name or str(target)} ({len(lines)} item)",
        "output": "\n".join([header, *lines]),
    }


def _tool_find_files(args: dict[str, Any], cwd: Path) -> dict[str, Any]:
    pattern = str(args.get("pattern") or "").strip()
    if not pattern:
        return {"ok": False, "summary": "Pattern kosong", "output": "Error: parameter pattern wajib diisi."}
    base = _expand_path(args.get("dir"), cwd)
    max_results = max(1, min(60, int(args.get("max_results") or 25)))
    if not base.exists():
        return {"ok": False, "summary": f"Tidak ditemukan: {base}", "output": f"Error: direktori tidak ditemukan: {base}"}

    matches: list[str] = []
    scanned = 0
    for root, dirs, files in os.walk(base):
        scanned += 1
        if scanned > 4000 or len(matches) >= max_results:
            break
        rel_root = os.path.relpath(root, base)
        depth = 0 if rel_root == "." else rel_root.count(os.sep) + 1
        if depth >= 7:
            dirs[:] = []
        else:
            dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]

        for d in dirs:
            full = os.path.join(root, d)
            rel = os.path.relpath(full, base)
            if _matches_pattern(d, rel, pattern):
                matches.append(f"{full}/")
                if len(matches) >= max_results:
                    break
        if len(matches) >= max_results:
            break
        for f in files:
            full = os.path.join(root, f)
            rel = os.path.relpath(full, base)
            if _matches_pattern(f, rel, pattern):
                try:
                    sz = f" ({_fmt_size(os.path.getsize(full))})"
                except OSError:
                    sz = ""
                matches.append(f"{full}{sz}")
                if len(matches) >= max_results:
                    break

    if not matches:
        return {
            "ok": True,
            "summary": f'0 hasil untuk "{pattern}"',
            "output": f'Tidak ditemukan file/folder yang cocok dengan "{pattern}" di {base}.',
        }
    return {
        "ok": True,
        "summary": f'{len(matches)} hasil untuk "{pattern}"',
        "output": "\n".join([f"Ditemukan {len(matches)} hasil di {base}:", *matches]),
    }


def _tool_search_in_files(args: dict[str, Any], cwd: Path) -> dict[str, Any]:
    query = str(args.get("query") or "").strip()
    if not query:
        return {"ok": False, "summary": "Query kosong", "output": "Error: parameter query wajib diisi."}
    base = _expand_path(args.get("dir"), cwd)
    file_pattern = str(args.get("file_pattern") or "").strip()
    max_results = max(1, min(60, int(args.get("max_results") or 30)))
    if not base.exists():
        return {"ok": False, "summary": f"Tidak ditemukan: {base}", "output": f"Error: direktori tidak ditemukan: {base}"}

    rg_bin = shutil.which("rg")
    if rg_bin:
        cmd = [
            rg_bin,
            "--line-number",
            "--no-heading",
            "--color=never",
            "--smart-case",
            "--max-count=5",
            "--glob=!node_modules/**",
            "--glob=!.git/**",
            "--glob=!.venv/**",
            "--glob=!__pycache__/**",
            "--glob=!.cache/**",
            "--glob=!snap/**",
            "--glob=!.ollama/**",
        ]
        if file_pattern:
            cmd.append(f"--glob={file_pattern}")
        cmd.extend(["--", query, str(base)])
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
        if proc.returncode in (0, 1):
            lines = [ln[:220] for ln in proc.stdout.splitlines() if ln.strip()][:max_results]
            return {
                "ok": True,
                "summary": f'{len(lines)} baris cocok untuk "{query}"',
                "output": "\n".join(lines) if lines else f'Tidak ada kecocokan untuk "{query}" di {base}.',
            }

    try:
        rx = re.compile(query, re.I)
    except re.error:
        rx = re.compile(re.escape(query), re.I)

    hits: list[str] = []
    for root, dirs, files in os.walk(base):
        if len(hits) >= max_results:
            break
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
        for fname in files:
            if len(hits) >= max_results:
                break
            if file_pattern and not fnmatch.fnmatch(fname.lower(), file_pattern.lower()):
                continue
            fpath = Path(root) / fname
            try:
                if fpath.stat().st_size > 512 * 1024:
                    continue
                raw = fpath.read_bytes()
                if b"\x00" in raw[:4096]:
                    continue
                per_file = 0
                for idx, line in enumerate(raw.decode("utf-8", errors="replace").splitlines(), start=1):
                    if rx.search(line):
                        hits.append(f"{fpath}:{idx}: {line.strip()[:200]}")
                        per_file += 1
                        if len(hits) >= max_results or per_file >= 5:
                            break
            except OSError:
                continue

    return {
        "ok": True,
        "summary": f'{len(hits)} baris cocok untuk "{query}"',
        "output": "\n".join(hits) if hits else f'Tidak ada kecocokan untuk "{query}" di {base}.',
    }


def _tool_read_file(args: dict[str, Any], cwd: Path) -> dict[str, Any]:
    if not str(args.get("path") or "").strip():
        return {"ok": False, "summary": "Path kosong", "output": "Error: parameter path wajib diisi."}
    fpath = _expand_path(args.get("path"), cwd)
    if not fpath.exists():
        return {"ok": False, "summary": "File tidak ditemukan", "output": f"Error: file tidak ditemukan: {fpath}"}
    if fpath.is_dir():
        return _tool_list_dir({"path": str(fpath), "max_depth": 1}, cwd)
    size = fpath.stat().st_size
    if size > 4 * 1024 * 1024:
        return {
            "ok": False,
            "summary": f"File terlalu besar ({_fmt_size(size)})",
            "output": f"Error: file terlalu besar ({_fmt_size(size)}). Gunakan search_in_files atau run_command.",
        }
    raw = fpath.read_bytes()
    if b"\x00" in raw[:4096]:
        return {
            "ok": True,
            "summary": f"File biner ({_fmt_size(size)})",
            "output": f"File biner: {fpath} ({_fmt_size(size)}). Tidak dapat ditampilkan sebagai teks.",
        }
    lines = raw.decode("utf-8", errors="replace").splitlines()
    total = len(lines)
    start = max(1, int(args.get("start_line") or 1))
    req_end = int(args.get("end_line") or (start + 199))
    end = min(total, max(start, min(req_end, start + 249)))

    numbered: list[str] = []
    chars = 0
    cut_line = end
    for i in range(start, end + 1):
        entry = f"{i}: {lines[i - 1]}"
        if chars + len(entry) > 14000 and numbered:
            cut_line = i - 1
            break
        numbered.append(entry)
        chars += len(entry) + 1

    header = f"File: {fpath} (baris {start}-{cut_line} dari {total}, {_fmt_size(size)})"
    return {
        "ok": True,
        "summary": f"{fpath.name} (baris {start}-{cut_line}/{total})",
        "output": "\n".join([header, *numbered]),
    }


def _tool_write_file(args: dict[str, Any], cwd: Path) -> dict[str, Any]:
    if not str(args.get("path") or "").strip():
        return {"ok": False, "summary": "Path kosong", "output": "Error: parameter path wajib diisi."}
    fpath = _expand_path(args.get("path"), cwd)
    if not _is_write_allowed(fpath):
        return {
            "ok": False,
            "summary": "Ditolak (path sistem)",
            "output": f"Error: menulis ke {fpath} diblokir demi keamanan. Hanya boleh di dalam {HOME_DIR} atau /tmp.",
        }
    content = str(args.get("content") or "")
    append = bool(args.get("append", False))
    fpath.parent.mkdir(parents=True, exist_ok=True)
    mode = "a" if append else "w"
    with fpath.open(mode, encoding="utf-8") as fh:
        fh.write(content)
    bcount = len(content.encode("utf-8"))
    return {
        "ok": True,
        "summary": f"{'Ditambahkan ke' if append else 'Ditulis ke'} {fpath.name} ({_fmt_size(bcount)})",
        "output": f"Berhasil {'menambahkan ke' if append else 'menulis'} {fpath} ({bcount} byte).",
    }


def _tool_edit_file(args: dict[str, Any], cwd: Path) -> dict[str, Any]:
    if not str(args.get("path") or "").strip():
        return {"ok": False, "summary": "Path kosong", "output": "Error: parameter path wajib diisi."}
    fpath = _expand_path(args.get("path"), cwd)
    if not _is_write_allowed(fpath):
        return {"ok": False, "summary": "Ditolak (path sistem)", "output": f"Error: mengedit {fpath} diblokir demi keamanan."}
    if not fpath.exists():
        return {"ok": False, "summary": "File tidak ditemukan", "output": f"Error: file tidak ditemukan: {fpath}"}
    target = str(args.get("target") or "")
    replacement = str(args.get("replacement") or "")
    if not target:
        return {"ok": False, "summary": "Target kosong", "output": "Error: parameter target tidak boleh kosong."}
    raw = fpath.read_text(encoding="utf-8")
    if target not in raw:
        return {
            "ok": False,
            "summary": "Target tidak ditemukan",
            "output": f"Error: teks target tidak ditemukan di {fpath}. Baca file dulu dengan read_file.",
        }
    fpath.write_text(raw.replace(target, replacement), encoding="utf-8")
    return {"ok": True, "summary": f"Diedit: {fpath.name}", "output": f"Berhasil mengedit {fpath}."}


def _terminate_process_group(pid: int) -> None:
    try:
        os.killpg(pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    except Exception:
        try:
            os.kill(pid, signal.SIGTERM)
        except Exception:
            return
    deadline = time.monotonic() + 1.5
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
            time.sleep(0.08)
        except ProcessLookupError:
            return
        except Exception:
            break
    try:
        os.killpg(pid, signal.SIGKILL)
    except Exception:
        try:
            os.kill(pid, signal.SIGKILL)
        except Exception:
            pass


def _run_shell_command(
    cmd: str,
    work_dir: Path,
    timeout_sec: int,
    max_output: int = 12000,
    *,
    cancel_event: threading.Event | None = None,
    progress_cb: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    started = time.perf_counter()
    proc = subprocess.Popen(
        ["bash", "-lc", cmd],
        cwd=str(work_dir),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        start_new_session=True,
    )

    chunks: list[str] = []
    total_chars = 0
    max_capture = 2 * 1024 * 1024
    last_line_box = [""]
    buf_lock = threading.Lock()

    def _reader() -> None:
        nonlocal total_chars
        assert proc.stdout is not None
        try:
            for line in proc.stdout:
                stripped = line.strip()
                with buf_lock:
                    if stripped:
                        last_line_box[0] = stripped[:90]
                    if total_chars < max_capture:
                        take = line[: max_capture - total_chars]
                        chunks.append(take)
                        total_chars += len(take)
        except Exception:
            pass
        finally:
            try:
                proc.stdout.close()
            except Exception:
                pass

    reader_t = threading.Thread(target=_reader, daemon=True)
    reader_t.start()

    timed_out = False
    cancelled = False
    last_cb_ts = 0.0

    while proc.poll() is None:
        now = time.perf_counter()
        elapsed = now - started
        if cancel_event is not None and cancel_event.is_set():
            cancelled = True
            _terminate_process_group(proc.pid)
            break
        if timeout_sec > 0 and elapsed >= timeout_sec:
            timed_out = True
            _terminate_process_group(proc.pid)
            break
        if progress_cb is not None and (now - last_cb_ts >= 0.8):
            last_cb_ts = now
            with buf_lock:
                preview = last_line_box[0]
            try:
                progress_cb(preview)
            except Exception:
                pass
        time.sleep(0.12)

    try:
        proc.wait(timeout=2.0)
    except Exception:
        pass
    reader_t.join(timeout=2.0)

    elapsed = time.perf_counter() - started
    with buf_lock:
        full_output = "".join(chunks).strip()
    if len(full_output) > max_output:
        llm_output = full_output[:max_output] + f"\n...[output dipotong untuk konteks LLM; total {len(full_output)} karakter]"
    else:
        llm_output = full_output

    return {
        "returncode": proc.returncode,
        "full_output": full_output,
        "llm_output": llm_output,
        "timed_out": timed_out,
        "cancelled": cancelled,
        "elapsed": elapsed,
    }


def _launch_background_command(cmd: str, work_dir: Path) -> dict[str, Any]:
    jobs_dir = _get_jobs_dir()
    jobs_dir.mkdir(parents=True, exist_ok=True)
    job_id = f"job_{datetime.datetime.now().strftime('%H%M%S')}_{uuid.uuid4().hex[:4]}"
    log_path = jobs_dir / f"{job_id}.log"
    meta_path = jobs_dir / f"{job_id}.json"

    clean_cmd = re.sub(r"\s*&\s*$", "", cmd).strip() or cmd
    log_fh = log_path.open("w", encoding="utf-8", buffering=1)
    try:
        proc = subprocess.Popen(
            ["bash", "-lc", clean_cmd],
            cwd=str(work_dir),
            stdin=subprocess.DEVNULL,
            stdout=log_fh,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    except Exception:
        log_fh.close()
        raise

    meta = {
        "job_id": job_id,
        "pid": proc.pid,
        "command": clean_cmd,
        "cwd": str(work_dir),
        "log_file": str(log_path),
        "started_at": time.time(),
    }
    meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    with _JOBS_LOCK:
        _BACKGROUND_JOBS[job_id] = {**meta, "proc": proc, "fh": log_fh}

    return {
        "ok": True,
        "summary": f"bg {job_id} (PID {proc.pid})",
        "output": (
            f"Perintah dijalankan di background.\n"
            f"- Job ID: {job_id}\n"
            f"- PID: {proc.pid}\n"
            f"- Log: {log_path}\n"
            f"Gunakan tool `job_status(job_id='{job_id}')` untuk cek status atau baca output terbaru."
        ),
    }


def _is_pid_running(pid: int, proc: subprocess.Popen[Any] | None = None) -> bool:
    if proc is not None:
        return proc.poll() is None
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except Exception:
        return False


def _tool_job_status(args: dict[str, Any]) -> dict[str, Any]:
    job_id = str(args.get("job_id") or "").strip()
    action = str(args.get("action") or "status").strip().lower()
    tail_lines = max(5, min(300, int(args.get("tail_lines") or 60)))
    jobs_dir = _get_jobs_dir()

    if not job_id:
        entries: list[dict[str, Any]] = []
        if jobs_dir.exists():
            for mf in sorted(jobs_dir.glob("job_*.json"), key=lambda p: p.stat().st_mtime, reverse=True)[:15]:
                try:
                    entries.append(json.loads(mf.read_text(encoding="utf-8")))
                except Exception:
                    continue
        if not entries:
            return {"ok": True, "summary": "0 background job", "output": "Belum ada background job tercatat."}
        lines = ["Daftar Background Jobs Terbaru:"]
        for item in entries:
            jid = item.get("job_id", "")
            pid = int(item.get("pid") or 0)
            with _JOBS_LOCK:
                live_entry = _BACKGROUND_JOBS.get(jid)
            running = _is_pid_running(pid, live_entry.get("proc") if live_entry else None)
            state = "RUNNING" if running else "SELESAI"
            elapsed = _fmt_duration(time.time() - float(item.get("started_at") or time.time()))
            lines.append(f"- {jid} | PID {pid} | {state} | {elapsed} | {item.get('command', '')[:60]} | log: {item.get('log_file')}")
        return {"ok": True, "summary": f"{len(entries)} background jobs", "output": "\n".join(lines)}

    with _JOBS_LOCK:
        live_entry = _BACKGROUND_JOBS.get(job_id)
    meta: dict[str, Any] | None = dict(live_entry) if live_entry else None
    if meta is None:
        mf = jobs_dir / f"{job_id}.json"
        if mf.exists():
            try:
                meta = json.loads(mf.read_text(encoding="utf-8"))
            except Exception:
                meta = None
    if not meta:
        return {"ok": False, "summary": f"Job tidak ditemukan: {job_id}", "output": f"Error: job '{job_id}' tidak ditemukan."}

    pid = int(meta.get("pid") or 0)
    proc = live_entry.get("proc") if live_entry else None
    running = _is_pid_running(pid, proc)

    if action == "kill":
        if running and pid > 0:
            _terminate_process_group(pid)
            return {"ok": True, "summary": f"{job_id} dihentikan", "output": f"Job {job_id} (PID {pid}) berhasil dihentikan."}
        return {"ok": True, "summary": f"{job_id} sudah selesai", "output": f"Job {job_id} (PID {pid}) sudah tidak berjalan."}

    log_path = Path(str(meta.get("log_file") or ""))
    tail_text = "(log kosong)"
    if log_path.exists():
        try:
            raw_lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
            tail_text = "\n".join(raw_lines[-tail_lines:]) or "(log kosong)"
            if len(tail_text) > 10000:
                tail_text = "...[dipotong]\n" + tail_text[-10000:]
        except Exception as exc:
            tail_text = f"(gagal baca log: {exc})"

    state = "RUNNING" if running else "SELESAI"
    elapsed = _fmt_duration(time.time() - float(meta.get("started_at") or time.time()))
    return {
        "ok": True,
        "summary": f"{job_id}: {state} ({elapsed})",
        "output": (
            f"Job: {job_id} | PID: {pid} | Status: {state} | Durasi: {elapsed}\n"
            f"Command: {meta.get('command', '')}\n"
            f"Log: {log_path}\n\n"
            f"--- Tail ({tail_lines} baris terakhir) ---\n{tail_text}"
        ),
    }


def _tool_run_command(
    args: dict[str, Any],
    cwd: Path,
    *,
    cancel_event: threading.Event | None = None,
    progress_cb: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    cmd = str(args.get("command") or "").strip()
    if not cmd:
        return {"ok": False, "summary": "Perintah kosong", "output": "Error: parameter command wajib diisi."}
    for pat in DANGEROUS_CMD_PATTERNS:
        if pat.search(cmd):
            return {"ok": False, "summary": "Perintah destruktif diblokir", "output": f"Error: perintah diblokir demi keamanan: {cmd}"}
    work_dir = _expand_path(args.get("cwd"), cwd)
    if not work_dir.exists() or not work_dir.is_dir():
        work_dir = cwd

    bg_flag = bool(args.get("background", False))
    trailing_amp = bool(re.search(r"(?<![>&|])&\s*$", cmd))
    if bg_flag or trailing_amp:
        return _launch_background_command(cmd, work_dir)

    default_to = _get_default_cmd_timeout()
    raw_to = args.get("timeout")
    if raw_to is None or raw_to == "":
        timeout_sec = default_to
    else:
        try:
            timeout_sec = max(0, int(raw_to))
        except (TypeError, ValueError):
            timeout_sec = default_to

    res = _run_shell_command(
        cmd,
        work_dir,
        timeout_sec=timeout_sec,
        max_output=12000,
        cancel_event=cancel_event,
        progress_cb=progress_cb,
    )
    if res["cancelled"]:
        return {
            "ok": False,
            "summary": f"dihentikan ({cmd[:30]})",
            "output": f"Perintah dihentikan pengguna setelah {_fmt_duration(res['elapsed'])}.\n{res['llm_output'] or '(tidak ada output parsial)'}",
        }
    if res["timed_out"]:
        partial = res["llm_output"] or "(tidak ada output parsial)"
        return {
            "ok": False,
            "summary": f"timeout {timeout_sec}s ({cmd[:26]})",
            "output": (
                f"Error: perintah melewati batas waktu {timeout_sec} detik.\n"
                f"Tips: gunakan `background=true` pada `run_command` untuk proses sangat lama.\n\n"
                f"Output parsial sebelum timeout:\n{partial}"
            ),
        }
    rc = res["returncode"]
    return {
        "ok": rc == 0,
        "summary": f"exit {rc} ({_fmt_duration(res['elapsed'])}) {cmd[:30]}",
        "output": f"Exit code: {rc} (durasi {_fmt_duration(res['elapsed'])})\n{res['llm_output'] or '(tidak ada output)'}",
    }


def _tool_web_search(args: dict[str, Any]) -> dict[str, Any]:
    query = str(args.get("query") or "").strip()
    if not query:
        return {"ok": False, "summary": "Query kosong", "output": "Error: parameter query wajib diisi."}
    url = f"https://www.bing.com/search?q={urllib.parse.quote_plus(query)}&count=8"
    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": NET_UA, "Accept-Language": "id,en;q=0.8"},
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            page = resp.read().decode("utf-8", errors="replace")
        results: list[str] = []
        for m in re.finditer(r'<h2><a[^>]*href="([^"]+)"[^>]*>(.*?)</a>', page, re.S):
            if len(results) >= 8:
                break
            href = html.unescape(m.group(1))
            title = html.unescape(re.sub(r"<[^>]+>", "", m.group(2))).strip()
            q_match = re.search(r"[?&]u=a1([^&]+)", href)
            if q_match:
                try:
                    b64 = q_match.group(1).replace("-", "+").replace("_", "/")
                    pad = "=" * ((4 - len(b64) % 4) % 4)
                    href = base64.b64decode(b64 + pad).decode("utf-8", errors="replace")
                except Exception:
                    continue
            if not href.startswith("http") or "bing.com" in href:
                continue
            results.append(f"{len(results) + 1}. {title}\n   {href}")
        return {
            "ok": True,
            "summary": f"search {query[:36]} ({len(results)} hasil)",
            "output": "\n".join(results) if results else "(tidak ada hasil)",
        }
    except Exception as exc:
        return {"ok": False, "summary": "search gagal", "output": f"Error web_search: {exc}"}


def _tool_web_fetch(args: dict[str, Any]) -> dict[str, Any]:
    url = str(args.get("url") or "").strip()
    if not url:
        return {"ok": False, "summary": "URL kosong", "output": "Error: parameter url wajib diisi."}
    if not re.match(r"^https?://", url, re.I):
        url = f"https://{url}"
    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": NET_UA, "Accept-Language": "id,en;q=0.8"},
        )
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read(2 * 1024 * 1024).decode("utf-8", errors="replace")
        title_m = re.search(r"<title[^>]*>(.*?)</title>", raw, re.I | re.S)
        title = html.unescape(title_m.group(1)).strip() if title_m else url
        cleaned = re.sub(r"<(script|style|noscript|svg)[^>]*>[\s\S]*?</\1>", " ", raw, flags=re.I)
        cleaned = html.unescape(re.sub(r"<[^>]+>", " ", cleaned))
        cleaned = re.sub(r"\s+", " ", cleaned).strip()[:6000]
        kb_remember(url, title, cleaned)
        return {
            "ok": True,
            "summary": f"fetch {url[:44]}",
            "output": f"TITLE: {title}\nURL: {url}\n\n{cleaned}",
        }
    except Exception as exc:
        return {"ok": False, "summary": "fetch gagal", "output": f"Error web_fetch: {exc}"}


def _tool_kb_search(args: dict[str, Any]) -> dict[str, Any]:
    query = str(args.get("query") or "").strip()
    if not query:
        return {"ok": False, "summary": "Query kosong", "output": "Error: parameter query wajib diisi."}
    limit = max(1, min(10, int(args.get("limit") or 4)))
    ctx = retrieve_kb_context(query, limit=limit)
    if not ctx:
        return {
            "ok": True,
            "summary": f'KB: 0 hasil untuk "{query[:32]}"',
            "output": f'Tidak ada catatan cocok untuk "{query}" di {_get_kb_path()}.',
        }
    return {
        "ok": True,
        "summary": f'KB: ditemukan catatan untuk "{query[:32]}"',
        "output": ctx,
    }


def _execute_custom_tool(
    spec: dict[str, Any],
    args: dict[str, Any],
    cwd: Path,
    *,
    timeout_override: int | None = None,
    cancel_event: threading.Event | None = None,
    progress_cb: Callable[[str], None] | None = None,
    auto_export: bool = True,
) -> dict[str, Any]:
    required = spec.get("parameters", {}).get("required") or []
    for req_key in required:
        val = args.get(req_key)
        if val is None or (isinstance(val, str) and not val.strip()):
            return {
                "ok": False,
                "summary": f"{spec['name']}: {req_key} kosong",
                "output": f"Error: parameter '{req_key}' wajib diisi untuk tool '{spec['name']}'.",
                "full_output": "",
            }

    cmd_template = spec["command"]
    flags_cfg: dict[str, Any] = spec.get("flags") or {}
    props = spec.get("parameters", {}).get("properties") or {}

    def _replace_token(match: re.Match[str]) -> str:
        key = match.group(1)
        if key in flags_cfg:
            val = args.get(key)
            if val is None or val is False or val == "":
                return ""
            tpl = str(flags_cfg[key])
            if "{value}" in tpl:
                return tpl.replace("{value}", shlex.quote(str(val)))
            return tpl
        val = args.get(key)
        if val is None or val == "":
            default_val = props.get(key, {}).get("default") if isinstance(props.get(key), dict) else None
            if default_val is None or default_val == "":
                return ""
            val = default_val
        return shlex.quote(str(val))

    cmd = re.sub(r"\{([a-zA-Z0-9_]+)\}", _replace_token, cmd_template).strip()
    for pat in DANGEROUS_CMD_PATTERNS:
        if pat.search(cmd):
            return {
                "ok": False,
                "summary": "Perintah destruktif diblokir",
                "output": f"Error: perintah diblokir demi keamanan: {cmd}",
                "full_output": "",
            }

    work_dir = _expand_path(spec.get("cwd"), cwd) if spec.get("cwd") else cwd
    if not work_dir.exists() or not work_dir.is_dir():
        work_dir = cwd

    if timeout_override is not None:
        timeout_sec = max(0, int(timeout_override))
    else:
        timeout_sec = max(0, int(spec.get("timeout") or 0))
    max_output = spec["max_output"]
    res = _run_shell_command(
        cmd,
        work_dir,
        timeout_sec=timeout_sec,
        max_output=max_output,
        cancel_event=cancel_event,
        progress_cb=progress_cb,
    )
    full_output = res["full_output"]
    llm_output = res["llm_output"]
    rc = res["returncode"]
    ok = (not res["timed_out"]) and (not res["cancelled"]) and rc == 0
    args_preview = format_tool_args_preview(args)
    target_val = str(args.get("target") or args.get("url") or args.get("domain") or args_preview)

    export_path: Path | None = None
    if spec.get("save_to_kb") and full_output:
        if auto_export and _is_auto_export_enabled():
            try:
                export_path = export_scan_to_markdown(
                    title=f"{spec['name']} - {target_val}",
                    tool_name=spec["name"],
                    target_info=target_val,
                    command=cmd,
                    output_text=full_output,
                    ok=ok,
                    elapsed=res["elapsed"],
                    returncode=rc,
                    timed_out=res["timed_out"],
                    cancelled=res["cancelled"],
                )
            except Exception:
                export_path = None
        src = f"tool:{spec['name']}:{int(time.time())}"
        kb_body = f"Markdown Report: {export_path}\n\n{full_output}" if export_path else full_output
        kb_remember(src, f"{spec['name']} ({args_preview})", kb_body)

    md_note = f"\nLaporan Markdown: {export_path}" if export_path else ""
    md_short = f" -> {export_path.name}" if export_path else ""

    if res["cancelled"]:
        return {
            "ok": False,
            "summary": f"{spec['name']} dihentikan ({_fmt_duration(res['elapsed'])}){md_short}",
            "output": f"Tool '{spec['name']}' dihentikan setelah {_fmt_duration(res['elapsed'])}.{md_note}\n{llm_output or '(tidak ada output parsial)'}",
            "full_output": full_output,
            "export_path": str(export_path) if export_path else "",
            "elapsed": res["elapsed"],
        }
    if res["timed_out"]:
        return {
            "ok": False,
            "summary": f"{spec['name']} timeout ({timeout_sec}s){md_short}",
            "output": (
                f"Error: tool '{spec['name']}' melewati batas waktu {timeout_sec} detik.{md_note}\n"
                f"Output parsial:\n{llm_output or '(tidak ada output parsial)'}"
            ),
            "full_output": full_output,
            "export_path": str(export_path) if export_path else "",
            "elapsed": res["elapsed"],
        }
    return {
        "ok": ok,
        "summary": f"{spec['name']} exit {rc} ({_fmt_duration(res['elapsed'])}){md_short}",
        "output": f"Exit code: {rc} (durasi {_fmt_duration(res['elapsed'])}){md_note}\n{llm_output or '(tidak ada output)'}",
        "full_output": full_output,
        "export_path": str(export_path) if export_path else "",
        "elapsed": res["elapsed"],
    }


def _normalize_target_for_tool(tool_name: str, target: str, custom_specs: dict[str, dict[str, Any]]) -> dict[str, Any]:
    raw = target.strip()
    parsed = urllib.parse.urlparse(raw if re.match(r"^https?://", raw, re.I) else f"https://{raw}")
    host_only = (parsed.hostname or raw.split("/")[0]).strip()
    url_full = raw if re.match(r"^https?://", raw, re.I) else f"https://{raw}"

    spec = custom_specs.get(tool_name)
    if spec:
        props = spec.get("parameters", {}).get("properties") or {}
        req = spec.get("parameters", {}).get("required") or []
        param_key = req[0] if req else (next(iter(props.keys()), "target"))
        if param_key == "domain":
            return {"domain": host_only}
        if param_key == "url":
            return {"url": url_full}
        if tool_name in ("deep_scan", "dns_enum", "amass_enum"):
            return {param_key: host_only}
        if tool_name in ("nikto_scan", "nuclei_scan", "httpx_probe", "waf_detect", "dir_scan", "ffuf_fuzz"):
            return {param_key: url_full}
        if tool_name == "url_harvest":
            return {param_key: host_only}
        return {param_key: raw}
    if tool_name == "web_fetch":
        return {"url": url_full}
    return {"target": raw}


def _tool_run_pipeline(
    args: dict[str, Any],
    cwd: Path,
    *,
    cancel_event: threading.Event | None = None,
    progress_cb: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    target = str(args.get("target") or "").strip()
    preset = str(args.get("preset") or "").strip().lower()
    raw_steps = args.get("steps")
    parallel = bool(args.get("parallel", True))
    export_md = bool(args.get("export_markdown", True))
    output_file_arg = str(args.get("output_file") or "").strip()
    raw_tps = args.get("timeout_per_step")
    if raw_tps is None or raw_tps == "":
        timeout_per_step = 0
    else:
        try:
            timeout_per_step = max(0, int(raw_tps))
        except (TypeError, ValueError):
            timeout_per_step = 0

    custom_specs = {ct["name"]: ct for ct in load_custom_tools()}

    steps_list: list[tuple[str, dict[str, Any]]] = []
    if isinstance(raw_steps, list) and raw_steps:
        for item in raw_steps:
            if isinstance(item, str) and item.strip():
                sname = item.strip()
                sargs = _normalize_target_for_tool(sname, target, custom_specs) if target else {}
                steps_list.append((sname, sargs))
            elif isinstance(item, dict) and str(item.get("name") or "").strip():
                sname = str(item["name"]).strip()
                sargs = dict(item.get("arguments") or {})
                if target and not sargs:
                    sargs = _normalize_target_for_tool(sname, target, custom_specs)
                steps_list.append((sname, sargs))
    elif preset and preset in PIPELINE_PRESETS:
        for sname in PIPELINE_PRESETS[preset]:
            sargs = _normalize_target_for_tool(sname, target, custom_specs) if target else {}
            steps_list.append((sname, sargs))
    elif target:
        for sname in PIPELINE_PRESETS["full_recon"]:
            steps_list.append((sname, _normalize_target_for_tool(sname, target, custom_specs)))

    if not steps_list:
        return {
            "ok": False,
            "summary": "Pipeline kosong",
            "output": "Error: isi parameter `steps` (mis. ['http_headers','deep_scan','nikto_scan','nuclei_scan']) atau `preset` + `target`.",
        }

    # Prevent recursive run_pipeline
    steps_list = [(n, a) for n, a in steps_list if n != "run_pipeline"]
    total = len(steps_list)
    started = time.perf_counter()
    max_light, max_heavy = _get_pipeline_concurrency()
    heavy_sem = threading.Semaphore(max_heavy)
    active_lock = threading.Lock()
    done_counter = [0]

    def _run_one(idx: int, sname: str, sargs: dict[str, Any]) -> dict[str, Any]:
        if cancel_event is not None and cancel_event.is_set():
            return {
                "index": idx,
                "name": sname,
                "args": sargs,
                "ok": False,
                "summary": "dibatalkan",
                "output": "Dibatalkan sebelum dijalankan.",
                "full_output": "",
                "elapsed": 0.0,
            }
        is_heavy = sname in HEAVY_PIPELINE_TOOLS
        if parallel and is_heavy:
            if progress_cb:
                progress_cb(f"[{idx}/{total}] {sname} (antre slot berat {max_heavy})...")
            while not heavy_sem.acquire(timeout=0.15):
                if cancel_event is not None and cancel_event.is_set():
                    return {
                        "index": idx,
                        "name": sname,
                        "args": sargs,
                        "ok": False,
                        "summary": "dibatalkan",
                        "output": "Dibatalkan saat antre.",
                        "full_output": "",
                        "elapsed": 0.0,
                    }
        try:
            if progress_cb:
                progress_cb(f"[{idx}/{total}] {sname} ({'batch' if parallel else 'pipeline'})")
            step_t0 = time.perf_counter()

            def _step_progress(line_preview: str) -> None:
                if progress_cb:
                    suffix = f" · {line_preview[:42]}" if line_preview else ""
                    with active_lock:
                        dc = done_counter[0]
                    progress_cb(f"[{dc}/{total} selesai] {sname}{suffix}")

            if sname in custom_specs:
                res = _execute_custom_tool(
                    custom_specs[sname],
                    sargs,
                    cwd,
                    timeout_override=timeout_per_step,
                    cancel_event=cancel_event,
                    progress_cb=_step_progress,
                    auto_export=False,
                )
            else:
                if sname == "run_command" and "timeout" not in sargs:
                    sargs = {**sargs, "timeout": timeout_per_step}
                res = execute_tool(sname, sargs, cwd, cancel_event=cancel_event, progress_cb=_step_progress)
            step_elapsed = float(res.get("elapsed") or (time.perf_counter() - step_t0))
            with active_lock:
                done_counter[0] += 1
                dc = done_counter[0]
            if progress_cb:
                progress_cb(f"[{dc}/{total} selesai] {sname} ({'ok' if res.get('ok') else 'err'})")
            return {
                "index": idx,
                "name": sname,
                "args": sargs,
                "ok": bool(res.get("ok")),
                "summary": str(res.get("summary") or ""),
                "output": str(res.get("output") or ""),
                "full_output": str(res.get("full_output") or res.get("output") or ""),
                "elapsed": step_elapsed,
            }
        finally:
            if parallel and is_heavy:
                heavy_sem.release()

    results: list[dict[str, Any]] = []
    if parallel and total > 1:
        max_workers = min(max_light, total)
        if progress_cb:
            progress_cb(f"Menjalankan {total} tool paralel (maks {max_workers} ringan / {max_heavy} berat)...")
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
            futs = [ex.submit(_run_one, i, n, a) for i, (n, a) in enumerate(steps_list, start=1)]
            for fut in concurrent.futures.as_completed(futs):
                results.append(fut.result())
        results.sort(key=lambda r: r["index"])
    else:
        for i, (n, a) in enumerate(steps_list, start=1):
            if cancel_event is not None and cancel_event.is_set():
                break
            results.append(_run_one(i, n, a))

    total_elapsed = time.perf_counter() - started
    ok_count = sum(1 for r in results if r["ok"])
    mode_str = "parallel-batch" if parallel else "sequential-pipeline"
    target_label = target or ", ".join(n for n, _ in steps_list)

    export_path: Path | None = None
    if export_md:
        custom_out: Path | None = None
        if output_file_arg:
            cand = _expand_path(output_file_arg, cwd)
            if _is_write_allowed(cand):
                custom_out = cand
        export_dir = _get_export_dir()
        export_dir.mkdir(parents=True, exist_ok=True)
        ts_str = datetime.datetime.now().strftime("%Y-%m-%d_%H%M%S")
        out_file = custom_out or (export_dir / f"{ts_str}_pipeline_{_slugify(target_label, 34)}.md")
        out_file.parent.mkdir(parents=True, exist_ok=True)

        now_human = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        md_lines = [
            f"# Nexus AI Pipeline Report: {target_label}",
            "",
            f"- **Waktu**: {now_human}",
            f"- **Mode**: `{mode_str}`",
            f"- **Target**: `{target or '-'}`",
            f"- **Langkah Berhasil**: {ok_count}/{len(results)} (dari {total} total)",
            f"- **Total Durasi**: {_fmt_duration(total_elapsed)}",
            "",
            "## Ringkasan Eksekusi",
            "",
            "| # | Tool | Status | Durasi | Ringkasan |",
            "|---|---|---|---|---|",
        ]
        for r in results:
            st = "OK" if r["ok"] else "GAGAL"
            md_lines.append(
                f"| {r['index']} | `{r['name']}` | {st} | {_fmt_duration(r['elapsed'])} | {r['summary']} |"
            )
        md_lines.extend(["", "---", ""])
        for r in results:
            md_lines.extend(
                [
                    f"## {r['index']}. `{r['name']}`",
                    "",
                    f"- **Argumen**: `{format_tool_args_preview(r['args']) or '-'}`",
                    f"- **Status**: `{'OK' if r['ok'] else 'GAGAL'}`  |  **Durasi**: {_fmt_duration(r['elapsed'])}",
                    "",
                    "```text",
                    r["full_output"].strip() or "(tidak ada output)",
                    "```",
                    "",
                ]
            )
        out_file.write_text("\n".join(md_lines), encoding="utf-8")
        export_path = out_file

    # Save concise pipeline digest to SQLite KB
    kb_blocks = [f"Pipeline ({mode_str}) target={target_label} | OK {ok_count}/{total} | Durasi {_fmt_duration(total_elapsed)}"]
    if export_path:
        kb_blocks.append(f"Markdown Report: {export_path}")
    for r in results:
        snippet = r["full_output"].strip()[:2500]
        kb_blocks.append(f"=== [{r['index']}] {r['name']} ({'OK' if r['ok'] else 'ERR'}) ===\n{snippet}")
    kb_remember(f"pipeline:{int(time.time())}:{_slugify(target_label, 24)}", f"Pipeline: {target_label}", "\n\n".join(kb_blocks))

    # Build compact digest for LLM context (prevents context overflow!)
    per_step_cap = max(700, min(2200, 9000 // max(1, len(results))))
    out_lines = [
        f"Pipeline selesai ({mode_str}): {ok_count}/{len(results)} berhasil dalam {_fmt_duration(total_elapsed)}.",
    ]
    if export_path:
        out_lines.append(f"Laporan Markdown lengkap: {export_path}")
    out_lines.append("")
    for r in results:
        st = "OK" if r["ok"] else "ERR"
        body = r["full_output"].strip()
        if len(body) > per_step_cap:
            body = body[:per_step_cap] + f"\n...[ringkas untuk konteks LLM; output penuh ada di {export_path or 'KB'}]"
        out_lines.append(f"### [{r['index']}/{total}] {r['name']} [{st}, {_fmt_duration(r['elapsed'])}] ({r['summary']})")
        out_lines.append(body or "(tidak ada output)")
        out_lines.append("")

    summary_tail = f" -> {export_path.name}" if export_path else ""
    return {
        "ok": ok_count > 0 and ok_count == len(results),
        "summary": f"pipeline {ok_count}/{len(results)} ok ({_fmt_duration(total_elapsed)}){summary_tail}",
        "output": "\n".join(out_lines).strip(),
        "export_path": str(export_path) if export_path else "",
        "step_results": results,
    }


def execute_subagent(
    role: str,
    task: str,
    context: str = "",
    *,
    cwd: Path | None = None,
    ollama_host: str | None = None,
    model: str | None = None,
    keep_alive: str | None = None,
    use_tools: bool = False,
    max_rounds: int = 4,
    num_ctx: int = 4096,
    num_predict: int = 900,
    cancel_event: threading.Event | None = None,
    progress_cb: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Run a single RAM-safe local subagent with isolated context on the active Ollama model."""
    host = (ollama_host or os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434")).rstrip("/")
    mdl = (model or os.environ.get("NEXUS_DEFAULT_MODEL", "uncensored:latest")).strip()
    ka = keep_alive or os.environ.get("NEXUS_KEEP_ALIVE", "10m")
    work_dir = cwd or Path.cwd()
    role_key = re.sub(r"[^a-z0-9_]+", "_", (role or "specialist").strip().lower()).strip("_")
    role_label = (role or "Specialist").strip()

    base_role_prompt = SUBAGENT_ROLE_PROMPTS.get(
        role_key,
        (
            f"Kamu adalah Subagent {role_label}. Selesaikan tugas secara fokus, ringkas, teknis, "
            "dan faktual berdasarkan data yang diberikan. Jangan mengarang."
        ),
    )

    caps = get_model_capabilities(host, mdl)
    use_native_tools = bool(use_tools) and bool(caps.get("supports_tools"))
    if use_tools:
        sys_prompt = build_agent_system_prompt(base_role_prompt, cwd=work_dir, native_tools=use_native_tools)
    else:
        sys_prompt = base_role_prompt

    user_content = task.strip()
    if context.strip():
        user_content = f"{user_content}\n\n=== DATA KONTEKS SUBAGENT ===\n{context.strip()[:9000]}"

    messages: list[dict[str, Any]] = [
        {"role": "system", "content": sys_prompt},
        {"role": "user", "content": user_content},
    ]

    rounds = max(1, min(6, int(max_rounds or 4))) if use_tools else 1
    started = time.perf_counter()
    final_text = ""
    total_tokens = 0
    aborted = False

    # Filter out recursive subagent tools if subagent has tools enabled
    allowed_tool_defs = (
        [
            td
            for td in get_tool_definitions()
            if td.get("function", {}).get("name") not in ("run_subagent", "run_subagent_team")
        ]
        if use_native_tools
        else []
    )

    try:
        for r_idx in range(rounds):
            if cancel_event is not None and cancel_event.is_set():
                aborted = True
                break
            if progress_cb:
                progress_cb(f"Subagent {role_label}: memproses...")

            req_obj: dict[str, Any] = {
                "model": mdl,
                "messages": messages,
                "stream": True,
                "keep_alive": ka,
                "options": {
                    "temperature": 0.35,
                    "num_ctx": max(4096, min(8192, int(os.environ.get("NEXUS_NUM_CTX", str(num_ctx))))),
                    "num_predict": max(256, min(2048, int(num_predict))),
                },
            }
            if caps.get("supports_thinking"):
                req_obj["think"] = False
            if use_native_tools and allowed_tool_defs:
                req_obj["tools"] = allowed_tool_defs

            req = urllib.request.Request(
                f"{host}/api/chat",
                data=json.dumps(req_obj).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )

            round_content = ""
            round_tool_calls: list[dict[str, Any]] = []
            chunks = 0
            last_cb = 0.0

            with urllib.request.urlopen(req, timeout=None) as resp:
                for raw_line in resp:
                    if cancel_event is not None and cancel_event.is_set():
                        aborted = True
                        break
                    line = raw_line.decode("utf-8", errors="replace").strip()
                    if not line:
                        continue
                    try:
                        chunk = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if chunk.get("error"):
                        return {
                            "ok": False,
                            "role": role_label,
                            "summary": f"subagent {role_label} gagal",
                            "output": f"Error subagent {role_label}: {chunk['error']}",
                            "elapsed": time.perf_counter() - started,
                        }
                    msg = chunk.get("message") or {}
                    delta = msg.get("content") or ""
                    if isinstance(msg.get("tool_calls"), list):
                        round_tool_calls.extend(msg["tool_calls"])
                    if delta:
                        round_content += delta
                        chunks += 1
                        now = time.perf_counter()
                        if progress_cb and (now - last_cb >= 0.4):
                            last_cb = now
                            est = max(chunks, len(round_content) // 4)
                            progress_cb(f"Subagent {role_label} (~{est} tok)...")
                    if chunk.get("done"):
                        total_tokens += int(chunk.get("eval_count") or chunks)

            if aborted:
                break

            active_calls = round_tool_calls
            if use_tools and not use_native_tools and not active_calls:
                parsed_fb = parse_fallback_tool_calls(round_content)
                if parsed_fb:
                    active_calls = [
                        tc
                        for tc in parsed_fb
                        if str((tc.get("function") or tc).get("name") or "") not in ("run_subagent", "run_subagent_team")
                    ]

            if not use_tools or not active_calls or r_idx == rounds - 1:
                final_text = round_content.strip()
                break

            if use_native_tools:
                messages.append({"role": "assistant", "content": round_content, "tool_calls": active_calls})
            else:
                messages.append({"role": "assistant", "content": round_content})

            fb_blocks: list[str] = []
            for tc in active_calls:
                if cancel_event is not None and cancel_event.is_set():
                    aborted = True
                    break
                fn = tc.get("function") or tc
                fn_name = str(fn.get("name") or "")
                fn_args = fn.get("arguments") or {}
                if progress_cb:
                    progress_cb(f"Subagent {role_label} -> {fn_name}...")
                t_res = execute_tool(
                    fn_name,
                    fn_args,
                    work_dir,
                    cancel_event=cancel_event,
                    progress_cb=progress_cb,
                )
                if use_native_tools:
                    messages.append({"role": "tool", "tool_name": fn_name, "content": t_res["output"]})
                else:
                    fb_blocks.append(f"[Hasil {fn_name}]\n{t_res['output']}")
            if aborted:
                break
            if not use_native_tools and fb_blocks:
                messages.append({"role": "user", "content": "\n\n".join(fb_blocks)})

        elapsed = time.perf_counter() - started
        if aborted:
            return {
                "ok": False,
                "role": role_label,
                "summary": f"subagent {role_label} dihentikan ({_fmt_duration(elapsed)})",
                "output": final_text or f"Subagent {role_label} dihentikan oleh pengguna.",
                "elapsed": elapsed,
            }
        return {
            "ok": bool(final_text),
            "role": role_label,
            "summary": f"{role_label} ({total_tokens} tok, {_fmt_duration(elapsed)})",
            "output": final_text or "(subagent tidak menghasilkan output)",
            "elapsed": elapsed,
            "tokens": total_tokens,
        }
    except Exception as exc:
        elapsed = time.perf_counter() - started
        return {
            "ok": False,
            "role": role_label,
            "summary": f"subagent {role_label} error",
            "output": f"Error menjalankan subagent {role_label}: {exc}",
            "elapsed": elapsed,
        }


def _tool_run_subagent(
    args: dict[str, Any],
    cwd: Path,
    *,
    runtime: dict[str, Any] | None = None,
    cancel_event: threading.Event | None = None,
    progress_cb: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    role = str(args.get("role") or "specialist").strip()
    task = str(args.get("task") or "").strip()
    if not task:
        return {"ok": False, "summary": "Task subagent kosong", "output": "Error: parameter `task` wajib diisi."}
    context = str(args.get("context") or "")
    use_tools = bool(args.get("use_tools", False))
    try:
        max_rounds = int(args.get("max_rounds") or 4)
    except (TypeError, ValueError):
        max_rounds = 4
    rt = runtime or {}
    return execute_subagent(
        role=role,
        task=task,
        context=context,
        cwd=cwd,
        ollama_host=rt.get("ollama_host"),
        model=rt.get("model"),
        keep_alive=rt.get("keep_alive"),
        use_tools=use_tools,
        max_rounds=max_rounds,
        cancel_event=cancel_event,
        progress_cb=progress_cb,
    )


def _tool_run_subagent_team(
    args: dict[str, Any],
    cwd: Path,
    *,
    runtime: dict[str, Any] | None = None,
    cancel_event: threading.Event | None = None,
    progress_cb: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    raw_tasks = args.get("tasks")
    if not isinstance(raw_tasks, list) or not raw_tasks:
        return {"ok": False, "summary": "Daftar subagent kosong", "output": "Error: parameter `tasks` wajib berupa array."}
    tasks = [t for t in raw_tasks if isinstance(t, dict) and str(t.get("task") or "").strip()][:6]
    if not tasks:
        return {"ok": False, "summary": "Tidak ada task valid", "output": "Error: setiap item `tasks` wajib memiliki `task`."}

    rt = runtime or {}
    started = time.perf_counter()
    reports: list[str] = []
    ok_count = 0
    total = len(tasks)

    for idx, spec in enumerate(tasks, start=1):
        if cancel_event is not None and cancel_event.is_set():
            break
        role = str(spec.get("role") or f"specialist_{idx}").strip()
        task = str(spec.get("task") or "").strip()
        ctx = str(spec.get("context") or "")
        use_tools = bool(spec.get("use_tools", False))

        def _sub_prog(msg: str, _i: int = idx, _t: int = total) -> None:
            if progress_cb:
                progress_cb(f"[{_i}/{_t}] {msg}")

        res = execute_subagent(
            role=role,
            task=task,
            context=ctx,
            cwd=cwd,
            ollama_host=rt.get("ollama_host"),
            model=rt.get("model"),
            keep_alive=rt.get("keep_alive"),
            use_tools=use_tools,
            cancel_event=cancel_event,
            progress_cb=_sub_prog,
        )
        if res.get("ok"):
            ok_count += 1
        reports.append(f"### Subagent [{idx}/{total}] {role} ({res.get('summary', '')})\n{res.get('output', '')}")

    elapsed = time.perf_counter() - started
    return {
        "ok": ok_count > 0,
        "summary": f"team {ok_count}/{len(reports)} ok ({_fmt_duration(elapsed)})",
        "output": "\n\n".join(reports),
        "elapsed": elapsed,
    }


def synthesize_pipeline_with_subagents(
    user_prompt: str,
    target: str,
    pipeline_result: dict[str, Any],
    *,
    cwd: Path | None = None,
    ollama_host: str | None = None,
    model: str | None = None,
    keep_alive: str | None = None,
    cancel_event: threading.Event | None = None,
    progress_cb: Callable[[str], None] | None = None,
) -> dict[str, Any] | None:
    """Split large multi-step pipeline results across RAM-safe isolated subagents (1 LLM at a time)."""
    step_results = pipeline_result.get("step_results")
    if not isinstance(step_results, list) or len(step_results) < 3:
        return None
    total_chars = sum(len(str(r.get("full_output") or "")) for r in step_results)
    if total_chars < 1500:
        return None

    recon_names = {
        "http_headers",
        "httpx_probe",
        "waf_detect",
        "dns_enum",
        "subdomain_enum",
        "amass_enum",
        "url_harvest",
        "deep_scan",
        "arjun_params",
    }
    vuln_names = {"nikto_scan", "nuclei_scan", "sql_scan", "wpscan_scan", "dir_scan", "ffuf_fuzz"}

    recon_blocks: list[str] = []
    vuln_blocks: list[str] = []
    other_blocks: list[str] = []

    for r in step_results:
        body = str(r.get("full_output") or "").strip()
        if not body:
            continue
        snippet = f"## {r.get('name')} ({r.get('summary')})\n{body[:3200]}"
        sname = str(r.get("name") or "")
        if sname in recon_names:
            recon_blocks.append(snippet)
        elif sname in vuln_names:
            vuln_blocks.append(snippet)
        else:
            other_blocks.append(snippet)

    jobs: list[tuple[str, str, str]] = []
    if recon_blocks:
        jobs.append(
            (
                "recon_analyst",
                f"Analisis hasil recon & permukaan serangan untuk target `{target}` sesuai permintaan pengguna: {user_prompt}",
                "\n\n".join(recon_blocks),
            )
        )
    if vuln_blocks:
        jobs.append(
            (
                "vuln_analyst",
                f"Analisis hasil pemindaian celah/keamanan untuk target `{target}` sesuai permintaan pengguna: {user_prompt}",
                "\n\n".join(vuln_blocks),
            )
        )
    if other_blocks and not jobs:
        jobs.append(
            (
                "summarizer",
                f"Ringkas hasil eksekusi pipeline untuk target `{target}` sesuai permintaan: {user_prompt}",
                "\n\n".join(other_blocks),
            )
        )

    if len(jobs) < 1:
        return None

    started = time.perf_counter()
    sections: list[str] = []
    sub_events: list[dict[str, Any]] = []
    total = len(jobs)

    for idx, (role, task, ctx) in enumerate(jobs, start=1):
        if cancel_event is not None and cancel_event.is_set():
            break

        def _p(msg: str, _i: int = idx, _t: int = total) -> None:
            if progress_cb:
                progress_cb(f"[{_i}/{_t}] {msg}")

        res = execute_subagent(
            role=role,
            task=task,
            context=ctx,
            cwd=cwd,
            ollama_host=ollama_host,
            model=model,
            keep_alive=keep_alive,
            use_tools=False,
            num_ctx=4096,
            num_predict=700,
            cancel_event=cancel_event,
            progress_cb=_p,
        )
        sub_events.append({"role": role, "ok": bool(res.get("ok")), "summary": str(res.get("summary") or "")})
        sections.append(f"### Analisis Subagent: {role}\n{res.get('output', '')}")

    elapsed = time.perf_counter() - started
    ok_count = sum(1 for e in sub_events if e["ok"])
    return {
        "ok": ok_count > 0,
        "summary": f"{ok_count}/{len(sub_events)} subagent selesai ({_fmt_duration(elapsed)})",
        "output": "\n\n".join(sections),
        "sub_events": sub_events,
    }


def _tool_export_markdown(args: dict[str, Any], cwd: Path) -> dict[str, Any]:
    source = str(args.get("source") or "kb").strip().lower()
    path_arg = str(args.get("path") or "").strip()
    custom_path: Path | None = None
    if path_arg:
        cand = _expand_path(path_arg, cwd)
        if not _is_write_allowed(cand):
            return {
                "ok": False,
                "summary": "Ditolak (path sistem)",
                "output": f"Error: menulis ke {cand} diblokir demi keamanan. Gunakan folder dalam {HOME_DIR} atau /tmp.",
            }
        custom_path = cand

    if source == "custom":
        title = str(args.get("title") or "Nexus AI Report").strip()
        content = str(args.get("content") or "").strip()
        if not content:
            return {"ok": False, "summary": "Konten kosong", "output": "Error: parameter `content` wajib diisi saat source='custom'."}
        export_dir = _get_export_dir()
        export_dir.mkdir(parents=True, exist_ok=True)
        ts_str = datetime.datetime.now().strftime("%Y-%m-%d_%H%M%S")
        out_file = custom_path or (export_dir / f"{ts_str}_{_slugify(title, 40)}.md")
        out_file.parent.mkdir(parents=True, exist_ok=True)
        now_human = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        full_md = f"# {title}\n\n- **Waktu**: {now_human}\n\n---\n\n{content}\n"
        out_file.write_text(full_md, encoding="utf-8")
        return {
            "ok": True,
            "summary": f"exported -> {out_file.name}",
            "output": f"Laporan Markdown berhasil disimpan ke: {out_file}",
            "export_path": str(out_file),
        }

    query = str(args.get("query") or "").strip()
    limit = max(1, min(200, int(args.get("limit") or 25)))
    title = str(args.get("title") or "").strip()
    out_file, count, err = export_kb_to_markdown(query=query, limit=limit, title=title, output_path=custom_path)
    if err or out_file is None:
        return {"ok": False, "summary": "export KB gagal", "output": err or "Gagal mengekspor KB."}
    return {
        "ok": True,
        "summary": f"KB {count} item -> {out_file.name}",
        "output": f"Berhasil mengekspor {count} catatan dari SQLite KB ke Markdown:\n{out_file}",
        "export_path": str(out_file),
    }


def execute_tool(
    name: str,
    raw_args: Any,
    cwd: Path | None = None,
    *,
    cancel_event: threading.Event | None = None,
    progress_cb: Callable[[str], None] | None = None,
    runtime: dict[str, Any] | None = None,
) -> dict[str, Any]:
    work_dir = cwd or Path.cwd()
    args: dict[str, Any]
    if isinstance(raw_args, str):
        try:
            parsed = json.loads(raw_args)
            args = parsed if isinstance(parsed, dict) else {}
        except json.JSONDecodeError:
            args = {}
    elif isinstance(raw_args, dict):
        args = raw_args
    else:
        args = {}

    try:
        if name == "list_dir":
            return _tool_list_dir(args, work_dir)
        if name == "find_files":
            return _tool_find_files(args, work_dir)
        if name == "search_in_files":
            return _tool_search_in_files(args, work_dir)
        if name == "read_file":
            return _tool_read_file(args, work_dir)
        if name == "write_file":
            return _tool_write_file(args, work_dir)
        if name == "edit_file":
            return _tool_edit_file(args, work_dir)
        if name == "run_command":
            return _tool_run_command(args, work_dir, cancel_event=cancel_event, progress_cb=progress_cb)
        if name == "job_status":
            return _tool_job_status(args)
        if name == "run_pipeline":
            return _tool_run_pipeline(args, work_dir, cancel_event=cancel_event, progress_cb=progress_cb)
        if name == "export_markdown":
            return _tool_export_markdown(args, work_dir)
        if name == "run_subagent":
            return _tool_run_subagent(args, work_dir, runtime=runtime, cancel_event=cancel_event, progress_cb=progress_cb)
        if name == "run_subagent_team":
            return _tool_run_subagent_team(args, work_dir, runtime=runtime, cancel_event=cancel_event, progress_cb=progress_cb)
        if name == "web_search":
            return _tool_web_search(args)
        if name == "web_fetch":
            return _tool_web_fetch(args)
        if name == "kb_search":
            return _tool_kb_search(args)
        if name == "kb_learn":
            return kb_learn_lesson(
                str(args.get("topic") or ""),
                str(args.get("lesson") or ""),
                str(args.get("tags") or ""),
            )
        for spec in load_custom_tools():
            if spec["name"] == name:
                return _execute_custom_tool(spec, args, work_dir, cancel_event=cancel_event, progress_cb=progress_cb)
        avail = ", ".join(t["function"]["name"] for t in get_tool_definitions())
        return {
            "ok": False,
            "summary": f"Tool tidak dikenal: {name}",
            "output": f"Error: tool '{name}' tidak tersedia. Tool tersedia: {avail}.",
        }
    except Exception as exc:
        return {"ok": False, "summary": f"Galat {name}", "output": f"Error menjalankan {name}: {exc}"}


def format_tool_args_preview(args: Any) -> str:
    if not isinstance(args, dict):
        return ""
    parts = []
    for k, v in args.items():
        if v is None or v == "":
            continue
        s = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
        parts.append(f"{k}={s[:48] + '...' if len(s) > 48 else s}")
    return ", ".join(parts)


def build_agent_system_prompt(base_prompt: str, cwd: Path | None = None, native_tools: bool = True) -> str:
    work_dir = (cwd or Path.cwd()).resolve()
    custom_tools = load_custom_tools()
    lines = [
        (base_prompt or "").strip(),
        "",
        f"[TOOLS LOKAL] Home: {HOME_DIR} | CWD: {work_dir} | Export MD: {_get_export_dir()}.",
        "Panggil tool jika diminta cek/cari/baca/tulis/edit file, cari info internet (web_search/web_fetch), cek memori (kb_search), atau jalankan perintah di laptop. Jangan mengarang isi file atau output perintah. Untuk pertanyaan umum, jawab langsung tanpa tool.",
        "Strategi anti-terpotong & hemat RAM: (1) Untuk banyak scan/tool sekaligus, pakai `run_pipeline` (`parallel=true` default, tiered concurrency hingga 6 ringan / 2 berat + auto-export Markdown). (2) Semua tool scan dan `run_command` berjalan TANPA batas timeout default (`timeout=0` = unlimited) sampai selesai penuh atau dihentikan pengguna dengan `Esc`, dan tetap mendukung `background=true` + `job_status`. (3) Untuk memecah analisis besar tanpa memenuhi konteks utama, pakai `run_subagent` atau `run_subagent_team` (konteks terisolasi, berbagi 1 model aktif tanpa tambahan RAM). (4) Gunakan `export_markdown` untuk mengekspor SQLite KB, dan `kb_learn` untuk menyimpan pelajaran/teknik terverifikasi ke memori jangka panjang.",
    ]
    if custom_tools:
        custom_summary = ", ".join(f"{ct['name']} ({ct['description'][:60]})" for ct in custom_tools)
        lines.append(f"[CUSTOM TOOLS AKTIF] {custom_summary}")
    if not native_tools:
        lines.append('Format panggil tool: <tool_call>{"name":"run_pipeline","arguments":{"target":"https://example.com","preset":"full_recon","parallel":true}}</tool_call>')
    return "\n".join(lines).strip()


def parse_fallback_tool_calls(text: str) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    src = text or ""
    for m in re.finditer(r"<tool_call>\s*([\s\S]*?)\s*</tool_call>", src, re.I):
        try:
            parsed = json.loads(m.group(1).strip())
            if isinstance(parsed, dict) and isinstance(parsed.get("name"), str):
                args = parsed.get("arguments")
                calls.append(
                    {
                        "function": {
                            "name": parsed["name"].strip(),
                            "arguments": args if isinstance(args, dict) else {},
                        }
                    }
                )
        except json.JSONDecodeError:
            continue
    if calls:
        return calls

    all_names = [t["function"]["name"] for t in get_tool_definitions()]
    if not all_names:
        return calls
    pattern = r"(?:^|\n)\s*(" + "|".join(re.escape(n) for n in all_names) + r")\s*\(([^\n]*)\)"
    for m in re.finditer(pattern, src):
        name = m.group(1)
        raw = m.group(2).strip()
        args: dict[str, Any] = {}
        if raw:
            try:
                parsed_args = json.loads(raw)
                if isinstance(parsed_args, dict):
                    args = parsed_args
            except json.JSONDecodeError:
                for kv in re.finditer(r'([a-zA-Z0-9_]+)\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^,\s]+))', raw):
                    val = kv.group(2) if kv.group(2) is not None else (kv.group(3) if kv.group(3) is not None else kv.group(4))
                    if val in ("true", "True"):
                        args[kv.group(1)] = True
                    elif val in ("false", "False"):
                        args[kv.group(1)] = False
                    else:
                        args[kv.group(1)] = val
        calls.append({"function": {"name": name, "arguments": args}})
    return calls


def get_model_capabilities(ollama_host: str, model: str) -> dict[str, Any]:
    key = f"{ollama_host}::{model}"
    if key in _CAPABILITIES_CACHE:
        return _CAPABILITIES_CACHE[key]
    fallback = {
        "supports_thinking": bool(re.search(r"qwen3|deepseek-r1|qwq", model, re.I)),
        "supports_tools": bool(re.search(r"qwen|llama3\.[123]|mistral|granite|phi4", model, re.I)),
        "capabilities": [],
    }
    try:
        req = urllib.request.Request(
            f"{ollama_host.rstrip('/')}/api/show",
            data=json.dumps({"model": model}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=4.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        caps = [str(c).lower() for c in (data.get("capabilities") or [])]
        result = {
            "supports_thinking": "thinking" in caps,
            "supports_tools": "tools" in caps,
            "capabilities": caps,
        }
        _CAPABILITIES_CACHE[key] = result
        return result
    except Exception:
        return fallback
