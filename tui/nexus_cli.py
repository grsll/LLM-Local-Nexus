#!/usr/bin/env python3
"""Nexus AI Terminal UI - Rich interactive CLI for local Ollama."""

from __future__ import annotations

import argparse
import datetime
import json
import os
import readline
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any

from rich import box
from rich.console import Console, Group
from rich.live import Live
from rich.markdown import Markdown
from rich.panel import Panel
from rich.rule import Rule
from rich.spinner import Spinner
from rich.table import Table
from rich.text import Text

TUI_DIR = Path(__file__).resolve().parent
if str(TUI_DIR) not in sys.path:
    sys.path.insert(0, str(TUI_DIR))

from nexus_tools import (  # noqa: E402
    _fmt_duration,
    _get_export_dir,
    build_agent_system_prompt,
    detect_auto_pipeline,
    execute_tool,
    export_kb_to_markdown,
    format_tool_args_preview,
    get_model_capabilities,
    get_tool_definitions,
    is_auto_pipeline_default,
    is_auto_subagent_default,
    kb_learn_lesson,
    kb_stats,
    parse_fallback_tool_calls,
    retrieve_kb_context,
    synthesize_pipeline_with_subagents,
)

PROJECT_DIR = TUI_DIR.parent
DEFAULT_SYSTEM_PROMPT = (
    "Kamu adalah Nexus AI, asisten lokal yang ringkas, akurat, dan membantu. "
    "Jawab dalam bahasa yang sama dengan pengguna."
)
ACCENT = "#14b8a6"
CLI_SPINNER_FRAMES = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")


def load_dotenv(path: Path) -> None:
    if not path.exists():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        os.environ.setdefault(key, val)


load_dotenv(PROJECT_DIR / ".env")

if os.environ.get("NEXUS_DEFAULT_SYSTEM_PROMPT"):
    DEFAULT_SYSTEM_PROMPT = os.environ["NEXUS_DEFAULT_SYSTEM_PROMPT"]

OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434").rstrip("/")
DEFAULT_MODEL = os.environ.get("NEXUS_DEFAULT_MODEL", "qwen3.5:2b")
DB_PATH = Path(os.environ.get("NEXUS_DB_PATH", str(PROJECT_DIR / "data" / "nexus.db")))

# Tuning default untuk model kecil (Qwen3 1.7B/4B) di CPU.
DEFAULT_TOP_P = float(os.environ.get("NEXUS_TOP_P", "0.8"))
DEFAULT_TOP_K = int(os.environ.get("NEXUS_TOP_K", "20"))
DEFAULT_REPEAT_PENALTY = float(os.environ.get("NEXUS_REPEAT_PENALTY", "1.1"))
DEFAULT_NUM_PREDICT = int(os.environ.get("NEXUS_NUM_PREDICT", "1024"))
DEFAULT_NUM_CTX = int(os.environ.get("NEXUS_NUM_CTX", "8192"))
MAX_TOOL_ROUNDS = int(os.environ.get("NEXUS_MAX_TOOL_ROUNDS", "12"))
MAX_HISTORY_MESSAGES = int(os.environ.get("NEXUS_MAX_HISTORY_MESSAGES", "8"))
KEEP_ALIVE = os.environ.get("NEXUS_KEEP_ALIVE", "30m")


def trim_history(messages: list[dict[str, Any]], max_messages: int = MAX_HISTORY_MESSAGES) -> list[dict[str, Any]]:
    """Potong riwayat ke N pesan terakhir + catatan ringkas bila terpotong."""
    max_n = max(2, int(max_messages or MAX_HISTORY_MESSAGES))
    if len(messages) <= max_n:
        return messages
    kept = messages[-max_n:]
    trimmed = len(messages) - len(kept)
    note = {
        "role": "user",
        "content": (
            f"[Ringkasan: ada {trimmed} pesan sebelumnya yang tidak ditampilkan "
            "karena keterbatasan konteks. Lanjutkan percakapan dari sini.]"
        ),
    }
    return [note, *kept]


def now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")


def make_title(text: str) -> str:
    clean = " ".join((text or "").split()).strip()
    if not clean:
        return "Percakapan Baru"
    return f"{clean[:52]}..." if len(clean) > 52 else clean


class NexusStore:
    """Local SQLite session store for Nexus AI."""

    def __init__(self, db_path: Path) -> None:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(db_path), timeout=5.0)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode = WAL;")
        self.conn.execute("PRAGMA busy_timeout = 5000;")
        self.conn.execute("PRAGMA foreign_keys = ON;")
        self._init_schema()

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS sessions (
              id TEXT PRIMARY KEY,
              title TEXT NOT NULL,
              model TEXT NOT NULL,
              system_prompt TEXT NOT NULL DEFAULT '',
              temperature REAL NOT NULL DEFAULT 0.7,
              num_ctx INTEGER NOT NULL DEFAULT 4096,
              think INTEGER NOT NULL DEFAULT 0,
              created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS messages (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              session_id TEXT NOT NULL,
              role TEXT NOT NULL CHECK(role IN ('user', 'assistant')),
              content TEXT NOT NULL,
              thinking TEXT NOT NULL DEFAULT '',
              model TEXT NOT NULL DEFAULT '',
              eval_count INTEGER NOT NULL DEFAULT 0,
              eval_duration_ns INTEGER NOT NULL DEFAULT 0,
              created_at TEXT NOT NULL,
              FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_messages_session_id
              ON messages(session_id, id);
            CREATE INDEX IF NOT EXISTS idx_sessions_updated_at
              ON sessions(updated_at DESC);
            """
        )
        # Migrasi ringan: kolom tuning & tool agent bila belum ada (DB lama).
        cols = {r["name"] for r in self.conn.execute("PRAGMA table_info(sessions)")}
        for col, ddl in [
            ("top_p", "ALTER TABLE sessions ADD COLUMN top_p REAL NOT NULL DEFAULT 0.8"),
            ("top_k", "ALTER TABLE sessions ADD COLUMN top_k INTEGER NOT NULL DEFAULT 20"),
            ("repeat_penalty", "ALTER TABLE sessions ADD COLUMN repeat_penalty REAL NOT NULL DEFAULT 1.1"),
            ("num_predict", "ALTER TABLE sessions ADD COLUMN num_predict INTEGER NOT NULL DEFAULT 1024"),
            ("tools_enabled", "ALTER TABLE sessions ADD COLUMN tools_enabled INTEGER NOT NULL DEFAULT 1"),
        ]:
            if col not in cols:
                self.conn.execute(ddl)
        msg_cols = {r["name"] for r in self.conn.execute("PRAGMA table_info(messages)")}
        if "tool_log" not in msg_cols:
            self.conn.execute("ALTER TABLE messages ADD COLUMN tool_log TEXT NOT NULL DEFAULT ''")
        self.conn.commit()

    def list_sessions(self, limit: int = 15) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT s.*,
              (SELECT COUNT(*) FROM messages m WHERE m.session_id = s.id) AS message_count
            FROM sessions s
            ORDER BY s.updated_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_session(self, session_id: str) -> dict[str, Any] | None:
        row = self.conn.execute("SELECT * FROM sessions WHERE id = ?", (session_id,)).fetchone()
        return dict(row) if row else None

    def find_session_by_prefix(self, prefix: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT * FROM sessions WHERE id LIKE ? ORDER BY updated_at DESC LIMIT 1",
            (f"{prefix}%",),
        ).fetchone()
        return dict(row) if row else None

    def create_session(
        self,
        title: str = "Percakapan Baru",
        model: str = DEFAULT_MODEL,
        system_prompt: str = DEFAULT_SYSTEM_PROMPT,
        temperature: float = 0.7,
        num_ctx: int = 4096,
        top_p: float = 0.8,
        top_k: int = 20,
        repeat_penalty: float = 1.1,
        num_predict: int = 1024,
        think: bool = False,
        tools_enabled: bool = True,
    ) -> dict[str, Any]:
        sid = str(uuid.uuid4())
        ts = now_iso()
        self.conn.execute(
            """
            INSERT INTO sessions (id, title, model, system_prompt, temperature, num_ctx,
                                   top_p, top_k, repeat_penalty, num_predict, think, tools_enabled, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (sid, title.strip() or "Percakapan Baru", model, system_prompt, temperature, num_ctx,
             top_p, top_k, repeat_penalty, num_predict, int(think), int(tools_enabled), ts, ts),
        )
        self.conn.commit()
        return self.get_session(sid)  # type: ignore[return-value]

    def update_session(self, session_id: str, **patch: Any) -> dict[str, Any] | None:
        cur = self.get_session(session_id)
        if not cur:
            return None
        title = patch.get("title", cur["title"])
        model = patch.get("model", cur["model"])
        system_prompt = patch.get("system_prompt", cur["system_prompt"])
        temperature = patch.get("temperature", cur["temperature"])
        num_ctx = patch.get("num_ctx", cur["num_ctx"])
        top_p = patch.get("top_p", cur["top_p"])
        top_k = patch.get("top_k", cur["top_k"])
        repeat_penalty = patch.get("repeat_penalty", cur["repeat_penalty"])
        num_predict = patch.get("num_predict", cur["num_predict"])
        think = int(bool(patch["think"])) if "think" in patch else cur["think"]
        tools_enabled = int(bool(patch["tools_enabled"])) if "tools_enabled" in patch else cur.get("tools_enabled", 1)
        self.conn.execute(
            """
            UPDATE sessions
            SET title = ?, model = ?, system_prompt = ?, temperature = ?, num_ctx = ?,
                top_p = ?, top_k = ?, repeat_penalty = ?, num_predict = ?, think = ?, tools_enabled = ?, updated_at = ?
            WHERE id = ?
            """,
            (title, model, system_prompt, temperature, num_ctx,
             top_p, top_k, repeat_penalty, num_predict, think, tools_enabled, now_iso(), session_id),
        )
        self.conn.commit()
        return self.get_session(session_id)

    def get_messages(self, session_id: str) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM messages WHERE session_id = ? ORDER BY id ASC",
            (session_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def add_message(
        self,
        session_id: str,
        role: str,
        content: str,
        thinking: str = "",
        tool_log: str = "",
        model: str = "",
        eval_count: int = 0,
        eval_duration_ns: int = 0,
    ) -> None:
        ts = now_iso()
        self.conn.execute(
            """
            INSERT INTO messages (session_id, role, content, thinking, tool_log, model, eval_count, eval_duration_ns, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (session_id, role, content, thinking, tool_log, model, eval_count, eval_duration_ns, ts),
        )
        cur = self.get_session(session_id)
        if cur:
            next_title = cur["title"]
            if role == "user" and (not next_title or next_title == "Percakapan Baru"):
                next_title = make_title(content)
            self.conn.execute(
                "UPDATE sessions SET title = ?, updated_at = ? WHERE id = ?",
                (next_title, ts, session_id),
            )
        self.conn.commit()


def ollama_json(endpoint: str, payload: dict[str, Any] | None = None, timeout: float = 5.0) -> dict[str, Any]:
    url = f"{OLLAMA_HOST}{endpoint}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data is not None else "GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def check_ollama_version() -> str | None:
    try:
        res = ollama_json("/api/version", timeout=2.5)
        return str(res.get("version") or "online")
    except Exception:
        return None


def list_ollama_models() -> list[dict[str, Any]]:
    try:
        res = ollama_json("/api/tags", timeout=4.0)
        return list(res.get("models") or [])
    except Exception:
        return []


def format_size(size_bytes: int | float) -> str:
    if not size_bytes:
        return "-"
    gb = size_bytes / 1e9
    return f"{gb:.1f} GB" if gb >= 1 else f"{round(size_bytes / 1e6)} MB"


class NexusTUI:
    def __init__(
        self,
        console: Console,
        store: NexusStore,
        model: str,
        temperature: float,
        num_ctx: int,
        system_prompt: str,
        tools_enabled: bool = True,
    ) -> None:
        self.console = console
        self.store = store
        self.model = model
        self.tools_enabled = tools_enabled
        self.auto_pipeline_enabled = is_auto_pipeline_default()
        self.auto_subagent_enabled = is_auto_subagent_default()
        self.temperature = temperature
        self.num_ctx = num_ctx
        self.system_prompt = system_prompt
        self.top_p = DEFAULT_TOP_P
        self.top_k = DEFAULT_TOP_K
        self.repeat_penalty = DEFAULT_REPEAT_PENALTY
        self.num_predict = DEFAULT_NUM_PREDICT
        self.session: dict[str, Any] | None = None
        self.last_sessions_cache: list[dict[str, Any]] = []

    def render_header(self) -> None:
        version = check_ollama_version()
        status_text = (
            f"[bold green]ONLINE[/] [dim](v{version})[/]"
            if version
            else "[bold red]OFFLINE[/] [dim](aktifkan ollama.service)[/]"
        )
        tools_text = f"[{ACCENT}]AKTIF[/]" if self.tools_enabled else "[dim]MATI[/]"
        session_label = self.session["title"] if self.session else "Percakapan Baru"

        grid = Table.grid(expand=True)
        grid.add_column(justify="left", ratio=3)
        grid.add_column(justify="right", ratio=2)
        grid.add_row(
            Text.from_markup(f"[bold {ACCENT}]NEXUS AI[/]  [dim]Terminal Workspace[/]"),
            Text.from_markup(f"Ollama: {status_text}"),
        )
        grid.add_row(
            Text.from_markup(
                f"Model: [bold white]{self.model}[/] | Tools: {tools_text}"
            ),
            Text.from_markup("[dim]/help untuk perintah[/]"),
        )
        grid.add_row(
            Text.from_markup(f"Sesi: [white]{session_label}[/]"),
            Text.from_markup(""),
        )

        self.console.print(
            Panel(
                grid,
                border_style=ACCENT,
                box=box.ROUNDED,
                padding=(0, 2),
            )
        )

    def ensure_session(self) -> dict[str, Any]:
        if self.session is None:
            self.session = self.store.create_session(
                model=self.model,
                system_prompt=self.system_prompt,
                temperature=self.temperature,
                num_ctx=self.num_ctx,
            )
        return self.session

    def build_stream_renderable(
        self,
        content: str,
        is_done: bool = False,
        tool_events: list[dict[str, Any]] | None = None,
        status_text: str = "",
        elapsed: float = 0.0,
        spin_idx: int = 0,
    ) -> Any:
        parts: list[Any] = []
        spin_ch = CLI_SPINNER_FRAMES[spin_idx % len(CLI_SPINNER_FRAMES)]
        now = time.perf_counter()
        if tool_events:
            for ev in tool_events:
                args_txt = f"({ev['argsPreview']})" if ev.get("argsPreview") else ""
                if ev.get("running"):
                    el_s = _fmt_duration(max(0.0, now - float(ev.get("startedAt") or now)))
                    prog = str(ev.get("progress") or "").strip()
                    detail = f" {prog} ({el_s})" if prog else f" menjalankan... ({el_s})"
                    parts.append(
                        Text.from_markup(
                            f"  [bold yellow]{spin_ch}[/] [bold yellow]{ev.get('name', 'tool')}[/][dim]{args_txt}[/] [yellow]{detail}[/]"
                        )
                    )
                else:
                    mark = "[green]✓[/]" if ev.get("ok", True) else "[red]✗[/]"
                    summary_txt = f" -> {ev['summary']}" if ev.get("summary") else ""
                    parts.append(
                        Text.from_markup(
                            f"  {mark} [{ACCENT}]{ev.get('name', 'tool')}[/][dim]{args_txt}[/][dim]{summary_txt}[/]"
                        )
                    )
        if not is_done:
            label = status_text or f"Memproses ({self.model})..."
            parts.append(
                Spinner(
                    "dots",
                    text=Text.from_markup(f"[bold {ACCENT}]{label}[/] [dim]({_fmt_duration(elapsed)} · Ctrl+C hentikan)[/]"),
                    style=ACCENT,
                )
            )
        if content.strip() or is_done:
            body_md = Markdown(content if content.strip() else "(kosong)")
            answer_title = f"[bold {ACCENT}]Nexus AI[/] [dim]({self.model})[/]"
            parts.append(
                Panel(
                    body_md,
                    title=answer_title,
                    title_align="left",
                    border_style=ACCENT if is_done else "cyan",
                    box=box.ROUNDED,
                    padding=(0, 2),
                )
            )
        return Group(*parts) if len(parts) > 1 else parts[0]

    def send_prompt(self, prompt: str, persist: bool = True) -> int:
        prompt = prompt.strip()
        if not prompt:
            return 0

        caps = get_model_capabilities(OLLAMA_HOST, self.model)
        use_native_tools = self.tools_enabled and bool(caps.get("supports_tools"))
        cwd = Path.cwd()

        messages_payload: list[dict[str, Any]] = []
        eff_sys = (
            build_agent_system_prompt(self.system_prompt, cwd=cwd, native_tools=use_native_tools)
            if self.tools_enabled
            else self.system_prompt.strip()
        )
        rag_ctx = retrieve_kb_context(prompt)
        if rag_ctx:
            eff_sys = (
                f"{eff_sys}\n\n== MEMORI LOKAL (hasil riset tersimpan; pakai bila relevan, sebut sumbernya) ==\n{rag_ctx}"
            ).strip()
        if eff_sys:
            messages_payload.append({"role": "system", "content": eff_sys})

        session_id: str | None = None
        if persist:
            sess = self.ensure_session()
            session_id = sess["id"]
            self.store.add_message(session_id, "user", prompt, model=self.model)
            self.session = self.store.get_session(session_id)
            for m in trim_history(self.store.get_messages(session_id)):
                messages_payload.append({"role": m["role"], "content": m["content"]})
        else:
            messages_payload.append({"role": "user", "content": prompt})

        acc_content = ""
        tool_events: list[dict[str, Any]] = []
        eval_count = 0
        eval_duration_ns = 0
        aborted = False
        started = time.perf_counter()
        cancel_event = threading.Event()
        spin_idx = 0
        runtime_ctx = {"ollama_host": OLLAMA_HOST, "model": self.model, "keep_alive": KEEP_ALIVE}

        try:
            with Live(
                self.build_stream_renderable(
                    "",
                    is_done=False,
                    tool_events=tool_events,
                    status_text=f"Menghubungi Ollama ({self.model})...",
                    elapsed=0.0,
                    spin_idx=0,
                ),
                console=self.console,
                refresh_per_second=12,
                transient=False,
            ) as live:
                # Auto-Pipeline otomatis tanpa perlu tulis "run_pipeline" di prompt
                if self.tools_enabled and self.auto_pipeline_enabled:
                    auto_plan = detect_auto_pipeline(prompt)
                    if auto_plan:
                        p_target = auto_plan["target"]
                        p_steps = auto_plan["steps"]
                        p_label = auto_plan["preset_label"]
                        auto_ev: dict[str, Any] = {
                            "name": "auto_pipeline",
                            "argsPreview": f"target={p_target}, steps={len(p_steps)} ({p_label})",
                            "running": True,
                            "ok": True,
                            "summary": "",
                            "startedAt": time.perf_counter(),
                            "progress": f"menyiapkan {len(p_steps)} tool...",
                        }
                        tool_events.append(auto_ev)
                        pipe_holder: dict[str, Any] = {}

                        def _on_auto_prog(txt: str, _ev: dict[str, Any] = auto_ev) -> None:
                            if txt:
                                _ev["progress"] = str(txt).strip()[:64]

                        def _pipe_worker() -> None:
                            pipe_holder["res"] = execute_tool(
                                "run_pipeline",
                                {
                                    "target": p_target,
                                    "steps": p_steps,
                                    "parallel": auto_plan["parallel"],
                                    "export_markdown": True,
                                },
                                cwd=cwd,
                                cancel_event=cancel_event,
                                progress_cb=_on_auto_prog,
                                runtime=runtime_ctx,
                            )

                        pt = threading.Thread(target=_pipe_worker, daemon=True)
                        pt.start()
                        while pt.is_alive():
                            spin_idx += 1
                            live.update(
                                self.build_stream_renderable(
                                    acc_content,
                                    is_done=False,
                                    tool_events=tool_events,
                                    status_text=f"Auto-Pipeline: {auto_ev.get('progress') or p_target}",
                                    elapsed=time.perf_counter() - started,
                                    spin_idx=spin_idx,
                                )
                            )
                            pt.join(timeout=0.14)

                        pipe_res = pipe_holder.get("res") or {"ok": False, "summary": "gagal", "output": ""}
                        auto_ev["running"] = False
                        auto_ev["ok"] = bool(pipe_res.get("ok"))
                        auto_ev["summary"] = str(pipe_res.get("summary") or "")
                        auto_ev.pop("startedAt", None)
                        auto_ev.pop("progress", None)
                        injected_context = str(pipe_res.get("output") or "")
                        export_md_path = str(pipe_res.get("export_path") or "")

                        if self.auto_subagent_enabled and len(p_steps) >= 3 and not cancel_event.is_set():
                            sub_ev: dict[str, Any] = {
                                "name": "subagent_team",
                                "argsPreview": "recon_analyst + vuln_analyst",
                                "running": True,
                                "ok": True,
                                "summary": "",
                                "startedAt": time.perf_counter(),
                                "progress": "menganalisis hasil pipeline...",
                            }
                            tool_events.append(sub_ev)
                            sub_holder: dict[str, Any] = {}

                            def _on_sub_prog(txt: str, _ev: dict[str, Any] = sub_ev) -> None:
                                if txt:
                                    _ev["progress"] = str(txt).strip()[:64]

                            def _sub_worker() -> None:
                                sub_holder["res"] = synthesize_pipeline_with_subagents(
                                    prompt,
                                    p_target,
                                    pipe_res,
                                    cwd=cwd,
                                    ollama_host=OLLAMA_HOST,
                                    model=self.model,
                                    keep_alive=KEEP_ALIVE,
                                    cancel_event=cancel_event,
                                    progress_cb=_on_sub_prog,
                                )

                            st = threading.Thread(target=_sub_worker, daemon=True)
                            st.start()
                            while st.is_alive():
                                spin_idx += 1
                                live.update(
                                    self.build_stream_renderable(
                                        acc_content,
                                        is_done=False,
                                        tool_events=tool_events,
                                        status_text=f"Subagent: {sub_ev.get('progress') or 'analisis...'}",
                                        elapsed=time.perf_counter() - started,
                                        spin_idx=spin_idx,
                                    )
                                )
                                st.join(timeout=0.14)

                            sub_res = sub_holder.get("res")
                            if sub_res is None:
                                tool_events.pop()
                            else:
                                sub_ev["running"] = False
                                sub_ev["ok"] = bool(sub_res.get("ok"))
                                sub_ev["summary"] = str(sub_res.get("summary") or "")
                                sub_ev.pop("startedAt", None)
                                sub_ev.pop("progress", None)
                                if sub_res.get("ok") and sub_res.get("output"):
                                    injected_context = (
                                        f"Laporan Markdown lengkap: {export_md_path or '-'}\n\n"
                                        f"{sub_res['output']}\n\n"
                                        f"Ringkasan Pipeline: {pipe_res.get('summary', '')}"
                                    )

                        if not cancel_event.is_set():
                            messages_payload.append(
                                {
                                    "role": "user",
                                    "content": (
                                        f"[HASIL AUTO-PIPELINE UNTUK {p_target} ({', '.join(p_steps)})]\n"
                                        f"{injected_context}\n\n"
                                        "Semua tool pipeline di atas SUDAH dijalankan otomatis dan hasilnya sudah disimpan ke Markdown. "
                                        "JANGAN jalankan ulang tool yang sama kecuali benar-benar perlu verifikasi lanjutan spesifik. "
                                        "Langsung susun analisis teknis terstruktur, sebutkan path file Markdown laporan, temuan utama, dan langkah lanjutan konkret."
                                    ),
                                }
                            )

                for round_idx in range(MAX_TOOL_ROUNDS):
                    round_tag = f" [putaran {round_idx + 1}/{MAX_TOOL_ROUNDS}]" if round_idx > 0 else ""
                    req_obj: dict[str, Any] = {
                        "model": self.model,
                        "messages": messages_payload,
                        "stream": True,
                        "keep_alive": KEEP_ALIVE,
                        "options": {
                            "temperature": self.temperature,
                            "num_ctx": max(DEFAULT_NUM_CTX, self.num_ctx) if self.tools_enabled else self.num_ctx,
                            "top_p": self.top_p,
                            "top_k": self.top_k,
                            "repeat_penalty": self.repeat_penalty,
                            "num_predict": self.num_predict,
                        },
                    }
                    if caps.get("supports_thinking"):
                        req_obj["think"] = False
                    if use_native_tools:
                        req_obj["tools"] = get_tool_definitions()

                    req = urllib.request.Request(
                        f"{OLLAMA_HOST}/api/chat",
                        data=json.dumps(req_obj).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )

                    round_content = ""
                    round_tool_calls: list[dict[str, Any]] = []
                    hold_fallback = self.tools_enabled and not use_native_tools
                    round_chunks = 0

                    live.update(
                        self.build_stream_renderable(
                            acc_content,
                            is_done=False,
                            tool_events=tool_events,
                            status_text=f"Menunggu respons {self.model}{round_tag}...",
                            elapsed=time.perf_counter() - started,
                            spin_idx=spin_idx,
                        )
                    )

                    with urllib.request.urlopen(req, timeout=None) as resp:
                        for raw_line in resp:
                            line = raw_line.decode("utf-8", errors="replace").strip()
                            if not line:
                                continue
                            try:
                                chunk = json.loads(line)
                            except json.JSONDecodeError:
                                continue

                            if chunk.get("error"):
                                self.console.print(f"[bold red]Galat Ollama:[/] {chunk['error']}")
                                return 1

                            msg = chunk.get("message") or {}
                            c_delta = msg.get("content") or ""
                            if isinstance(msg.get("tool_calls"), list):
                                round_tool_calls.extend(msg["tool_calls"])
                            if c_delta:
                                round_content += c_delta
                                round_chunks += 1
                                spin_idx += 1
                                est_tok = max(round_chunks, len(round_content) // 4)
                                if not hold_fallback:
                                    acc_content += c_delta
                                live.update(
                                    self.build_stream_renderable(
                                        acc_content,
                                        is_done=False,
                                        tool_events=tool_events,
                                        status_text=(
                                            f"Menerima respons {self.model}{round_tag} (~{est_tok} tok)..."
                                            if hold_fallback
                                            else f"Menulis respons{round_tag} (~{est_tok} tok)..."
                                        ),
                                        elapsed=time.perf_counter() - started,
                                        spin_idx=spin_idx,
                                    )
                                )

                            if chunk.get("done"):
                                eval_count += int(chunk.get("eval_count") or 0)
                                eval_duration_ns += int(chunk.get("eval_duration") or 0)

                    active_calls = round_tool_calls
                    if hold_fallback and not active_calls:
                        parsed = parse_fallback_tool_calls(round_content)
                        if parsed:
                            active_calls = parsed
                        elif round_content:
                            acc_content += round_content
                            live.update(
                                self.build_stream_renderable(
                                    acc_content,
                                    is_done=False,
                                    tool_events=tool_events,
                                    status_text="Menyelesaikan respons...",
                                    elapsed=time.perf_counter() - started,
                                    spin_idx=spin_idx,
                                )
                            )

                    if not self.tools_enabled or not active_calls or round_idx == MAX_TOOL_ROUNDS - 1:
                        break

                    if use_native_tools:
                        messages_payload.append({"role": "assistant", "content": round_content, "tool_calls": active_calls})
                    else:
                        messages_payload.append({"role": "assistant", "content": round_content})

                    fallback_blocks: list[str] = []
                    for tc in active_calls:
                        fn = tc.get("function") or tc
                        fn_name = str(fn.get("name") or "")
                        fn_args = fn.get("arguments") or {}
                        args_preview = format_tool_args_preview(fn_args)
                        ev: dict[str, Any] = {
                            "name": fn_name,
                            "argsPreview": args_preview,
                            "running": True,
                            "ok": True,
                            "summary": "",
                            "startedAt": time.perf_counter(),
                            "progress": "",
                        }
                        tool_events.append(ev)

                        result_holder: dict[str, Any] = {}

                        def _on_prog(txt: str, _ev: dict[str, Any] = ev) -> None:
                            if txt:
                                _ev["progress"] = str(txt).strip()[:64]

                        def _worker(_fn: str = fn_name, _args: Any = fn_args) -> None:
                            result_holder["res"] = execute_tool(
                                _fn,
                                _args,
                                cwd=cwd,
                                cancel_event=cancel_event,
                                progress_cb=_on_prog,
                                runtime=runtime_ctx,
                            )

                        wt = threading.Thread(target=_worker, daemon=True)
                        wt.start()
                        while wt.is_alive():
                            spin_idx += 1
                            prog_label = ev.get("progress") or f"Menjalankan tool: {fn_name}..."
                            live.update(
                                self.build_stream_renderable(
                                    acc_content,
                                    is_done=False,
                                    tool_events=tool_events,
                                    status_text=f"Tool {fn_name}: {prog_label}",
                                    elapsed=time.perf_counter() - started,
                                    spin_idx=spin_idx,
                                )
                            )
                            wt.join(timeout=0.14)

                        res = result_holder.get("res") or {"ok": False, "summary": "gagal", "output": "Error eksekusi tool."}
                        ev["running"] = False
                        ev["ok"] = bool(res.get("ok"))
                        ev["summary"] = str(res.get("summary") or "")
                        ev.pop("startedAt", None)
                        ev.pop("progress", None)
                        live.update(
                            self.build_stream_renderable(
                                acc_content,
                                is_done=False,
                                tool_events=tool_events,
                                status_text=f"Menganalisis hasil {fn_name}...",
                                elapsed=time.perf_counter() - started,
                                spin_idx=spin_idx,
                            )
                        )
                        if use_native_tools:
                            messages_payload.append({"role": "tool", "tool_name": fn_name, "content": res["output"]})
                        else:
                            fallback_blocks.append(f"[Hasil tool {fn_name}]\n{res['output']}")

                    if not use_native_tools and fallback_blocks:
                        messages_payload.append(
                            {
                                "role": "user",
                                "content": "\n\n".join(fallback_blocks)
                                + "\n\nGunakan hasil tool di atas untuk menjawab pertanyaan pengguna secara ringkas dan akurat.",
                            }
                        )

                live.update(
                    self.build_stream_renderable(
                        acc_content,
                        is_done=True,
                        tool_events=tool_events,
                        elapsed=time.perf_counter() - started,
                    )
                )
        except KeyboardInterrupt:
            cancel_event.set()
            aborted = True
            self.console.print("\n[yellow]Generasi / tool dihentikan oleh pengguna.[/]")
        except urllib.error.URLError as exc:
            self.console.print(f"[bold red]Tidak dapat terhubung ke Ollama ({OLLAMA_HOST}):[/] {exc.reason}")
            return 1
        except Exception as exc:
            self.console.print(f"[bold red]Galat:[/] {exc}")
            return 1

        elapsed = time.perf_counter() - started
        tool_log_json = json.dumps(tool_events, ensure_ascii=False) if tool_events else ""
        if persist and session_id and (acc_content.strip() or tool_events):
            saved_content = acc_content + ("\n\n[Dihentikan oleh pengguna]" if aborted else "")
            self.store.add_message(
                session_id,
                "assistant",
                saved_content,
                tool_log=tool_log_json,
                model=self.model,
                eval_count=eval_count,
                eval_duration_ns=eval_duration_ns,
            )
            self.session = self.store.get_session(session_id)

        tps = (eval_count / (eval_duration_ns / 1e9)) if eval_duration_ns > 0 else 0.0
        stats_parts = [self.model]
        if tps > 0:
            stats_parts.append(f"{tps:.1f} tok/s")
        if eval_count > 0:
            stats_parts.append(f"{eval_count} token")
        stats_parts.append(f"{elapsed:.1f}s")
        self.console.print(f"[dim]  {' | '.join(stats_parts)}[/]\n")
        return 0

    def print_help(self) -> None:
        table = Table(title="Perintah Nexus AI Terminal", box=box.SIMPLE_HEAVY, border_style="bright_black")
        table.add_column("Perintah", style=f"bold {ACCENT}", no_wrap=True)
        table.add_column("Fungsi")
        rows = [
            ("/new [judul]", "Mulai sesi percakapan baru"),
            ("/sessions", "Tampilkan 15 sesi terakhir"),
            ("/load <no|id>", "Muat sesi dari nomor urut /sessions atau ID"),
            ("/model [nama]", "Lihat daftar model Ollama atau ganti model aktif"),
            ("/tools", "Toggle akses file & perintah lokal laptop (Aktif / Mati)"),
            ("/autopipe", "Toggle Auto-Pipeline multi-tool otomatis (Aktif / Mati)"),
            ("/subagents", "Toggle Subagent lokal konteks terisolasi (Aktif / Mati)"),
            ("/tools-list", "Lihat daftar semua tool bawaan & custom yang aktif"),
            ("/system [teks]", "Lihat atau ubah system prompt sesi"),
            ("/temp <0.0-1.5>", "Atur temperature model"),
            ("/ps", "Cek model yang sedang aktif di RAM"),
            ("/unload", "Lepas model dari RAM sekarang"),
            ("/export", "Ekspor sesi aktif ke file Markdown"),
            ("/export-kb [query]", "Ekspor hasil scan dari SQLite KB ke Markdown"),
            ("/learn <pelajaran>", "Simpan pelajaran/teknik baru ke memori FTS5 lokal"),
            ("/kb", "Lihat statistik memori lokal (playbook, lesson, scan, FTS5)"),
            ("/clear", "Bersihkan layar terminal"),
            ("/exit", "Keluar dari Nexus AI"),
        ]
        for cmd, desc in rows:
            table.add_row(cmd, desc)
        self.console.print(table)

    def handle_command(self, line: str) -> bool:
        parts = line.strip().split(maxsplit=1)
        cmd = parts[0].lower()
        arg = parts[1].strip() if len(parts) > 1 else ""

        if cmd in ("/exit", "/quit", "/bye"):
            self.console.print("[dim]Sampai jumpa.[/]")
            return False

        if cmd == "/help":
            self.print_help()
            return True

        if cmd == "/clear":
            self.console.clear()
            self.render_header()
            return True

        if cmd == "/new":
            self.session = self.store.create_session(
                title=arg or "Percakapan Baru",
                model=self.model,
                system_prompt=self.system_prompt,
                temperature=self.temperature,
                num_ctx=self.num_ctx,
            )
            self.console.print(f"[{ACCENT}]Sesi baru dibuat:[/] {self.session['title']} [dim]({self.session['id'][:8]})[/]")
            return True

        if cmd == "/sessions":
            sessions = self.store.list_sessions(15)
            self.last_sessions_cache = sessions
            if not sessions:
                self.console.print("[dim]Belum ada sesi tersimpan.[/]")
                return True
            table = Table(title="Riwayat Sesi", box=box.SIMPLE_HEAVY, border_style="bright_black")
            table.add_column("#", style="dim", justify="right")
            table.add_column("ID", style=f"{ACCENT}", no_wrap=True)
            table.add_column("Judul")
            table.add_column("Model", style="dim")
            table.add_column("Pesan", justify="right")
            for idx, s in enumerate(sessions, start=1):
                mark = " *" if self.session and s["id"] == self.session["id"] else ""
                table.add_row(
                    str(idx),
                    s["id"][:8],
                    f"{s['title']}{mark}",
                    s["model"],
                    str(s.get("message_count", 0)),
                )
            self.console.print(table)
            self.console.print("[dim]Gunakan /load <nomor> atau /load <id> untuk membuka sesi.[/]")
            return True

        if cmd == "/load":
            if not arg:
                self.console.print("[yellow]Contoh: /load 1 atau /load <prefix-id>[/]")
                return True
            target = None
            if arg.isdigit():
                idx = int(arg) - 1
                sessions = self.last_sessions_cache or self.store.list_sessions(15)
                if 0 <= idx < len(sessions):
                    target = sessions[idx]
            if target is None:
                target = self.store.find_session_by_prefix(arg)
            if not target:
                self.console.print(f"[red]Sesi '{arg}' tidak ditemukan.[/]")
                return True
            self.session = target
            self.model = target["model"]
            self.temperature = float(target["temperature"])
            self.num_ctx = int(target["num_ctx"])
            self.system_prompt = target["system_prompt"]
            self.console.print(Rule(f"Sesi: {target['title']} ({target['id'][:8]})", style=ACCENT))
            for m in self.store.get_messages(target["id"]):
                if m["role"] == "user":
                    self.console.print(f"[bold white]Kamu>[/] {m['content']}\n")
                else:
                    self.console.print(self.build_stream_renderable(m["content"], is_done=True))
            return True

        if cmd == "/model":
            if not arg:
                models = list_ollama_models()
                if not models:
                    self.console.print("[red]Tidak ada model terbaca dari Ollama.[/]")
                    return True
                table = Table(title="Model Ollama Terpasang", box=box.SIMPLE_HEAVY)
                table.add_column("Model", style=f"bold {ACCENT}")
                table.add_column("Ukuran", justify="right")
                table.add_column("Status")
                for m in models:
                    name = m.get("name", "")
                    status = "[green]aktif[/]" if name == self.model else ""
                    table.add_row(name, format_size(m.get("size", 0)), status)
                self.console.print(table)
                self.console.print("[dim]Ganti model dengan: /model <nama_model>[/]")
                return True
            self.model = arg
            if self.session:
                self.session = self.store.update_session(self.session["id"], model=self.model)
            self.console.print(f"[{ACCENT}]Model aktif diubah ke:[/] [bold]{self.model}[/]")
            return True

        if cmd == "/tools":
            self.tools_enabled = not self.tools_enabled
            if self.session:
                self.session = self.store.update_session(self.session["id"], tools_enabled=self.tools_enabled)
            state_str = "AKTIF" if self.tools_enabled else "MATI"
            self.console.print(f"[{ACCENT}]Akses file & tool laptop:[/] {state_str}")
            return True

        if cmd in ("/autopipe", "/auto-pipe", "/pipeline"):
            self.auto_pipeline_enabled = not self.auto_pipeline_enabled
            self.console.print(f"[{ACCENT}]Auto-Pipeline otomatis:[/] {'AKTIF' if self.auto_pipeline_enabled else 'MATI'}")
            return True

        if cmd in ("/subagents", "/subagent"):
            self.auto_subagent_enabled = not self.auto_subagent_enabled
            self.console.print(f"[{ACCENT}]Subagent lokal (hemat RAM):[/] {'AKTIF' if self.auto_subagent_enabled else 'MATI'}")
            return True

        if cmd in ("/tools-list", "/toollist"):
            defs = get_tool_definitions()
            table = Table(title=f"Tools Aktif ({len(defs)})", box=box.SIMPLE_HEAVY)
            table.add_column("Nama", style=f"bold {ACCENT}", no_wrap=True)
            table.add_column("Deskripsi")
            for td in defs:
                fn = td["function"]
                table.add_row(fn["name"], fn.get("description", ""))
            self.console.print(table)
            return True

        if cmd == "/system":
            if not arg:
                self.console.print(Panel(self.system_prompt or "(kosong)", title="System Prompt", border_style="bright_black"))
                return True
            self.system_prompt = arg
            if self.session:
                self.session = self.store.update_session(self.session["id"], system_prompt=self.system_prompt)
            self.console.print(f"[{ACCENT}]System prompt diperbarui.[/]")
            return True

        if cmd == "/temp":
            try:
                val = float(arg)
                if not (0.0 <= val <= 2.0):
                    raise ValueError
            except ValueError:
                self.console.print("[yellow]Masukkan nilai antara 0.0 sampai 2.0 (contoh: /temp 0.5)[/]")
                return True
            self.temperature = val
            if self.session:
                self.session = self.store.update_session(self.session["id"], temperature=self.temperature)
            self.console.print(f"[{ACCENT}]Temperature diatur ke:[/] {self.temperature}")
            return True

        if cmd == "/ps":
            try:
                res = ollama_json("/api/ps", timeout=3.0)
                running = res.get("models") or []
                if not running:
                    self.console.print("[dim]Tidak ada model termuat di RAM (idle).[/]")
                    return True
                for m in running:
                    self.console.print(
                        f"  [bold {ACCENT}]{m.get('name')}[/]  RAM: {format_size(m.get('size', 0))}  "
                        f"[dim]expire: {m.get('expires_at', '-')}[/]"
                    )
            except Exception as exc:
                self.console.print(f"[red]Gagal memeriksa ollama ps: {exc}[/]")
            return True

        if cmd == "/unload":
            try:
                ollama_json("/api/generate", {"model": self.model, "keep_alive": 0}, timeout=5.0)
                self.console.print(f"[{ACCENT}]Model {self.model} dilepas dari RAM.[/]")
            except Exception as exc:
                self.console.print(f"[red]Gagal unload model: {exc}[/]")
            return True

        if cmd == "/export":
            if not self.session:
                self.console.print("[yellow]Belum ada sesi aktif untuk diekspor.[/]")
                return True
            msgs = self.store.get_messages(self.session["id"])
            lines = [f"# {self.session['title']}", "", f"- Model: `{self.session['model']}`", "", "---", ""]
            for m in msgs:
                role_label = "Pengguna" if m["role"] == "user" else f"Nexus AI ({m['model'] or self.model})"
                lines.append(f"## {role_label}\n")
                lines.append(f"{m['content']}\n")
            out_dir = _get_export_dir()
            out_dir.mkdir(parents=True, exist_ok=True)
            slug = "".join(c if c.isalnum() else "-" for c in self.session["title"].lower()).strip("-")[:36] or "nexus-chat"
            out_file = out_dir / f"nexus-{slug}.md"
            out_file.write_text("\n".join(lines), encoding="utf-8")
            self.console.print(f"[{ACCENT}]Sesi diekspor ke:[/] {out_file}")
            return True

        if cmd in ("/export-kb", "/exportkb"):
            out_file, count, err = export_kb_to_markdown(query=arg)
            if err or out_file is None:
                self.console.print(f"[yellow]{err or 'Gagal mengekspor KB.'}[/]")
            else:
                self.console.print(f"[{ACCENT}]{count} catatan SQLite KB diekspor ke:[/] {out_file}")
            return True

        if cmd in ("/kb", "/brain"):
            st = kb_stats()
            self.console.print(
                f"[{ACCENT}]Memori Lokal FTS5:[/] total={st['total']} | playbook={st['playbooks']} | "
                f"lesson={st['lessons']} | scan={st['scans']} | FTS5={'ON' if st['fts'] else 'OFF'}"
            )
            return True

        if cmd == "/learn":
            if not arg:
                self.console.print("[yellow]Contoh: /learn Cloudflare: kurangi rate-limit nuclei ke -rl 3[/]")
                return True
            if ":" in arg[:48]:
                topic, lesson = arg.split(":", 1)
            else:
                topic, lesson = arg[:42], arg
            res = kb_learn_lesson(topic.strip(), lesson.strip())
            self.console.print(f"[{ACCENT}]{res['output']}[/]")
            return True

        self.console.print(f"[yellow]Perintah tidak dikenal: {cmd}. Ketik /help untuk bantuan.[/]")
        return True

    def run_repl(self, resume: bool = False) -> int:
        hist_dir = Path.home() / ".cache" / "nexus-ai"
        hist_dir.mkdir(parents=True, exist_ok=True)
        hist_file = hist_dir / "history"
        try:
            if hist_file.exists():
                readline.read_history_file(str(hist_file))
            readline.set_history_length(500)
        except Exception:
            pass

        if resume:
            sessions = self.store.list_sessions(1)
            if sessions:
                self.session = sessions[0]
                self.model = self.session["model"]
                self.temperature = float(self.session["temperature"])
                self.num_ctx = int(self.session["num_ctx"])
                self.system_prompt = self.session["system_prompt"]

        self.render_header()

        while True:
            try:
                prompt_text = self.console.input(f"[bold {ACCENT}]nexus>[/] ").strip()
            except EOFError:
                self.console.print("\n[dim]Keluar.[/]")
                break
            except KeyboardInterrupt:
                self.console.print("\n[dim]Ketik /exit untuk keluar.[/]")
                continue

            if not prompt_text:
                continue

            if prompt_text.startswith("/"):
                if not self.handle_command(prompt_text):
                    break
                continue

            self.send_prompt(prompt_text, persist=True)

        try:
            readline.write_history_file(str(hist_file))
        except Exception:
            pass
        return 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="nexus-ai",
        description="Nexus AI - Antarmuka terminal lokal untuk Ollama.",
    )
    parser.add_argument("prompt", nargs="*", help="Prompt langsung (mode one-shot)")
    parser.add_argument("-m", "--model", default=DEFAULT_MODEL, help=f"Model Ollama (default: {DEFAULT_MODEL})")
    parser.add_argument("--no-tools", action="store_true", help="Matikan akses baca/cari file lokal laptop")
    parser.add_argument("-t", "--temp", type=float, default=0.7, help="Temperature (default: 0.7)")
    parser.add_argument("--ctx", type=int, default=DEFAULT_NUM_CTX, help=f"Context window num_ctx (default: {DEFAULT_NUM_CTX})")
    parser.add_argument("-s", "--system", default=DEFAULT_SYSTEM_PROMPT, help="System prompt kustom")
    parser.add_argument("-r", "--resume", action="store_true", help="Lanjutkan sesi terakhir")
    parser.add_argument("--no-save", action="store_true", help="Jangan simpan prompt one-shot ke riwayat")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    console = Console()
    store = NexusStore(DB_PATH)
    tui = NexusTUI(
        console=console,
        store=store,
        model=args.model,
        temperature=args.temp,
        num_ctx=args.ctx,
        system_prompt=args.system,
        tools_enabled=not args.no_tools,
    )

    stdin_text = ""
    if not sys.stdin.isatty():
        stdin_text = sys.stdin.read().strip()

    cli_prompt = " ".join(args.prompt).strip()
    if cli_prompt or stdin_text:
        combined = f"{cli_prompt}\n\n{stdin_text}".strip() if (cli_prompt and stdin_text) else (cli_prompt or stdin_text)
        return tui.send_prompt(combined, persist=not args.no_save)

    return tui.run_repl(resume=args.resume)


if __name__ == "__main__":
    raise SystemExit(main())
