#!/usr/bin/env python3
"""Nexus AI Full-Screen Terminal UI (OpenCode-inspired minimal aesthetic)."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any

import httpx
from rich.text import Text
from textual import events, on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.message import Message
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Markdown, OptionList, Static, TextArea
from textual.widgets.option_list import Option

TUI_DIR = Path(__file__).resolve().parent
if str(TUI_DIR) not in sys.path:
    sys.path.insert(0, str(TUI_DIR))

from nexus_cli import (  # noqa: E402
    DB_PATH,
    DEFAULT_MODEL,
    DEFAULT_NUM_CTX,
    DEFAULT_NUM_PREDICT,
    DEFAULT_REPEAT_PENALTY,
    DEFAULT_SYSTEM_PROMPT,
    DEFAULT_TOP_K,
    DEFAULT_TOP_P,
    KEEP_ALIVE,
    MAX_TOOL_ROUNDS,
    OLLAMA_HOST,
    NexusStore,
    format_size,
    trim_history,
)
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

APP_VERSION = "1.2.0"
SPINNER_FRAMES = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")
PULSE_BAR_FRAMES = ("▰▱▱▱▱", "▰▰▱▱▱", "▱▰▰▱▱", "▱▱▰▰▱", "▱▱▱▰▰", "▱▱▱▱▰")

MODES: list[dict[str, Any]] = [
    {
        "key": "chat",
        "label": "Chat",
        "color": "#14b8a6",
        "css_class": "mode-chat",
        "temperature": 0.7,
        "top_p": 0.8,
        "top_k": 20,
        "repeat_penalty": 1.1,
        "num_predict": DEFAULT_NUM_PREDICT,
        "system_prompt": DEFAULT_SYSTEM_PROMPT,
    },
    {
        "key": "code",
        "label": "Build",
        "color": "#5c8df6",
        "css_class": "mode-code",
        "temperature": 0.25,
        "top_p": 0.9,
        "top_k": 30,
        "repeat_penalty": 1.05,
        "num_predict": max(1536, DEFAULT_NUM_PREDICT),
        "system_prompt": (
            "Kamu adalah Nexus AI dalam mode Build/Engineering. Aturan: beri solusi teknis "
            "langsung tanpa preamble; kode lengkap siap pakai dalam blok kode; sebutkan file "
            "dan lokasi perubahan bila relevan; analisis akar masalah secara ringkas; hindari "
            "penjelasan teori panjang kecuali diminta."
        ),
    },
    {
        "key": "fast",
        "label": "Fast",
        "color": "#e59a3c",
        "css_class": "mode-fast",
        "temperature": 0.4,
        "top_p": 0.7,
        "top_k": 15,
        "repeat_penalty": 1.15,
        "num_predict": 256,
        "system_prompt": (
            "Kamu adalah Nexus AI dalam mode Fast. Jawab hanya inti dalam maksimal 4 kalimat "
            "atau 3 poin singkat. Tanpa basa-basi, tanpa pengulangan pertanyaan."
        ),
    },
]

# Crisp 4-row chunky pixel-block wordmark: "nexus" (muted gray) + "ai" (bright white)
WORDMARK_LEFT = [
    "█▀▀▀█  █▀▀▀█  █   █  █   █  █▀▀▀▀",
    "█   █  █▀▀▀█   ▀█▀   █   █  ▀▀▀▀█",
    "█   █  █       ▄█▄   █   █      █",
    "▀   ▀  ▀▀▀▀▀  ▀   ▀  ▀▀▀▀▀  ▀▀▀▀▀",
]

WORDMARK_RIGHT = [
    "  ▀▀▀▀█  ▀",
    "  █▀▀▀█  █",
    "  █   █  █",
    "  ▀▀▀▀▀  ▀",
]


def build_wordmark() -> Text:
    text = Text(justify="center")
    for idx, (left, right) in enumerate(zip(WORDMARK_LEFT, WORDMARK_RIGHT)):
        text.append(left, style="bold #7e828c")
        text.append(right, style="bold #f5f6f8")
        if idx < len(WORDMARK_LEFT) - 1:
            text.append("\n")
    return text


def short_cwd() -> str:
    cwd = Path.cwd()
    home = Path.home()
    try:
        rel = cwd.relative_to(home)
        return "~" if str(rel) == "." else f"~/{rel}"
    except ValueError:
        return str(cwd)


class SubmitPromptArea(TextArea):
    """Multi-line prompt input: Enter submits, Shift+Enter or Ctrl+J inserts newline."""

    class Submitted(Message):
        def __init__(self, text: str) -> None:
            self.text = text
            super().__init__()

    def _on_text_area_changed(self, event: TextArea.Changed) -> None:
        line_count = max(2, min(6, len(self.text.splitlines()) or 1))
        self.styles.height = line_count

    async def _on_key(self, event: events.Key) -> None:
        if event.key == "enter":
            event.prevent_default()
            event.stop()
            val = self.text.strip()
            if val:
                self.post_message(self.Submitted(val))
            return
        if event.key in ("shift+enter", "ctrl+j"):
            event.prevent_default()
            event.stop()
            self.insert("\n")
            return
        await super()._on_key(event)


class PaletteModal(ModalScreen[str | None]):
    BINDINGS = [Binding("escape", "dismiss(None)", "Tutup")]

    COMMANDS: list[tuple[str, str, str]] = [
        ("new", "+ New session", "ctrl+n"),
        ("sessions", "Switch session / history", "ctrl+l"),
        ("models", "Switch Ollama model", "ctrl+m"),
        ("tools", "Toggle local laptop file tools", "ctrl+a"),
        ("autopipe", "Toggle automatic multi-tool pipeline", ""),
        ("subagents", "Toggle isolated local subagents", ""),
        ("tools_list", "List active built-in & custom tools", ""),
        ("mode", "Cycle mode (Chat / Build / Fast)", "shift+tab"),
        ("unload", "Unload active model from RAM", ""),
        ("export", "Export current session to Markdown", ""),
        ("export_kb", "Export SQLite KB scan results to Markdown", ""),
        ("kb_stats", "Show local FTS5 Knowledge Base brain stats", ""),
        ("quit", "Quit Nexus AI", "ctrl+q"),
    ]

    def compose(self) -> ComposeResult:
        with Container(classes="modal-card"):
            yield Static("Commands", classes="modal-title")
            yield Input(placeholder="Cari perintah...", id="palette-filter", classes="modal-search")
            yield OptionList(id="palette-list", classes="modal-list")
            yield Static("Enter pilih  |  Esc tutup", classes="modal-foot")

    def on_mount(self) -> None:
        self._populate("")
        self.query_one("#palette-filter", Input).focus()

    def _populate(self, query: str) -> None:
        ol = self.query_one("#palette-list", OptionList)
        ol.clear_options()
        q = query.strip().lower()
        for key, label, shortcut in self.COMMANDS:
            if q and q not in label.lower() and q not in key:
                continue
            row = Text()
            row.append(f"{label:<40}", style="#eef0f4")
            if shortcut:
                row.append(shortcut, style="#6d717d")
            ol.add_option(Option(row, id=key))
        if ol.option_count:
            ol.highlighted = 0

    @on(Input.Changed, "#palette-filter")
    def on_filter(self, event: Input.Changed) -> None:
        self._populate(event.value)

    @on(Input.Submitted, "#palette-filter")
    def on_enter(self) -> None:
        ol = self.query_one("#palette-list", OptionList)
        if ol.option_count and ol.highlighted is not None:
            opt = ol.get_option_at_index(ol.highlighted)
            self.dismiss(str(opt.id))

    def on_key(self, event: events.Key) -> None:
        ol = self.query_one("#palette-list", OptionList)
        if event.key == "down":
            ol.action_cursor_down()
            event.stop()
        elif event.key == "up":
            ol.action_cursor_up()
            event.stop()

    @on(OptionList.OptionSelected, "#palette-list")
    def on_select(self, event: OptionList.OptionSelected) -> None:
        self.dismiss(str(event.option.id))


class SessionsModal(ModalScreen[str | None]):
    BINDINGS = [Binding("escape", "dismiss(None)", "Tutup")]

    def __init__(self, sessions: list[dict[str, Any]], active_id: str | None) -> None:
        super().__init__()
        self.sessions = sessions
        self.active_id = active_id

    def compose(self) -> ComposeResult:
        with Container(classes="modal-card"):
            yield Static("Sessions", classes="modal-title")
            ol = OptionList(id="sessions-list", classes="modal-list")
            ol.add_option(Option(Text("+ New session", style="bold #14b8a6"), id="__new__"))
            for s in self.sessions:
                row = Text()
                marker = "* " if s["id"] == self.active_id else "  "
                title = (s["title"] or "Percakapan Baru")[:38]
                row.append(marker, style="bold #14b8a6")
                row.append(f"{title:<40}", style="#eef0f4")
                row.append(f" {s['model']} ({s.get('message_count', 0)})", style="#6d717d")
                ol.add_option(Option(row, id=s["id"]))
            yield ol
            yield Static("Enter buka sesi  |  Esc tutup", classes="modal-foot")

    def on_mount(self) -> None:
        ol = self.query_one("#sessions-list", OptionList)
        ol.focus()
        if ol.option_count:
            ol.highlighted = 0

    @on(OptionList.OptionSelected, "#sessions-list")
    def on_select(self, event: OptionList.OptionSelected) -> None:
        self.dismiss(str(event.option.id))


class ModelsModal(ModalScreen[str | None]):
    BINDINGS = [Binding("escape", "dismiss(None)", "Tutup")]

    def __init__(self, models: list[dict[str, Any]], current_model: str) -> None:
        super().__init__()
        self.models = models
        self.current_model = current_model

    def compose(self) -> ComposeResult:
        with Container(classes="modal-card"):
            yield Static("Ollama Models", classes="modal-title")
            ol = OptionList(id="models-list", classes="modal-list")
            if not self.models:
                ol.add_option(Option(Text(f"{self.current_model} (default)", style="#eef0f4"), id=self.current_model))
            else:
                for m in self.models:
                    name = m.get("name", "")
                    marker = "* " if name == self.current_model else "  "
                    size = format_size(m.get("size", 0))
                    row = Text()
                    row.append(marker, style="bold #14b8a6")
                    row.append(f"{name:<36}", style="#eef0f4")
                    row.append(f"{size:>10}", style="#6d717d")
                    ol.add_option(Option(row, id=name))
            yield ol
            yield Static("Enter pilih model  |  Esc tutup", classes="modal-foot")

    def on_mount(self) -> None:
        ol = self.query_one("#models-list", OptionList)
        ol.focus()
        if ol.option_count:
            ol.highlighted = 0

    @on(OptionList.OptionSelected, "#models-list")
    def on_select(self, event: OptionList.OptionSelected) -> None:
        self.dismiss(str(event.option.id))


class AssistantMessageWidget(Vertical):
    """Renders an assistant reply with live activity animation, tool trace, and Markdown."""

    def __init__(
        self,
        model: str,
        content: str = "",
        meta: str = "",
        tool_events: list[dict[str, Any]] | None = None,
        active: bool = False,
    ) -> None:
        super().__init__(classes="assistant-wrap")
        self._model = model
        self._content = content
        self._meta = meta
        self._tool_events: list[dict[str, Any]] = list(tool_events or [])
        self._active = active
        self._spinner_idx = 0

    def compose(self) -> ComposeResult:
        has_tools = bool(self._tool_events)
        tool_widget = Static(
            self._format_tools(),
            classes="tool-trace-line" + ("" if has_tools else " hidden"),
        )
        self._tool_widget = tool_widget
        yield tool_widget

        activity = Static(
            self._format_activity("Menghubungi Ollama...", 0.0, False),
            classes="activity-banner" + ("" if self._active else " hidden"),
        )
        self._activity_widget = activity
        yield activity

        md = Markdown(self._content or " ", classes="assistant-md")
        self._md_widget = md
        yield md

        meta = Static(self._meta, classes="msg-meta")
        self._meta_widget = meta
        yield meta

    def _format_activity(self, phase: str, elapsed: float, is_tool: bool) -> Text:
        spin = SPINNER_FRAMES[self._spinner_idx % len(SPINNER_FRAMES)]
        bar = PULSE_BAR_FRAMES[(self._spinner_idx // 2) % len(PULSE_BAR_FRAMES)]
        accent = "#e59a3c" if is_tool else "#14b8a6"
        out = Text()
        out.append(f"{spin} ", style=f"bold {accent}")
        out.append(phase, style="bold #eef0f4" if not is_tool else "bold #f3d098")
        out.append(f"   {bar}  ", style=accent)
        out.append(_fmt_duration(elapsed), style="#9aa0ad")
        out.append("  ·  Esc hentikan", style="#686d7a")
        return out

    def _format_tools(self, now_ts: float | None = None) -> Text:
        out = Text()
        spin = SPINNER_FRAMES[self._spinner_idx % len(SPINNER_FRAMES)]
        now = now_ts if now_ts is not None else time.perf_counter()
        for idx, ev in enumerate(self._tool_events):
            if idx > 0:
                out.append("\n")
            running = bool(ev.get("running"))
            ok = ev.get("ok", True)
            if running:
                out.append(f"{spin} ", style="bold #e59a3c")
            elif ok:
                out.append("✓ ", style="bold #14b8a6")
            else:
                out.append("✗ ", style="bold #f43f5e")
            out.append(str(ev.get("name") or "tool"), style="bold #14b8a6" if not running else "bold #e59a3c")
            args_txt = str(ev.get("argsPreview") or "")
            if args_txt:
                out.append(f"({args_txt})", style="#8b93a3")
            if running:
                started_at = float(ev.get("startedAt") or now)
                el_str = _fmt_duration(max(0.0, now - started_at))
                prog = str(ev.get("progress") or "").strip()
                if prog:
                    out.append(f"  {prog} ({el_str})", style="#e59a3c")
                else:
                    out.append(f"  menjalankan... ({el_str})", style="#e59a3c")
            else:
                summary = str(ev.get("summary") or ("ok" if ok else "gagal"))
                out.append(f"  {summary}", style="#686d7a")
        return out

    def tick_loading(self, frame_idx: int, phase: str, elapsed: float, is_tool: bool = False) -> None:
        if not self._active:
            return
        self._spinner_idx = frame_idx
        self._activity_widget.remove_class("hidden")
        if is_tool:
            self._activity_widget.add_class("tool-running")
        else:
            self._activity_widget.remove_class("tool-running")
        self._activity_widget.update(self._format_activity(phase, elapsed, is_tool))
        if self._tool_events:
            self._tool_widget.remove_class("hidden")
            self._tool_widget.update(self._format_tools())
        spin = SPINNER_FRAMES[frame_idx % len(SPINNER_FRAMES)]
        self._meta_widget.update(f"{spin} {self._model}  ·  {phase}  ·  {_fmt_duration(elapsed)}")

    async def set_stream_state(
        self,
        content: str,
        status_line: str = "",
        done: bool = False,
        tool_events: list[dict[str, Any]] | None = None,
    ) -> None:
        self._content = content
        self._meta = status_line
        self._active = not done
        if tool_events is not None:
            self._tool_events = list(tool_events)

        if self._tool_events:
            self._tool_widget.remove_class("hidden")
            self._tool_widget.update(self._format_tools())
        else:
            self._tool_widget.add_class("hidden")

        if done:
            self._activity_widget.add_class("hidden")
            self._activity_widget.remove_class("tool-running")
        else:
            self._activity_widget.remove_class("hidden")

        if not content and not done:
            await self._md_widget.update("")
        else:
            await self._md_widget.update(content if content else "(kosong)")
        self._meta_widget.update(status_line)


class NexusOpenCodeApp(App[None]):
    CSS_PATH = "nexus_tui.tcss"
    TITLE = "Nexus AI"

    BINDINGS = [
        Binding("ctrl+p", "open_palette", "Commands", show=False, priority=True),
        Binding("ctrl+n", "new_session", "New Session", show=False, priority=True),
        Binding("ctrl+l", "open_sessions", "Sessions", show=False, priority=True),
        Binding("ctrl+m", "open_models", "Models", show=False, priority=True),
        Binding("ctrl+a", "toggle_tools", "Tools", show=False, priority=True),
        Binding("shift+tab", "cycle_mode", "Mode", show=False, priority=True),
        Binding("escape", "stop_generation", "Stop", show=False),
        Binding("ctrl+q", "quit", "Quit", show=False, priority=True),
    ]

    def __init__(
        self,
        model: str = DEFAULT_MODEL,
        tools_enabled: bool = True,
        resume: bool = False,
        db_path: Path = DB_PATH,
    ) -> None:
        super().__init__()
        self.store = NexusStore(db_path)
        self.model = model
        self.tools_enabled = tools_enabled
        self.auto_pipeline_enabled = is_auto_pipeline_default()
        self.auto_subagent_enabled = is_auto_subagent_default()
        self.resume = resume
        self.mode_idx = 0
        self.num_ctx = DEFAULT_NUM_CTX
        self.session: dict[str, Any] | None = None
        self.ollama_version: str | None = None
        self.running_models: list[str] = []
        self.is_streaming = False
        self._cancel_event: asyncio.Event | None = None
        self._tool_cancel_event: threading.Event | None = None
        self._spinner_idx = 0
        self._active_widget: AssistantMessageWidget | None = None
        self._active_phase = ""
        self._active_is_tool = False
        self._stream_started = 0.0

    @property
    def current_mode(self) -> dict[str, Any]:
        return MODES[self.mode_idx]

    def compose(self) -> ComposeResult:
        with Horizontal(id="top-strip"):
            yield Button("Sessions", id="recent-session-btn")
            yield Button("+ New session", id="new-session-btn")
            yield Static("", id="top-spacer")
            yield Static("", id="top-right-info")

        with Container(id="home-view"):
            with Vertical(id="home-stack"):
                yield Static(build_wordmark(), id="wordmark")
                with Vertical(id="home-composer", classes="composer-box mode-chat"):
                    yield SubmitPromptArea(
                        "",
                        placeholder='Ask anything... "Jelaskan cara kerja Docker"',
                        id="home-input",
                        classes="prompt-input",
                        show_line_numbers=False,
                    )
                    with Horizontal(classes="composer-status"):
                        yield Static("", id="home-status-left", classes="composer-status-left")
                        yield Static("", id="home-status-right", classes="composer-status-right")
                with Horizontal(classes="hint-row"):
                    yield Static(short_cwd(), classes="hint-left")
                    yield Static(
                        self._build_hint_markup(),
                        classes="hint-right",
                    )

        with Vertical(id="chat-view", classes="hidden"):
            yield VerticalScroll(id="chat-scroll")
            with Container(id="chat-composer-dock"):
                with Vertical(id="chat-composer-inner"):
                    with Vertical(id="chat-composer", classes="composer-box mode-chat"):
                        yield SubmitPromptArea(
                            "",
                            placeholder="Ketik pesan lanjutan... (Enter kirim, Shift+Enter baris baru)",
                            id="chat-input",
                            classes="prompt-input",
                            show_line_numbers=False,
                        )
                        with Horizontal(classes="composer-status"):
                            yield Static("", id="chat-status-left", classes="composer-status-left")
                            yield Static("", id="chat-status-right", classes="composer-status-right")
                    with Horizontal(classes="hint-row"):
                        yield Static(short_cwd(), classes="hint-left")
                        yield Static(self._build_hint_markup(), classes="hint-right")

        with Horizontal(id="bottom-bar"):
            yield Static("", id="bottom-left")
            yield Static(f"terminal   v{APP_VERSION}", id="bottom-right")

    def _build_hint_markup(self) -> Text:
        t = Text()
        t.append("shift+tab", style="bold #b9bec9")
        t.append(" mode   ", style="#5d616b")
        t.append("ctrl+a", style="bold #b9bec9")
        t.append(" files   ", style="#5d616b")
        t.append("ctrl+p", style="bold #b9bec9")
        t.append(" commands", style="#5d616b")
        return t

    def _build_composer_status(self) -> Text:
        mode = self.current_mode
        t = Text()
        t.append(mode["label"], style=f"bold {mode['color']}")
        t.append("  ·  ", style="#4d515a")
        t.append(self.model, style="bold #dce0e8")
        t.append(" ollama", style="#6f7480")
        t.append("  ·  ", style="#4d515a")
        if self.tools_enabled:
            t.append("files:on", style="bold #14b8a6")
            if self.auto_pipeline_enabled:
                t.append(" · auto-pipe", style="#8b93a3")
            if self.auto_subagent_enabled:
                t.append(" · subagent", style="#8b93a3")
        else:
            t.append("files:off", style="#6b707a")
        return t

    def _build_streaming_right_hint(self) -> Text:
        if not self.is_streaming:
            return Text("", style="#5d616b")
        spin = SPINNER_FRAMES[self._spinner_idx % len(SPINNER_FRAMES)]
        el = _fmt_duration(time.perf_counter() - self._stream_started) if self._stream_started else "0.0s"
        accent = "#e59a3c" if self._active_is_tool else "#14b8a6"
        t = Text()
        t.append(f"{spin} ", style=f"bold {accent}")
        t.append(f"Proses ({el})  ·  ", style=accent)
        t.append("Esc hentikan", style="#e59a3c")
        return t

    def _build_bottom_left(self) -> Text:
        bottom = Text()
        if self.is_streaming:
            spin = SPINNER_FRAMES[self._spinner_idx % len(SPINNER_FRAMES)]
            el = _fmt_duration(time.perf_counter() - self._stream_started) if self._stream_started else "0.0s"
            accent = "#e59a3c" if self._active_is_tool else "#14b8a6"
            phase_short = (self._active_phase or "Memproses...")[:48]
            bottom.append(f"{spin} ", style=f"bold {accent}")
            bottom.append("BUSY", style=f"bold {accent}")
            bottom.append(f"  ·  {phase_short}  ·  {el}", style="#dce0e8")
            if self.ollama_version:
                bottom.append(f"  ·  ollama v{self.ollama_version}", style="#6f7480")
            return bottom
        if self.ollama_version:
            bottom.append("● ", style="#22c55e")
            bottom.append(f"ollama v{self.ollama_version}", style="#9aa0ad")
            if self.running_models:
                bottom.append(f"  ·  RAM: {self.running_models[0]}", style="#14b8a6")
            else:
                bottom.append("  ·  idle", style="#5d616b")
        else:
            bottom.append("● ", style="#f43f5e")
            bottom.append("ollama offline", style="#f43f5e")
            bottom.append("  /models", style="#5d616b")
        return bottom

    def _tick_loading_ui(self) -> None:
        if not self.is_streaming:
            return
        self._spinner_idx = (self._spinner_idx + 1) % len(SPINNER_FRAMES)
        elapsed = time.perf_counter() - self._stream_started if self._stream_started else 0.0
        if self._active_widget is not None:
            try:
                self._active_widget.tick_loading(
                    self._spinner_idx,
                    self._active_phase or "Memproses...",
                    elapsed,
                    is_tool=self._active_is_tool,
                )
            except Exception:
                pass
        right_hint = self._build_streaming_right_hint()
        try:
            self.query_one("#home-status-right", Static).update(right_hint)
            self.query_one("#chat-status-right", Static).update(right_hint)
            self.query_one("#bottom-left", Static).update(self._build_bottom_left())
        except Exception:
            pass

    def _refresh_chrome(self) -> None:
        status_text = self._build_composer_status()
        right_hint = self._build_streaming_right_hint()

        self.query_one("#home-status-left", Static).update(status_text)
        self.query_one("#home-status-right", Static).update(right_hint)
        self.query_one("#chat-status-left", Static).update(status_text)
        self.query_one("#chat-status-right", Static).update(right_hint)

        mode_cls = self.current_mode["css_class"]
        for cid in ("#home-composer", "#chat-composer"):
            box = self.query_one(cid)
            box.remove_class("mode-chat", "mode-code", "mode-fast")
            box.add_class(mode_cls)

        recent = self.store.list_sessions(1)
        recent_btn = self.query_one("#recent-session-btn", Button)
        if self.session:
            recent_btn.label = self.session["title"][:28]
        elif recent:
            recent_btn.label = recent[0]["title"][:28]
        else:
            recent_btn.label = "Sessions"

        top_right = self.query_one("#top-right-info", Static)
        if self.session:
            top_right.update("ctrl+l sessions")
        else:
            top_right.update("")

        self.query_one("#bottom-left", Static).update(self._build_bottom_left())

    def _show_home(self) -> None:
        self.query_one("#home-view").remove_class("hidden")
        self.query_one("#chat-view").add_class("hidden")
        self.query_one("#home-input", SubmitPromptArea).focus()
        self._refresh_chrome()

    def _show_chat(self) -> None:
        self.query_one("#home-view").add_class("hidden")
        self.query_one("#chat-view").remove_class("hidden")
        self.query_one("#chat-input", SubmitPromptArea).focus()
        self._refresh_chrome()

    def on_mount(self) -> None:
        self._refresh_chrome()
        self.poll_ollama_health()
        self.set_interval(15.0, self.poll_ollama_health)
        self.set_interval(0.125, self._tick_loading_ui)
        if self.resume:
            sessions = self.store.list_sessions(1)
            if sessions:
                self.load_session_by_id(sessions[0]["id"])
                return
        self._show_home()

    @work(exclusive=False)
    async def poll_ollama_health(self) -> None:
        try:
            async with httpx.AsyncClient(timeout=2.5) as client:
                v_resp, ps_resp = await asyncio.gather(
                    client.get(f"{OLLAMA_HOST}/api/version"),
                    client.get(f"{OLLAMA_HOST}/api/ps"),
                )
                if v_resp.status_code == 200:
                    self.ollama_version = str(v_resp.json().get("version") or "online")
                else:
                    self.ollama_version = None
                if ps_resp.status_code == 200:
                    models = ps_resp.json().get("models") or []
                    self.running_models = [str(m.get("name")) for m in models if m.get("name")]
        except Exception:
            self.ollama_version = None
            self.running_models = []
        self._refresh_chrome()

    @on(Button.Pressed, "#new-session-btn")
    def on_new_btn(self) -> None:
        self.action_new_session()

    @on(Button.Pressed, "#recent-session-btn")
    def on_recent_btn(self) -> None:
        self.action_open_sessions()

    def action_new_session(self) -> None:
        if self.is_streaming:
            if self._cancel_event:
                self._cancel_event.set()
            if self._tool_cancel_event:
                self._tool_cancel_event.set()
        self.session = None
        scroll = self.query_one("#chat-scroll", VerticalScroll)
        scroll.remove_children()
        self.query_one("#home-input", SubmitPromptArea).text = ""
        self.query_one("#chat-input", SubmitPromptArea).text = ""
        self._show_home()

    def action_cycle_mode(self) -> None:
        self.mode_idx = (self.mode_idx + 1) % len(MODES)
        if self.session:
            self.session = self.store.update_session(
                self.session["id"],
                system_prompt=self.current_mode["system_prompt"],
                temperature=self.current_mode["temperature"],
                top_p=self.current_mode.get("top_p", DEFAULT_TOP_P),
                top_k=self.current_mode.get("top_k", DEFAULT_TOP_K),
                repeat_penalty=self.current_mode.get("repeat_penalty", DEFAULT_REPEAT_PENALTY),
                num_predict=self.current_mode.get("num_predict", DEFAULT_NUM_PREDICT),
            )
        self._refresh_chrome()

    def action_toggle_tools(self) -> None:
        self.tools_enabled = not self.tools_enabled
        if self.session:
            self.session = self.store.update_session(self.session["id"], tools_enabled=self.tools_enabled)
        self._refresh_chrome()
        self.notify(f"Akses file laptop: {'Aktif' if self.tools_enabled else 'Mati'}", title="Tools")

    def action_toggle_autopipe(self) -> None:
        self.auto_pipeline_enabled = not self.auto_pipeline_enabled
        self._refresh_chrome()
        self.notify(
            f"Auto-Pipeline: {'Aktif' if self.auto_pipeline_enabled else 'Mati'}",
            title="Auto-Pipeline",
        )

    def action_toggle_subagents(self) -> None:
        self.auto_subagent_enabled = not self.auto_subagent_enabled
        self._refresh_chrome()
        self.notify(
            f"Subagent Lokal: {'Aktif' if self.auto_subagent_enabled else 'Mati'}",
            title="Subagent",
        )

    def action_stop_generation(self) -> None:
        if self.is_streaming:
            self._active_phase = "Menghentikan proses..."
            if self._cancel_event:
                self._cancel_event.set()
            if self._tool_cancel_event:
                self._tool_cancel_event.set()

    def action_open_palette(self) -> None:
        def _after(choice: str | None) -> None:
            if not choice:
                return
            if choice == "new":
                self.action_new_session()
            elif choice == "sessions":
                self.action_open_sessions()
            elif choice == "models":
                self.action_open_models()
            elif choice == "tools":
                self.action_toggle_tools()
            elif choice == "autopipe":
                self.action_toggle_autopipe()
            elif choice == "subagents":
                self.action_toggle_subagents()
            elif choice == "tools_list":
                names = [t["function"]["name"] for t in get_tool_definitions()]
                self.notify(", ".join(names), title=f"Active Tools ({len(names)})")
            elif choice == "mode":
                self.action_cycle_mode()
            elif choice == "unload":
                self.unload_active_model()
            elif choice == "export":
                self._export_current_session()
            elif choice == "export_kb":
                self._export_kb_notes("")
            elif choice == "kb_stats":
                st = kb_stats()
                self.notify(
                    f"Total: {st['total']} | Playbook: {st['playbooks']} | Lesson: {st['lessons']} | Scan: {st['scans']} | FTS5: {'ON' if st['fts'] else 'OFF'}",
                    title="Memori Lokal (KB)",
                )
            elif choice == "quit":
                self.exit()

        self.push_screen(PaletteModal(), _after)

    def action_open_sessions(self) -> None:
        sessions = self.store.list_sessions(20)
        active_id = self.session["id"] if self.session else None

        def _after(choice: str | None) -> None:
            if not choice:
                return
            if choice == "__new__":
                self.action_new_session()
            else:
                self.load_session_by_id(choice)

        self.push_screen(SessionsModal(sessions, active_id), _after)

    @work(exclusive=False)
    async def action_open_models(self) -> None:
        models: list[dict[str, Any]] = []
        try:
            async with httpx.AsyncClient(timeout=3.5) as client:
                resp = await client.get(f"{OLLAMA_HOST}/api/tags")
                if resp.status_code == 200:
                    models = list(resp.json().get("models") or [])
        except Exception:
            models = []

        def _after(choice: str | None) -> None:
            if not choice:
                return
            self.model = choice
            if self.session:
                self.session = self.store.update_session(self.session["id"], model=self.model)
            self._refresh_chrome()
            self.notify(f"Model aktif: {self.model}", title="Nexus AI")

        self.push_screen(ModelsModal(models, self.model), _after)

    @work(exclusive=False)
    async def unload_active_model(self) -> None:
        target = self.running_models[0] if self.running_models else self.model
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                await client.post(
                    f"{OLLAMA_HOST}/api/generate",
                    json={"model": target, "keep_alive": 0},
                )
            self.notify(f"Model {target} dilepas dari RAM.", title="RAM")
            self.poll_ollama_health()
        except Exception as exc:
            self.notify(f"Gagal unload model: {exc}", severity="error")

    def _export_current_session(self) -> None:
        if not self.session:
            self.notify("Belum ada sesi aktif untuk diekspor.", severity="warning")
            return
        msgs = self.store.get_messages(self.session["id"])
        lines = [f"# {self.session['title']}", "", f"- Model: `{self.session['model']}`", "", "---", ""]
        for m in msgs:
            role_label = "Pengguna" if m["role"] == "user" else f"Nexus AI ({m['model'] or self.model})"
            lines.append(f"## {role_label}\n")
            raw_tool_log = m.get("tool_log") or ""
            if raw_tool_log:
                try:
                    tlog = json.loads(raw_tool_log)
                    if isinstance(tlog, list) and tlog:
                        lines.append("### Tool Trace\n")
                        for ev in tlog:
                            st = "OK" if ev.get("ok", True) else "ERR"
                            args_p = f"({ev.get('argsPreview')})" if ev.get("argsPreview") else ""
                            lines.append(f"- `[{st}]` `{ev.get('name', 'tool')}{args_p}`: {ev.get('summary', '')}")
                        lines.append("")
                except json.JSONDecodeError:
                    pass
            lines.append(f"{m['content']}\n")
        out_dir = _get_export_dir()
        out_dir.mkdir(parents=True, exist_ok=True)
        slug = "".join(c if c.isalnum() else "-" for c in self.session["title"].lower()).strip("-")[:36] or "nexus-chat"
        out_file = out_dir / f"nexus-{slug}.md"
        out_file.write_text("\n".join(lines), encoding="utf-8")
        self.notify(f"Diekspor ke {out_file}", title="Export Markdown")

    def _export_kb_notes(self, query: str = "") -> None:
        out_file, count, err = export_kb_to_markdown(query=query)
        if err or out_file is None:
            self.notify(err or "Gagal mengekspor KB.", severity="warning", title="Export KB")
            return
        self.notify(f"{count} catatan KB diekspor ke {out_file}", title="Export KB Markdown")

    def load_session_by_id(self, session_id: str) -> None:
        sess = self.store.get_session(session_id)
        if not sess:
            return
        self.session = sess
        self.model = sess["model"]
        self.tools_enabled = bool(sess.get("tools_enabled", 1))
        scroll = self.query_one("#chat-scroll", VerticalScroll)
        scroll.remove_children()

        msgs = self.store.get_messages(session_id)
        for m in msgs:
            if m["role"] == "user":
                scroll.mount(Static(m["content"], classes=f"user-msg {self.current_mode['css_class']}"))
            else:
                meta = self._format_stats(m["model"] or self.model, m["eval_count"], m["eval_duration_ns"])
                saved_tools: list[dict[str, Any]] = []
                raw_tool_log = m.get("tool_log") or ""
                if raw_tool_log:
                    try:
                        parsed = json.loads(raw_tool_log)
                        if isinstance(parsed, list):
                            saved_tools = parsed
                    except json.JSONDecodeError:
                        saved_tools = []
                scroll.mount(
                    AssistantMessageWidget(
                        model=m["model"] or self.model,
                        content=m["content"],
                        meta=meta,
                        tool_events=saved_tools,
                    )
                )
        self._show_chat()
        scroll.scroll_end(animate=False)

    def _format_stats(self, model: str, eval_count: int, eval_duration_ns: int, elapsed: float = 0.0) -> str:
        parts = [model]
        if eval_count > 0 and eval_duration_ns > 0:
            tps = eval_count / (eval_duration_ns / 1e9)
            parts.append(f"{tps:.1f} tok/s")
            parts.append(f"{eval_count} tokens")
        if elapsed > 0:
            parts.append(_fmt_duration(elapsed))
        return "  ·  ".join(parts)

    def _handle_slash(self, prompt: str) -> bool:
        parts = prompt.strip().split(maxsplit=1)
        cmd = parts[0].lower()
        arg = parts[1].strip() if len(parts) > 1 else ""
        if cmd in ("/exit", "/quit", "/bye"):
            self.exit()
            return True
        if cmd == "/new":
            self.action_new_session()
            return True
        if cmd in ("/sessions", "/history"):
            self.action_open_sessions()
            return True
        if cmd in ("/model", "/models"):
            self.action_open_models()
            return True
        if cmd == "/tools":
            self.action_toggle_tools()
            return True
        if cmd in ("/autopipe", "/auto-pipe", "/pipeline"):
            self.action_toggle_autopipe()
            return True
        if cmd in ("/subagents", "/subagent"):
            self.action_toggle_subagents()
            return True
        if cmd in ("/tools-list", "/toollist"):
            names = [t["function"]["name"] for t in get_tool_definitions()]
            self.notify(", ".join(names), title=f"Active Tools ({len(names)})")
            return True
        if cmd == "/unload":
            self.unload_active_model()
            return True
        if cmd == "/export":
            self._export_current_session()
            return True
        if cmd in ("/export-kb", "/exportkb"):
            self._export_kb_notes(arg)
            return True
        if cmd in ("/kb", "/brain"):
            st = kb_stats()
            self.notify(
                f"Total: {st['total']} | Playbook: {st['playbooks']} | Lesson: {st['lessons']} | Scan: {st['scans']} | FTS5: {'ON' if st['fts'] else 'OFF'}",
                title="Memori Lokal (KB)",
            )
            return True
        if cmd == "/learn":
            if not arg:
                self.notify("Contoh: /learn target X pakai Cloudflare -> pakai nuclei -rl 3", severity="warning", title="Learn")
                return True
            if ":" in arg[:48]:
                topic, lesson = arg.split(":", 1)
            else:
                topic, lesson = arg[:42], arg
            res = kb_learn_lesson(topic.strip(), lesson.strip())
            self.notify(res["output"], title="Dipahami & Disimpan", severity="information" if res["ok"] else "error")
            return True
        if cmd in ("/help", "/commands"):
            self.action_open_palette()
            return True
        return False

    @on(SubmitPromptArea.Submitted)
    def on_prompt_submitted(self, event: SubmitPromptArea.Submitted) -> None:
        prompt = event.text.strip()
        if not prompt:
            return
        self.query_one("#home-input", SubmitPromptArea).text = ""
        self.query_one("#chat-input", SubmitPromptArea).text = ""

        if prompt.startswith("/") and self._handle_slash(prompt):
            return
        if self.is_streaming:
            self.notify("Tunggu respons selesai atau tekan Esc untuk menghentikan.", severity="warning")
            return

        self.stream_reply(prompt)

    @work(exclusive=True)
    async def stream_reply(self, prompt: str) -> None:
        self.is_streaming = True
        self._cancel_event = asyncio.Event()
        self._tool_cancel_event = threading.Event()
        self._stream_started = time.perf_counter()
        self._active_phase = "Menyiapkan konteks & menghubungi Ollama..."
        self._active_is_tool = False

        if self.session is None:
            self.session = self.store.create_session(
                model=self.model,
                system_prompt=self.current_mode["system_prompt"],
                temperature=self.current_mode["temperature"],
                num_ctx=self.num_ctx,
                top_p=self.current_mode.get("top_p", DEFAULT_TOP_P),
                top_k=self.current_mode.get("top_k", DEFAULT_TOP_K),
                repeat_penalty=self.current_mode.get("repeat_penalty", DEFAULT_REPEAT_PENALTY),
                num_predict=self.current_mode.get("num_predict", DEFAULT_NUM_PREDICT),
                tools_enabled=self.tools_enabled,
            )

        session_id = self.session["id"]
        self.store.add_message(session_id, "user", prompt, model=self.model)
        self.session = self.store.get_session(session_id)

        self._show_chat()
        scroll = self.query_one("#chat-scroll", VerticalScroll)
        await scroll.mount(Static(prompt, classes=f"user-msg {self.current_mode['css_class']}"))

        assistant_widget = AssistantMessageWidget(
            model=self.model,
            content="",
            meta=f"{SPINNER_FRAMES[0]} {self.model}  ·  Menghubungi Ollama...",
            active=True,
        )
        self._active_widget = assistant_widget
        await scroll.mount(assistant_widget)
        scroll.scroll_end(animate=False)

        self._active_phase = f"Memeriksa kapabilitas {self.model}..."
        caps = await asyncio.to_thread(get_model_capabilities, OLLAMA_HOST, self.model)
        use_native_tools = self.tools_enabled and bool(caps.get("supports_tools"))
        cwd = Path.cwd()

        payload_msgs: list[dict[str, Any]] = []
        sys_prompt = self.session["system_prompt"] or self.current_mode["system_prompt"]
        eff_sys = (
            build_agent_system_prompt(sys_prompt, cwd=cwd, native_tools=use_native_tools)
            if self.tools_enabled
            else sys_prompt.strip()
        )
        self._active_phase = "Mencari konteks memori lokal..."
        rag_ctx = await asyncio.to_thread(retrieve_kb_context, prompt)
        if rag_ctx:
            eff_sys = (
                f"{eff_sys}\n\n== MEMORI LOKAL (hasil riset tersimpan; pakai bila relevan, sebut sumbernya) ==\n{rag_ctx}"
            ).strip()
        if eff_sys:
            payload_msgs.append({"role": "system", "content": eff_sys})
        for m in trim_history(self.store.get_messages(session_id)):
            payload_msgs.append({"role": m["role"], "content": m["content"]})

        acc_content = ""
        tool_events: list[dict[str, Any]] = []
        eval_count = 0
        eval_duration_ns = 0
        aborted = False
        started = self._stream_started
        last_render = 0.0
        runtime_ctx = {"ollama_host": OLLAMA_HOST, "model": self.model, "keep_alive": KEEP_ALIVE}

        try:
            # Auto-Pipeline: deteksi target & intensi scan secara otomatis tanpa perlu tulis "run_pipeline"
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
                    self._active_is_tool = True
                    self._active_phase = f"Auto-Pipeline ({len(p_steps)} tool): {p_target}..."
                    await assistant_widget.set_stream_state(
                        acc_content,
                        status_line=f"{SPINNER_FRAMES[self._spinner_idx % len(SPINNER_FRAMES)]} {self.model}  ·  {self._active_phase}",
                        done=False,
                        tool_events=tool_events,
                    )
                    scroll.scroll_end(animate=False)

                    def _on_auto_prog(msg_txt: str, _ev: dict[str, Any] = auto_ev) -> None:
                        clean = str(msg_txt or "").strip()
                        if clean:
                            _ev["progress"] = clean[:70]
                            self._active_phase = f"Auto-Pipeline: {clean[:52]}"

                    pipe_res = await asyncio.to_thread(
                        execute_tool,
                        "run_pipeline",
                        {
                            "target": p_target,
                            "steps": p_steps,
                            "parallel": auto_plan["parallel"],
                            "export_markdown": True,
                        },
                        cwd,
                        cancel_event=self._tool_cancel_event,
                        progress_cb=_on_auto_prog,
                        runtime=runtime_ctx,
                    )
                    auto_ev["running"] = False
                    auto_ev["ok"] = bool(pipe_res.get("ok"))
                    auto_ev["summary"] = str(pipe_res.get("summary") or "")
                    auto_ev.pop("startedAt", None)
                    auto_ev.pop("progress", None)
                    await assistant_widget.set_stream_state(
                        acc_content,
                        status_line=f"{SPINNER_FRAMES[self._spinner_idx % len(SPINNER_FRAMES)]} {self.model}  ·  Auto-Pipeline selesai",
                        done=False,
                        tool_events=tool_events,
                    )
                    scroll.scroll_end(animate=False)

                    if self._cancel_event and self._cancel_event.is_set():
                        aborted = True
                    else:
                        injected_context = str(pipe_res.get("output") or "")
                        export_md_path = str(pipe_res.get("export_path") or "")

                        # Subagent synthesis (hemat RAM: 1 model, konteks terisolasi, bergantian)
                        if self.auto_subagent_enabled and len(p_steps) >= 3:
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
                            self._active_is_tool = False
                            self._active_phase = "Subagent menganalisis hasil pipeline..."
                            await assistant_widget.set_stream_state(
                                acc_content,
                                status_line=f"{SPINNER_FRAMES[self._spinner_idx % len(SPINNER_FRAMES)]} {self.model}  ·  {self._active_phase}",
                                done=False,
                                tool_events=tool_events,
                            )
                            scroll.scroll_end(animate=False)

                            def _on_sub_prog(msg_txt: str, _ev: dict[str, Any] = sub_ev) -> None:
                                clean = str(msg_txt or "").strip()
                                if clean:
                                    _ev["progress"] = clean[:70]
                                    self._active_phase = f"Subagent: {clean[:54]}"

                            sub_res = await asyncio.to_thread(
                                synthesize_pipeline_with_subagents,
                                prompt,
                                p_target,
                                pipe_res,
                                cwd=cwd,
                                ollama_host=OLLAMA_HOST,
                                model=self.model,
                                keep_alive=KEEP_ALIVE,
                                cancel_event=self._tool_cancel_event,
                                progress_cb=_on_sub_prog,
                            )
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
                            if self._cancel_event and self._cancel_event.is_set():
                                aborted = True

                        if not aborted:
                            payload_msgs.append(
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

            async with httpx.AsyncClient(timeout=httpx.Timeout(None, connect=15.0)) as client:
                for round_idx in range(MAX_TOOL_ROUNDS):
                    if aborted:
                        break
                    self._active_is_tool = False
                    round_tag = f" (putaran {round_idx + 1}/{MAX_TOOL_ROUNDS})" if round_idx > 0 else ""
                    self._active_phase = f"Menunggu respons {self.model}{round_tag}..."

                    req_json: dict[str, Any] = {
                        "model": self.model,
                        "messages": payload_msgs,
                        "stream": True,
                        "keep_alive": KEEP_ALIVE,
                        "options": {
                            "temperature": self.current_mode["temperature"],
                            "num_ctx": max(DEFAULT_NUM_CTX, self.num_ctx) if self.tools_enabled else self.num_ctx,
                            "top_p": self.current_mode.get("top_p", DEFAULT_TOP_P),
                            "top_k": self.current_mode.get("top_k", DEFAULT_TOP_K),
                            "repeat_penalty": self.current_mode.get("repeat_penalty", DEFAULT_REPEAT_PENALTY),
                            "num_predict": self.current_mode.get("num_predict", DEFAULT_NUM_PREDICT),
                        },
                    }
                    if caps.get("supports_thinking"):
                        req_json["think"] = False
                    if use_native_tools:
                        req_json["tools"] = get_tool_definitions()

                    round_content = ""
                    round_tool_calls: list[dict[str, Any]] = []
                    hold_fallback = self.tools_enabled and not use_native_tools
                    round_chunks = 0

                    async with client.stream("POST", f"{OLLAMA_HOST}/api/chat", json=req_json) as resp:
                        if resp.status_code != 200:
                            err_body = (await resp.aread()).decode("utf-8", errors="replace")
                            elapsed = time.perf_counter() - started
                            await assistant_widget.set_stream_state(
                                f"Galat Ollama ({resp.status_code}): {err_body}",
                                status_line=f"✗ gagal ({_fmt_duration(elapsed)})",
                                done=True,
                                tool_events=tool_events,
                            )
                            return

                        async for raw_line in resp.aiter_lines():
                            if self._cancel_event and self._cancel_event.is_set():
                                aborted = True
                                break
                            line = raw_line.strip()
                            if not line:
                                continue
                            try:
                                chunk = json.loads(line)
                            except json.JSONDecodeError:
                                continue

                            if chunk.get("error"):
                                elapsed = time.perf_counter() - started
                                await assistant_widget.set_stream_state(
                                    f"Galat Ollama: {chunk['error']}",
                                    status_line=f"✗ gagal ({_fmt_duration(elapsed)})",
                                    done=True,
                                    tool_events=tool_events,
                                )
                                return

                            msg = chunk.get("message") or {}
                            c_delta = msg.get("content") or ""
                            if isinstance(msg.get("tool_calls"), list):
                                round_tool_calls.extend(msg["tool_calls"])
                            now = time.perf_counter()
                            if c_delta:
                                round_content += c_delta
                                round_chunks += 1
                                est_tok = max(round_chunks, len(round_content) // 4)
                                if hold_fallback:
                                    self._active_phase = f"Menerima respons {self.model}{round_tag} (~{est_tok} tok)..."
                                else:
                                    acc_content += c_delta
                                    self._active_phase = f"Menulis respons{round_tag} (~{est_tok} tok)..."
                            if chunk.get("done"):
                                eval_count += int(chunk.get("eval_count") or 0)
                                eval_duration_ns += int(chunk.get("eval_duration") or 0)

                            if c_delta and not hold_fallback and (now - last_render >= 0.08):
                                last_render = now
                                await assistant_widget.set_stream_state(
                                    acc_content,
                                    status_line=f"{SPINNER_FRAMES[self._spinner_idx % len(SPINNER_FRAMES)]} {self.model}  ·  {self._active_phase}",
                                    done=False,
                                    tool_events=tool_events,
                                )
                                scroll.scroll_end(animate=False)

                    if aborted:
                        break

                    active_calls = round_tool_calls
                    if hold_fallback and not active_calls:
                        parsed_fb = parse_fallback_tool_calls(round_content)
                        if parsed_fb:
                            active_calls = parsed_fb
                        elif round_content:
                            acc_content += round_content

                    if not self.tools_enabled or not active_calls:
                        break
                    if round_idx == MAX_TOOL_ROUNDS - 1:
                        if not acc_content.strip():
                            acc_content = (
                                "Batas putaran tool tercapai. Gunakan `run_pipeline` untuk menjalankan banyak tool sekaligus "
                                "dalam satu langkah."
                            )
                        break

                    if use_native_tools:
                        payload_msgs.append({"role": "assistant", "content": round_content, "tool_calls": active_calls})
                    else:
                        payload_msgs.append({"role": "assistant", "content": round_content})

                    fallback_blocks: list[str] = []
                    for tc in active_calls:
                        if self._cancel_event and self._cancel_event.is_set():
                            aborted = True
                            break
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
                        self._active_is_tool = True
                        self._active_phase = f"Menjalankan tool: {fn_name}..."
                        await assistant_widget.set_stream_state(
                            acc_content,
                            status_line=f"{SPINNER_FRAMES[self._spinner_idx % len(SPINNER_FRAMES)]} {self.model}  ·  tool: {fn_name}...",
                            done=False,
                            tool_events=tool_events,
                        )
                        scroll.scroll_end(animate=False)

                        def _on_progress(msg_txt: str, _ev: dict[str, Any] = ev, _fn: str = fn_name) -> None:
                            clean = str(msg_txt or "").strip()
                            if clean:
                                _ev["progress"] = clean[:70]
                                self._active_phase = f"Tool {_fn}: {clean[:54]}"

                        res = await asyncio.to_thread(
                            execute_tool,
                            fn_name,
                            fn_args,
                            cwd,
                            cancel_event=self._tool_cancel_event,
                            progress_cb=_on_progress,
                            runtime=runtime_ctx,
                        )
                        ev["running"] = False
                        ev["ok"] = bool(res.get("ok"))
                        ev["summary"] = str(res.get("summary") or "")
                        ev.pop("startedAt", None)
                        ev.pop("progress", None)
                        self._active_is_tool = False
                        self._active_phase = f"Menganalisis hasil {fn_name}..."
                        await assistant_widget.set_stream_state(
                            acc_content,
                            status_line=f"{SPINNER_FRAMES[self._spinner_idx % len(SPINNER_FRAMES)]} {self.model}  ·  {self._active_phase}",
                            done=False,
                            tool_events=tool_events,
                        )
                        scroll.scroll_end(animate=False)

                        if use_native_tools:
                            payload_msgs.append({"role": "tool", "tool_name": fn_name, "content": res["output"]})
                        else:
                            fallback_blocks.append(f"[Hasil tool {fn_name}]\n{res['output']}")

                    if aborted:
                        break
                    if not use_native_tools and fallback_blocks:
                        payload_msgs.append(
                            {
                                "role": "user",
                                "content": "\n\n".join(fallback_blocks)
                                + "\n\nGunakan hasil tool di atas untuk menjawab pertanyaan pengguna secara ringkas dan akurat.",
                            }
                        )

            elapsed = time.perf_counter() - started
            final_content = acc_content + ("\n\n[Dihentikan oleh pengguna]" if aborted else "")
            stats_line = self._format_stats(self.model, eval_count, eval_duration_ns, elapsed=elapsed)
            if aborted:
                stats_line = f"■  {stats_line}  ·  dihentikan"
            else:
                stats_line = f"✓  {stats_line}  ·  selesai"
            await assistant_widget.set_stream_state(
                final_content,
                status_line=stats_line,
                done=True,
                tool_events=tool_events,
            )
            scroll.scroll_end(animate=False)

            tool_log_json = json.dumps(tool_events, ensure_ascii=False) if tool_events else ""
            if final_content.strip() or tool_events:
                self.store.add_message(
                    session_id,
                    "assistant",
                    final_content,
                    tool_log=tool_log_json,
                    model=self.model,
                    eval_count=eval_count,
                    eval_duration_ns=eval_duration_ns,
                )
                self.session = self.store.get_session(session_id)
        except Exception as exc:
            elapsed = time.perf_counter() - started
            await assistant_widget.set_stream_state(
                f"Gagal menghubungi Ollama di `{OLLAMA_HOST}`: {exc}",
                status_line=f"✗  offline / error  ·  {_fmt_duration(elapsed)}",
                done=True,
                tool_events=tool_events,
            )
        finally:
            self.is_streaming = False
            self._cancel_event = None
            self._tool_cancel_event = None
            self._active_widget = None
            self._active_phase = ""
            self._active_is_tool = False
            self.poll_ollama_health()
            self._refresh_chrome()


def run_tui(model: str = DEFAULT_MODEL, tools_enabled: bool = True, resume: bool = False) -> None:
    app = NexusOpenCodeApp(model=model, tools_enabled=tools_enabled, resume=resume)
    app.run()


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(prog="nexus-ai", description="Nexus AI Full-Screen TUI")
    parser.add_argument("-m", "--model", default=DEFAULT_MODEL)
    parser.add_argument("--no-tools", action="store_true")
    parser.add_argument("-r", "--resume", action="store_true")
    ns = parser.parse_args()
    run_tui(model=ns.model, tools_enabled=not ns.no_tools, resume=ns.resume)
