# Nexus AI

Antarmuka Terminal UI lokal untuk mengakses model Ollama (`uncensored:latest`, `qwen3.5:2b`, `qwen2.5-coder:3b`, `gemma3:1b`, dan model lokal lainnya) 100% di laptop langsung dari terminal.

## Fitur Utama
- **Tools Lokal, Pipeline & Web (Agentic Loop)**:
  - **Filesystem & Shell**: `list_dir`, `find_files`, `search_in_files`, `read_file`, `write_file`, `edit_file`, `run_command` (tanpa batas timeout default `NEXUS_CMD_TIMEOUT=0` sampai selesai atau tekan `Esc`, mode `background=true` / `&`, proteksi path sistem & blokir perintah destruktif), dan `job_status`.
  - **Auto-Pipeline & Tiered Concurrency**: cukup ketik prompt natural dengan target (mis. `"audit lengkap https://target.com"` atau `"cek celah example.com"`), Nexus AI otomatis memilih & menjalankan rangkaian tool paralel (`run_pipeline` hingga 6 worker ringan / 2 slot berat secara bersamaan agar aman di RAM 8 GB) tanpa perlu mengetik nama tool, sekaligus mengekspor laporan penuh ke Markdown. Bisa toggle dengan `/autopipe`.
  - **Subagent Lokal Hemat RAM (`run_subagent`, `run_subagent_team`)**: memecah analisis hasil scan besar atau tugas rumit ke subagent berkonteks terisolasi (`recon_analyst`, `vuln_analyst`, `exploit_advisor`, `code_analyst`, `summarizer`) secara bergantian memakai 1 model aktif (0 tambahan RAM model). Otomatis aktif untuk hasil pipeline besar dan bisa di-toggle lewat `/subagents`.
  - **Web, Memori Lokal FTS5 & Auto-Export Markdown**: `web_search`, `web_fetch`, `kb_search` (SQLite FTS5 + BM25 ranking berisi 14 playbook pentest), `kb_learn` (simpan pelajaran baru via tool atau `/learn`, cek memori via `/kb`), dan `export_markdown`. Setiap tool scan dengan `save_to_kb: true` otomatis diekspor ke `~/Personal/Documents/nexus-reports/` (`NEXUS_EXPORT_DIR`).
  - **Custom CLI Tool Loader & Trainer**: 15 custom pentest tools aktif di `tui/custom_tools.json` + trainer lokal (`tui/nexus_trainer.py --all`) untuk rebuild FTS5 playbook, membangun model terkalibrasi `nexus-pentest:latest`, dan menjalankan benchmark evaluasi lokal.
- **Terminal UI (`nexus-ai`)**: tampilan full-screen bergaya OpenCode (Textual) dengan indikator loading animasi live (spinner + pulse bar + timer durasi + status tool/token di chat, composer, dan bottom bar), pembatalan proses & subprocess via `Esc`, mode switch (`Shift+Tab`: `Chat` / `Build` / `Fast`), toggle tools (`Ctrl+A`), command palette (`Ctrl+P`), daftar tool aktif (`/tools-list`), session switcher (`Ctrl+L`), model switcher (`Ctrl+M`), ekspor Markdown (`/export` & `/export-kb`), kontrol lepas RAM (`unload`), serta mode CLI one-shot & stdin pipe.
- **Respon Langsung Tanpa Thinking**: mode thinking dimatikan permanen agar respons lebih cepat dan hemat CPU/RAM.
- **Riwayat Persisten**: tersimpan otomatis di SQLite lokal (`data/nexus.db` mode WAL).

## Menambah Custom CLI Tools (`tui/custom_tools.json`)
Tambahkan entri baru ke array `"tools"` di `tui/custom_tools.json` (otomatis dimuat ulang saat file berubah). Setiap placeholder `{nama_param}` otomatis di-quote aman dengan `shlex.quote`, dan argumen opsional dapat diatur lewat `"flags"`:

```json
{
  "name": "nama_tool",
  "description": "Deskripsi singkat agar model tahu kapan memanggil tool ini.",
  "parameters": {
    "type": "object",
    "properties": {
      "target": { "type": "string" },
      "extra": { "type": "string" }
    },
    "required": ["target"]
  },
  "flags": {
    "extra": "--extra {value}"
  },
  "command": "nama-cli --target {target} {extra}",
  "cwd": "~",
  "timeout": 300,
  "max_output": 12000,
  "save_to_kb": false,
  "enabled": true
}
```

## Instalasi Cepat

```bash
git clone https://github.com/grsll/LLM-Local-Nexus.git nexus-ai
cd nexus-ai
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env

# Seed 14 playbook ke SQLite FTS5 & bangun model terkalibrasi (dari uncensored:latest)
.venv/bin/python tui/nexus_trainer.py --seed --build-model

# Pasang launcher global (opsional)
chmod +x bin/nexus-ai
ln -sf "$(pwd)/bin/nexus-ai" ~/.local/bin/nexus-ai
```

## Cara Menjalankan

```bash
# Mode interaktif full-screen TUI
nexus-ai

# Lanjutkan sesi terakhir
nexus-ai --resume

# Mode CLI cepat one-shot
nexus-ai "jelaskan perbedaan TCP dan UDP dalam 3 poin"

# Mode CLI interaktif (tanpa full-screen TUI)
nexus-ai --cli

# Pipe isi file ke Nexus AI
cat README.md | nexus-ai "ringkas isi file ini"
```
