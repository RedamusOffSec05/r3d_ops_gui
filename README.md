# R3D_OPS v11.0 — Advanced Plugin Edition

> **For authorized penetration-testing engagements only.**  
> Use this tool only on systems you have explicit written permission to test.

---

## Features

| Tab | What it does |
|-----|-------------|
| 📡 Recon | Port scan results, service/version detection, CVE mapping |
| ⚠ Findings | Sortable/filterable finding table with severity chart |
| 💀 Exploits | Auto-exploiter results per service |
| 🔧 Post-Expl | SSH-based system enum, sudo/SUID/crontab checks |
| 🧨 Payloads | Reverse-shell generator + msfvenom command builder |
| 📋 Playbooks | JSON-based scan playbooks |
| 🗄 History | Browse/open/delete past scan reports |
| 🌐 Discovery | CIDR host discovery |
| 📂 Reports | Compare two reports, export CSV |
| 🔌 Plugins | Load/create/test Python hook plugins |
| 🎧 Listeners | TCP listener manager with interactive shell window |
| 🖥 C2 | Sliver/Empire C2 connect + beacon generation |

---

## Quick start

```bash
# 1. Clone
git clone https://github.com/<you>/r3d_ops_gui.git
cd r3d_ops_gui

# 2. Install optional deps
pip install -r requirements.txt

# 3. Set up the backend (demo / stub mode)
cp r3d_ops_v10_stub.py r3d_ops_v10.py

# 4. Run
python3 r3d_ops_gui_v11.py
```

### With the real backend

Drop your `r3d_ops_v10.py` (or `r3d_ops_v9_final.py`) into the same directory.  
The GUI auto-detects it on startup.

---

## Requirements

- Python **3.9+**
- `tkinter` — bundled on Windows/macOS; on Ubuntu: `sudo apt install python3-tk`
- Everything else in `requirements.txt` is optional

---

## Plugin system

Plugins are plain `.py` files in the `plugins/` directory.

```python
def register():
    return {"name": "my_plugin", "version": "1.0", "description": "..."}

def post_scan(target, findings):
    print(f"[my_plugin] {len(findings)} findings on {target}")
```

Available hooks: `pre_scan`, `post_scan`, `pre_exploit`, `post_exploit`,
`new_finding`, `new_credential`, `new_shell`.

Use the **🔌 Plugins** tab → **+ New plugin** button to scaffold a template.

---

## File layout

```
r3d_ops_gui/
├── r3d_ops_gui_v11.py      # main GUI (this repo)
├── r3d_ops_v10_stub.py     # demo backend (rename to r3d_ops_v10.py)
├── plugins/
│   └── example_plugin.py   # example hook plugin
├── playbooks/              # JSON playbook files (created at runtime)
├── r3d_reports/            # scan reports (gitignored)
├── requirements.txt
└── .gitignore
```

---

## Session profiles

**File → Save session…** / **Load session…** saves all config panel values
(RPS, timeout, LHOST/LPORT, proxy, scope, etc.) to a JSON file.  
**Never commit session files** — they may contain sensitive values.

---

## Legal

This software is provided for educational and authorized security-testing
purposes only. The authors accept no liability for misuse.  
Always obtain written permission before testing any system.

---

## License

MIT — see `LICENSE` file.
