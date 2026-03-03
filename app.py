"""
app.py - Graphical User Interface for Secure Local AI Auditor

This is the main entry point for the desktop application.  It provides a
clean, professional Tkinter UI that orchestrates the full audit pipeline:

    [Upload ZIP] → parse findings → build prompt → run local LLM → generate PDF

Architecture (Separation of Concerns):
- app.py      : Presentation layer only — layout, events, threading, user feedback.
- parser.py   : File extraction and vulnerability parsing.
- llm_engine  : Prompt engineering and Ollama subprocess execution.
- report_gen  : PDF rendering with ReportLab.
- utils.py    : Logging setup and shared helpers.

Threading model:
- The complete audit pipeline runs on a background daemon thread so the Tkinter
  event loop (main thread) is never blocked.
- All GUI mutations from the background thread are submitted via root.after(),
  which is the only thread-safe way to update Tkinter widgets.
"""

import logging
import os
import threading
import tkinter as tk
from datetime import datetime
from tkinter import filedialog, messagebox, scrolledtext, ttk

# ── Internal module imports ────────────────────────────────────────────────
import parser as doc_parser          # renamed to avoid shadowing built-in
import llm_engine
import report_generator
import utils

# ---------------------------------------------------------------------------
# Application-wide constants
# ---------------------------------------------------------------------------

APP_TITLE       = "Secure Local AI Auditor"
APP_VERSION     = "v1.0"
WINDOW_MIN_W    = 860
WINDOW_MIN_H    = 620
DEFAULT_OUT_DIR = os.path.join(os.path.expanduser("~"), "Documents")

# ── Colour palette (matches report design tokens) ─────────────────────────
C_BG            = "#0F1923"   # Dark navy background
C_PANEL         = "#1A2B3C"   # Slightly lighter panel
C_CARD          = "#1E3248"   # Card / group backgrounds
C_BORDER        = "#2E4A6B"   # Subtle borders
C_ACCENT        = "#2E86C1"   # Primary accent — blue
C_ACCENT_HOVER  = "#1A6FA8"   # Button hover
C_SUCCESS       = "#1ABC9C"   # Green for success
C_WARNING       = "#F39C12"   # Amber for warnings
C_ERROR         = "#E74C3C"   # Red for errors
C_CRITICAL      = "#C0392B"   # Dark red  — Critical severity badges
C_HIGH          = "#E67E22"   # Amber     — High severity badges
C_TEXT_PRIMARY  = "#ECF0F1"   # Near-white body text
C_TEXT_SECONDARY= "#95A5A6"   # Muted text
C_TEXT_MUTED    = "#5D6D7E"   # Very muted (placeholders)
C_LOG_BG        = "#0A1620"   # Log area background
C_LOG_TEXT      = "#A8C8E8"   # Log text colour

# ── Fonts ──────────────────────────────────────────────────────────────────
FONT_H1     = ("Segoe UI", 15, "bold")
FONT_H2     = ("Segoe UI", 11, "bold")
FONT_BODY   = ("Segoe UI", 9)
FONT_SMALL  = ("Segoe UI", 8)
FONT_MONO   = ("Consolas", 8)
FONT_BTN    = ("Segoe UI", 9, "bold")
FONT_BADGE  = ("Segoe UI", 8, "bold")


# ===========================================================================
# Custom Tkinter Widgets
# ===========================================================================

class HoverButton(tk.Button):
    """A Tkinter Button that changes colour on hover for a modern feel."""

    def __init__(self, master, hover_bg=C_ACCENT_HOVER, **kwargs):
        self._normal_bg   = kwargs.get("bg", C_ACCENT)
        self._hover_bg    = hover_bg
        self._disabled_bg = "#2C3E50"
        super().__init__(master, **kwargs)
        self.bind("<Enter>", self._on_enter)
        self.bind("<Leave>", self._on_leave)

    def _on_enter(self, _event):
        if str(self["state"]) != "disabled":
            self.config(bg=self._hover_bg)

    def _on_leave(self, _event):
        if str(self["state"]) != "disabled":
            self.config(bg=self._normal_bg)

    def set_normal(self):
        self.config(state="normal", bg=self._normal_bg)

    def set_disabled(self):
        self.config(state="disabled", bg=self._disabled_bg)


class StatusLogger:
    """
    Thread-safe logger that writes timestamped messages to a Tkinter
    ScrolledText widget.  All writes are routed through root.after() so they
    are always executed on the main thread.
    """

    LEVEL_COLORS = {
        "INFO":    C_LOG_TEXT,
        "SUCCESS": C_SUCCESS,
        "WARNING": C_WARNING,
        "ERROR":   C_ERROR,
        "STEP":    "#F0E68C",   # Khaki yellow for pipeline steps
    }

    def __init__(self, root: tk.Tk, text_widget: scrolledtext.ScrolledText):
        self._root   = root
        self._widget = text_widget

        # Configure colour tags
        for level, colour in self.LEVEL_COLORS.items():
            self._widget.tag_config(level, foreground=colour)

    def _write(self, level: str, message: str):
        """Internal: must only be called from the main thread via root.after()."""
        ts     = datetime.now().strftime("%H:%M:%S")
        prefix = f"[{ts}] [{level:<7}]  "
        self._widget.config(state="normal")
        self._widget.insert(tk.END, prefix, level)
        self._widget.insert(tk.END, message + "\n", level)
        self._widget.see(tk.END)
        self._widget.config(state="disabled")

    def log(self, level: str, message: str):
        """Thread-safe: schedule a write on the main Tkinter thread."""
        self._root.after(0, self._write, level.upper(), message)

    def info(self, msg):    self.log("INFO",    msg)
    def success(self, msg): self.log("SUCCESS", msg)
    def warning(self, msg): self.log("WARNING", msg)
    def error(self, msg):   self.log("ERROR",   msg)
    def step(self, msg):    self.log("STEP",    msg)

    def clear(self):
        self._root.after(0, self._clear_impl)

    def _clear_impl(self):
        self._widget.config(state="normal")
        self._widget.delete("1.0", tk.END)
        self._widget.config(state="disabled")


# ===========================================================================
# Main Application Class
# ===========================================================================

class AuditorApp:
    """
    Main Tkinter application window for Secure Local AI Auditor.

    Layout (top → bottom):
    ┌──────────────────────────────────────────────────┐
    │  HEADER BAR  (title + version + offline badge)    │
    ├──────────────────────────────────────────────────┤
    │  FILE PANEL  (upload + path label)                │
    ├──────────────────────────────────────────────────┤
    │  OUTPUT PANEL (output path + choose button)       │
    ├──────────────────────────────────────────────────┤
    │  FINDINGS SUMMARY (Critical / High counters)      │
    ├──────────────────────────────────────────────────┤
    │  PIPELINE TRACKER (step 1-4 visual indicator)     │
    ├──────────────────────────────────────────────────┤
    │  CONTROL BAR (Generate Report + progress bar)     │
    ├──────────────────────────────────────────────────┤
    │  STATUS LOG  (scrollable, colour-coded)           │
    └──────────────────────────────────────────────────┘
    """

    def __init__(self, root: tk.Tk):
        self.root = root
        self._zip_path: str  = ""
        self._out_path: str  = os.path.join(DEFAULT_OUT_DIR, "audit_report.pdf")
        self._audit_running  = False
        # Findings counters (updated after parse step)
        self._count_critical = 0
        self._count_high     = 0

        self._configure_root()
        self._build_ui()
        self._post_init()

    # -----------------------------------------------------------------------
    # Root window configuration
    # -----------------------------------------------------------------------

    def _configure_root(self):
        self.root.title(f"{APP_TITLE}  {APP_VERSION}")
        self.root.minsize(WINDOW_MIN_W, WINDOW_MIN_H)
        self.root.geometry(f"{WINDOW_MIN_W}x{WINDOW_MIN_H + 80}")
        self.root.configure(bg=C_BG)
        self.root.resizable(True, True)

        # Attempt to set a taskbar icon (fails silently on platforms without it)
        try:
            self.root.iconbitmap(default="")
        except Exception:
            pass

        # Graceful close
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    # -----------------------------------------------------------------------
    # UI Construction
    # -----------------------------------------------------------------------

    def _build_ui(self):
        """Assembles all UI sections top-to-bottom."""
        self._build_header()
        self._build_file_panel()
        self._build_output_panel()
        self._build_findings_summary()   # NEW — severity badge row
        self._build_pipeline_tracker()   # NEW — step progress row
        self._build_control_bar()
        self._build_log_panel()
        self._build_status_bar()

    # ── Header ────────────────────────────────────────────────────────────

    def _build_header(self):
        header = tk.Frame(self.root, bg=C_PANEL, pady=0)
        header.pack(fill="x", side="top")

        # Left: app icon placeholder + title
        left = tk.Frame(header, bg=C_PANEL)
        left.pack(side="left", fill="y", padx=(16, 0), pady=12)

        tk.Label(
            left, text="🔒", font=("Segoe UI Emoji", 20),
            bg=C_PANEL, fg=C_ACCENT,
        ).pack(side="left", padx=(0, 8))

        title_block = tk.Frame(left, bg=C_PANEL)
        title_block.pack(side="left", anchor="w")

        tk.Label(
            title_block, text=APP_TITLE, font=FONT_H1,
            bg=C_PANEL, fg=C_TEXT_PRIMARY, anchor="w",
        ).pack(anchor="w")

        tk.Label(
            title_block,
            text="Automated Vulnerability Analysis — Powered by Local AI",
            font=FONT_SMALL, bg=C_PANEL, fg=C_TEXT_SECONDARY, anchor="w",
        ).pack(anchor="w")

        # Right: offline badge + version
        right = tk.Frame(header, bg=C_PANEL)
        right.pack(side="right", padx=16, pady=12)

        tk.Label(
            right, text=f"  ● OFFLINE MODE ENABLED  ",
            font=FONT_BADGE, bg=C_SUCCESS, fg="#0A1620",
            padx=6, pady=3, relief="flat",
        ).pack(anchor="e")

        tk.Label(
            right, text=APP_VERSION,
            font=FONT_SMALL, bg=C_PANEL, fg=C_TEXT_MUTED,
        ).pack(anchor="e", pady=(4, 0))

        # Bottom border
        tk.Frame(self.root, bg=C_BORDER, height=1).pack(fill="x")

    # ── File Selection Panel ───────────────────────────────────────────────

    def _build_file_panel(self):
        panel = tk.LabelFrame(
            self.root, text="  INPUT FILE  ",
            font=FONT_SMALL, bg=C_CARD, fg=C_TEXT_SECONDARY,
            bd=1, relief="flat",
            highlightbackground=C_BORDER, highlightthickness=1,
        )
        panel.pack(fill="x", padx=16, pady=(14, 0))

        inner = tk.Frame(panel, bg=C_CARD)
        inner.pack(fill="x", padx=12, pady=10)

        # Upload button
        HoverButton(
            inner, text="  📂  Upload ZIP File",
            command=self._select_zip,
            font=FONT_BTN,
            bg=C_ACCENT, fg=C_TEXT_PRIMARY,
            activebackground=C_ACCENT_HOVER, activeforeground=C_TEXT_PRIMARY,
            bd=0, relief="flat", padx=14, pady=7, cursor="hand2",
        ).pack(side="left")

        # Path label
        self._zip_label_var = tk.StringVar(value="No file selected")
        tk.Label(
            inner, textvariable=self._zip_label_var,
            font=FONT_BODY, bg=C_CARD, fg=C_TEXT_SECONDARY,
            anchor="w",
        ).pack(side="left", padx=(16, 0), fill="x", expand=True)

    # ── Output Path Panel ─────────────────────────────────────────────────

    def _build_output_panel(self):
        panel = tk.LabelFrame(
            self.root, text="  OUTPUT FILE  ",
            font=FONT_SMALL, bg=C_CARD, fg=C_TEXT_SECONDARY,
            bd=1, relief="flat",
            highlightbackground=C_BORDER, highlightthickness=1,
        )
        panel.pack(fill="x", padx=16, pady=(10, 0))

        inner = tk.Frame(panel, bg=C_CARD)
        inner.pack(fill="x", padx=12, pady=10)

        HoverButton(
            inner, text="  💾  Choose Output Path",
            command=self._select_output,
            font=FONT_BTN,
            bg="#27374D", fg=C_TEXT_PRIMARY,
            hover_bg="#1E2D3E",
            activebackground="#1E2D3E", activeforeground=C_TEXT_PRIMARY,
            bd=0, relief="flat", padx=14, pady=7, cursor="hand2",
        ).pack(side="left")

        self._out_label_var = tk.StringVar(value=self._out_path)
        tk.Label(
            inner, textvariable=self._out_label_var,
            font=FONT_BODY, bg=C_CARD, fg=C_TEXT_SECONDARY,
            anchor="w",
        ).pack(side="left", padx=(16, 0), fill="x", expand=True)

    # ── Findings Summary Panel ─────────────────────────────────────────────

    def _build_findings_summary(self):
        """
        A compact badge row showing Critical / High counts after parsing.
        Stays visible so the user always knows what was found.
        """
        panel = tk.Frame(self.root, bg=C_CARD)
        panel.pack(fill="x", padx=16, pady=(10, 0))

        # Left label
        tk.Label(
            panel, text="Findings Detected:",
            font=FONT_SMALL, bg=C_CARD, fg=C_TEXT_MUTED,
        ).pack(side="left", padx=(12, 8), pady=6)

        # ── Critical badge ────────────────────────────────────────────────
        crit_frame = tk.Frame(panel, bg=C_CRITICAL, padx=8, pady=3)
        crit_frame.pack(side="left", padx=(0, 6))
        tk.Label(
            crit_frame, text="● CRITICAL",
            font=FONT_BADGE, bg=C_CRITICAL, fg=C_TEXT_PRIMARY,
        ).pack(side="left")
        self._crit_count_var = tk.StringVar(value="0")
        tk.Label(
            crit_frame, textvariable=self._crit_count_var,
            font=("Segoe UI", 11, "bold"), bg=C_CRITICAL, fg=C_TEXT_PRIMARY,
        ).pack(side="left", padx=(6, 0))

        # ── High badge ────────────────────────────────────────────────────
        high_frame = tk.Frame(panel, bg=C_HIGH, padx=8, pady=3)
        high_frame.pack(side="left", padx=(0, 6))
        tk.Label(
            high_frame, text="● HIGH",
            font=FONT_BADGE, bg=C_HIGH, fg=C_TEXT_PRIMARY,
        ).pack(side="left")
        self._high_count_var = tk.StringVar(value="0")
        tk.Label(
            high_frame, textvariable=self._high_count_var,
            font=("Segoe UI", 11, "bold"), bg=C_HIGH, fg=C_TEXT_PRIMARY,
        ).pack(side="left", padx=(6, 0))

        # ── Total label ───────────────────────────────────────────────────
        tk.Label(
            panel, text="Total:",
            font=FONT_SMALL, bg=C_CARD, fg=C_TEXT_MUTED,
        ).pack(side="left", padx=(10, 4))
        self._total_count_var = tk.StringVar(value="—")
        tk.Label(
            panel, textvariable=self._total_count_var,
            font=("Segoe UI", 10, "bold"), bg=C_CARD, fg=C_TEXT_PRIMARY,
        ).pack(side="left")

        # Right: last-scan timestamp
        self._scan_time_var = tk.StringVar(value="")
        tk.Label(
            panel, textvariable=self._scan_time_var,
            font=FONT_SMALL, bg=C_CARD, fg=C_TEXT_MUTED,
        ).pack(side="right", padx=12)

    # ── Pipeline Step Tracker ──────────────────────────────────────────────

    def _build_pipeline_tracker(self):
        """
        A horizontal row of 4 step indicators that light up as each pipeline
        stage completes: Parsing → AI Analysis → Generating PDF → Done.
        """
        self._STEPS = [
            "1  Parsing",
            "2  Running AI",
            "3  Generating PDF",
            "4  Done",
        ]
        # Colours: idle / active / done
        self._STEP_IDLE   = C_PANEL
        self._STEP_ACTIVE = C_ACCENT
        self._STEP_DONE   = C_SUCCESS

        tracker = tk.Frame(self.root, bg=C_BG)
        tracker.pack(fill="x", padx=16, pady=(8, 0))

        self._step_frames: list[tk.Frame]  = []
        self._step_labels: list[tk.Label]  = []

        for i, label in enumerate(self._STEPS):
            frm = tk.Frame(
                tracker, bg=self._STEP_IDLE,
                padx=10, pady=5,
            )
            frm.pack(side="left", padx=(0, 4))

            lbl = tk.Label(
                frm, text=label,
                font=FONT_BADGE,
                bg=self._STEP_IDLE, fg=C_TEXT_MUTED,
            )
            lbl.pack()

            self._step_frames.append(frm)
            self._step_labels.append(lbl)

            # Arrow separator (except after last step)
            if i < len(self._STEPS) - 1:
                tk.Label(
                    tracker, text="›",
                    font=("Segoe UI", 12), bg=C_BG, fg=C_TEXT_MUTED,
                ).pack(side="left")

    # ── Control Bar (Generate button + progress) ───────────────────────────

    def _build_control_bar(self):
        bar = tk.Frame(self.root, bg=C_BG)
        bar.pack(fill="x", padx=16, pady=(12, 0))

        # Generate Report button
        self._gen_btn = HoverButton(
            bar, text="  ▶   Generate Report",
            command=self._on_generate_clicked,
            font=("Segoe UI", 10, "bold"),
            bg=C_ACCENT, fg=C_TEXT_PRIMARY,
            activebackground=C_ACCENT_HOVER, activeforeground=C_TEXT_PRIMARY,
            bd=0, relief="flat", padx=20, pady=10, cursor="hand2",
        )
        self._gen_btn.pack(side="left")

        # Progress bar (indeterminate, shown during audit)
        self._progress = ttk.Progressbar(
            bar, mode="indeterminate", length=200,
        )
        self._progress.pack(side="left", padx=(14, 0))

        # Inline status label next to progress bar
        self._spinner_var = tk.StringVar(value="")
        self._spinner_lbl = tk.Label(
            bar, textvariable=self._spinner_var,
            font=FONT_BODY, bg=C_BG, fg=C_WARNING,
        )
        self._spinner_lbl.pack(side="left", padx=(10, 0))

        # Style the progressbar
        style = ttk.Style()
        style.theme_use("clam")
        style.configure(
            "TProgressbar",
            troughcolor=C_PANEL,
            background=C_ACCENT,
            thickness=8,
        )

    # ── Status Log Panel ──────────────────────────────────────────────────

    def _build_log_panel(self):
        log_frame = tk.LabelFrame(
            self.root, text="  AUDIT LOG  ",
            font=FONT_SMALL, bg=C_LOG_BG, fg=C_TEXT_MUTED,
            bd=1, relief="flat",
            highlightbackground=C_BORDER, highlightthickness=1,
        )
        log_frame.pack(fill="both", expand=True, padx=16, pady=(14, 0))

        self._log_area = scrolledtext.ScrolledText(
            log_frame,
            font=FONT_MONO,
            bg=C_LOG_BG, fg=C_LOG_TEXT,
            insertbackground=C_TEXT_PRIMARY,
            bd=0, relief="flat",
            state="disabled",
            wrap="word",
            padx=10, pady=8,
        )
        self._log_area.pack(fill="both", expand=True, padx=4, pady=4)

        # Bottom controls: Clear log + open report
        ctrl = tk.Frame(log_frame, bg=C_LOG_BG)
        ctrl.pack(fill="x", padx=4, pady=(0, 4))

        tk.Button(
            ctrl, text="Clear Log",
            font=FONT_SMALL,
            bg=C_BG, fg=C_TEXT_MUTED,
            activebackground=C_PANEL, activeforeground=C_TEXT_PRIMARY,
            bd=0, relief="flat", padx=8, pady=3, cursor="hand2",
            command=lambda: self._status_logger.clear(),
        ).pack(side="left", padx=4)

        self._open_btn = tk.Button(
            ctrl, text="📄 Open Report",
            font=FONT_SMALL,
            bg=C_BG, fg=C_SUCCESS,
            activebackground=C_PANEL, activeforeground=C_SUCCESS,
            bd=0, relief="flat", padx=8, pady=3, cursor="hand2",
            command=self._open_pdf,
            state="disabled",
        )
        self._open_btn.pack(side="right", padx=4)

        # Attach the StatusLogger helper
        self._status_logger = StatusLogger(self.root, self._log_area)

    # ── Bottom Status Bar ─────────────────────────────────────────────────

    def _build_status_bar(self):
        tk.Frame(self.root, bg=C_BORDER, height=1).pack(fill="x")
        bar = tk.Frame(self.root, bg=C_PANEL, pady=4)
        bar.pack(fill="x", side="bottom")

        self._statusbar_var = tk.StringVar(value="Ready.")
        tk.Label(
            bar, textvariable=self._statusbar_var,
            font=FONT_SMALL, bg=C_PANEL, fg=C_TEXT_SECONDARY, anchor="w",
        ).pack(side="left", padx=12)

        tk.Label(
            bar, text="All processing is local. No data leaves this machine.",
            font=FONT_SMALL, bg=C_PANEL, fg=C_TEXT_MUTED, anchor="e",
        ).pack(side="right", padx=12)

    # -----------------------------------------------------------------------
    # Post-init
    # -----------------------------------------------------------------------

    def _post_init(self):
        """Actions to run after the UI is fully built."""
        self._status_logger.info(f"{APP_TITLE} {APP_VERSION} — ready.")
        self._status_logger.info(
            "All analysis runs locally via Ollama. "
            "No internet connection is required or used."
        )
        self._status_logger.info(
            "Step 1: Upload a ZIP file containing XML/JSON vulnerability reports."
        )
        self._set_statusbar("Ready. Upload a ZIP file to begin.")

    # -----------------------------------------------------------------------
    # Event Handlers
    # -----------------------------------------------------------------------

    def _select_zip(self):
        """Opens a file dialog to pick the input ZIP archive."""
        path = filedialog.askopenfilename(
            title="Select Vulnerability Report ZIP",
            filetypes=[("ZIP Archives", "*.zip"), ("All Files", "*.*")],
        )
        if path:
            self._zip_path = path
            display = path if len(path) <= 72 else f"…{path[-70:]}"
            self._zip_label_var.set(display)
            self._status_logger.info(f"Selected: {path}")
            self._set_statusbar(f"File loaded: {os.path.basename(path)}")
            # Enable generate button only when a file is chosen
            self._gen_btn.set_normal()

    def _select_output(self):
        """Opens a save dialog to choose the PDF output path."""
        path = filedialog.asksaveasfilename(
            title="Save Audit Report As",
            defaultextension=".pdf",
            initialfile="audit_report.pdf",
            initialdir=DEFAULT_OUT_DIR,
            filetypes=[("PDF Files", "*.pdf"), ("All Files", "*.*")],
        )
        if path:
            self._out_path = path
            display = path if len(path) <= 72 else f"…{path[-70:]}"
            self._out_label_var.set(display)
            self._status_logger.info(f"Output set to: {path}")

    def _on_generate_clicked(self):
        """Validates inputs and launches the background audit thread."""
        if self._audit_running:
            return

        if not self._zip_path:
            messagebox.showwarning(
                "No File Selected",
                "Please upload a ZIP file containing vulnerability reports first.",
            )
            return

        if not os.path.isfile(self._zip_path):
            messagebox.showerror(
                "File Not Found",
                f"The selected file no longer exists:\n{self._zip_path}",
            )
            return

        # Confirm output path parent directory is writable
        out_dir = os.path.dirname(self._out_path) or "."
        if not os.access(out_dir, os.W_OK):
            messagebox.showerror(
                "Output Path Error",
                f"Cannot write to output directory:\n{out_dir}",
            )
            return

        self._start_audit()

    def _open_pdf(self):
        """Opens the generated PDF in the system's default PDF viewer."""
        if os.path.isfile(self._out_path):
            os.startfile(self._out_path)
        else:
            messagebox.showwarning("File Not Found", "The report PDF was not found.")

    def _on_close(self):
        """Handles the window close event gracefully."""
        if self._audit_running:
            if not messagebox.askyesno(
                "Audit In Progress",
                "An audit is currently running.\nClose anyway?",
            ):
                return
        self.root.destroy()

    # -----------------------------------------------------------------------
    # Audit Pipeline — Background Thread
    # -----------------------------------------------------------------------

    def _start_audit(self):
        """Locks the UI and spawns the audit worker thread."""
        self._audit_running = True
        self._open_btn.config(state="disabled")
        self._gen_btn.set_disabled()
        self._gen_btn.config(text="  ⏳  Running Audit…")
        self._progress.start(12)
        self._reset_tracker()            # Reset all step indicators
        self._set_statusbar("Audit in progress — please wait…")
        self._status_logger.clear()
        self._status_logger.info("═" * 60)
        self._status_logger.info("  AUDIT PIPELINE STARTED")
        self._status_logger.info("═" * 60)

        thread = threading.Thread(
            target=self._audit_worker,
            daemon=True,
        )
        thread.start()

    def _audit_worker(self):
        """
        Runs the full audit pipeline in a background thread.

        All GUI updates are dispatched via root.after() to ensure
        they execute on the main Tkinter thread (thread-safety).
        """
        log = self._status_logger

        try:
            # ── STEP 1: Parsing ──────────────────────────────────────────
            self.root.after(0, self._set_step, 0, "active")
            self.root.after(0, self._spinner_var.set, "⏳  Parsing reports…")
            log.step("STEP 1/4 — Extracting and parsing vulnerability reports…")
            log.info(f"Source: {self._zip_path}")

            findings = doc_parser.get_high_critical_findings(self._zip_path)

            if not findings:
                self.root.after(0, self._set_step, 0, "done")
                self.root.after(0, self._handle_no_findings)
                return

            # Count by severity and push to badge panel
            n_critical = sum(
                1 for f in findings
                if str(f.get("severity", "")).strip().lower() == "critical"
            )
            n_high = len(findings) - n_critical
            self.root.after(0, self._update_findings_summary, n_critical, n_high)

            self.root.after(0, self._set_step, 0, "done")
            log.success(
                f"Found {len(findings)} High/Critical finding(s):  "
                f"{n_critical} Critical  |  {n_high} High"
            )
            for i, f in enumerate(findings, 1):
                sev = f.get('severity', '?').upper()
                log.info(f"  [{i}] [{sev}] {f.get('name', 'Unnamed')}")

            # ── STEP 2: Build Prompt + Run AI ────────────────────────────
            self.root.after(0, self._set_step, 1, "active")
            self.root.after(0, self._spinner_var.set, "⏳  Building prompt…")
            log.step("STEP 2/4 — Building enterprise audit prompt…")
            prompt = llm_engine.build_prompt(findings, organization_context="")
            log.info(f"Prompt constructed. Length: {len(prompt):,} characters.")

            self.root.after(0, self._spinner_var.set, "⏳  Running AI (this may take a while)…")
            log.step("STEP 3/4 — Querying local Ollama model (llama3)…")
            log.warning(
                "This may take several minutes depending on your hardware. "
                "The UI will remain responsive."
            )

            report_text = llm_engine.run_local_llm(prompt)
            self.root.after(0, self._set_step, 1, "done")
            log.success(
                f"LLM response received. Length: {len(report_text):,} characters."
            )

            # ── STEP 3: Generate PDF ─────────────────────────────────────
            self.root.after(0, self._set_step, 2, "active")
            self.root.after(0, self._spinner_var.set, "⏳  Generating PDF…")
            log.step("STEP 4/4 — Rendering PDF report…")
            log.info(f"Output: {self._out_path}")

            success = report_generator.generate_pdf(report_text, self._out_path)

            if not success:
                raise RuntimeError(
                    "PDF generation returned False. Check logs for ReportLab errors."
                )

            self.root.after(0, self._set_step, 2, "done")
            self.root.after(0, self._set_step, 3, "done")   # "Done" step
            self.root.after(0, self._spinner_var.set, "✔  Complete!")

            log.success(f"Report saved to: {self._out_path}")
            log.info("═" * 60)
            log.success("  AUDIT COMPLETE — All steps finished successfully.")
            log.info("═" * 60)

            self.root.after(0, self._handle_success)

        # ── Specific error handlers ──────────────────────────────────────

        except llm_engine.OllamaNotFoundError as exc:
            log.error(f"Ollama not found: {exc}")
            self.root.after(
                0, self._handle_error,
                "Ollama Not Installed",
                "The 'ollama' executable was not found on your system.\n\n"
                "Please install Ollama from:  https://ollama.com\n"
                "Then pull the model:  ollama pull llama3",
            )

        except llm_engine.OllamaModelError as exc:
            log.error(f"Model not available: {exc}")
            self.root.after(
                0, self._handle_error,
                "Model Not Found",
                f"The required model is not available locally.\n\n{exc}\n\n"
                "Run in a terminal:  ollama pull llama3",
            )

        except llm_engine.OllamaTimeoutError as exc:
            log.error(f"LLM timeout: {exc}")
            self.root.after(
                0, self._handle_error,
                "LLM Timeout",
                "The local model timed out.\n\n"
                "Try reducing the number of findings, or increase "
                "LLM_TIMEOUT_SECONDS in llm_engine.py.",
            )

        except llm_engine.OllamaRuntimeError as exc:
            log.error(f"Ollama runtime error: {exc}")
            self.root.after(
                0, self._handle_error,
                "Ollama Runtime Error",
                f"Ollama encountered an error:\n\n{exc}",
            )

        except FileNotFoundError as exc:
            log.error(f"File not found: {exc}")
            self.root.after(
                0, self._handle_error,
                "File Not Found",
                f"A required file was not found:\n\n{exc}",
            )

        except Exception as exc:
            log.error(f"Unexpected error: {type(exc).__name__}: {exc}")
            self.root.after(
                0, self._handle_error,
                "Unexpected Error",
                f"An unexpected error occurred:\n\n{type(exc).__name__}: {exc}\n\n"
                "Please check the audit log for details.",
            )

        finally:
            # Always restore the UI — runs on the background thread via after()
            self.root.after(0, self._restore_ui)

    # -----------------------------------------------------------------------
    # Pipeline Result Handlers (must be called from main thread)
    # -----------------------------------------------------------------------

    def _handle_success(self):
        """Called from main thread on successful audit completion."""
        self._set_statusbar("✔  Audit complete. Report saved.")
        self._open_btn.config(state="normal")
        messagebox.showinfo(
            "Audit Complete",
            f"✅  The security audit report has been generated successfully!\n\n"
            f"📄  Saved to:\n{self._out_path}\n\n"
            f"Click 'Open Report' in the log panel to view it.",
        )

    def _handle_no_findings(self):
        """Called from main thread when no High/Critical findings are found."""
        self._status_logger.warning(
            "No High or Critical findings were found in the provided reports."
        )
        self._set_statusbar("⚠  No High/Critical findings found.")
        messagebox.showwarning(
            "No Findings",
            "No High or Critical severity vulnerabilities were found in "
            "the provided ZIP archive.\n\n"
            "Ensure the archive contains valid XML or JSON report files "
            "with severity fields marked as 'High' or 'Critical'.",
        )

    def _handle_error(self, title: str, message: str):
        """Called from main thread on audit failure."""
        self._set_statusbar(f"✘  Error: {title}")
        messagebox.showerror(title, message)

    def _restore_ui(self):
        """Resets the UI to idle state — called after every audit (success or fail)."""
        self._audit_running = False
        self._progress.stop()
        self._gen_btn.set_normal()
        self._gen_btn.config(text="  ▶   Generate Report")

    # -----------------------------------------------------------------------
    # Findings Summary Helpers
    # -----------------------------------------------------------------------

    def _update_findings_summary(self, n_critical: int, n_high: int):
        """
        Updates the severity badge counters.  Must be called on the main thread.
        """
        self._count_critical = n_critical
        self._count_high     = n_high
        self._crit_count_var.set(str(n_critical))
        self._high_count_var.set(str(n_high))
        self._total_count_var.set(str(n_critical + n_high))
        ts = datetime.now().strftime("Last scan: %H:%M:%S")
        self._scan_time_var.set(ts)

    # -----------------------------------------------------------------------
    # Pipeline Tracker Helpers
    # -----------------------------------------------------------------------

    def _set_step(self, index: int, state: str):
        """
        Updates the visual state of a single pipeline step.

        Args:
            index (int) : 0-based step index (0=Parsing, 1=AI, 2=PDF, 3=Done).
            state (str) : "idle" | "active" | "done"
        """
        if index >= len(self._step_frames):
            return
        frm = self._step_frames[index]
        lbl = self._step_labels[index]

        if state == "active":
            frm.config(bg=self._STEP_ACTIVE)
            lbl.config(bg=self._STEP_ACTIVE, fg=C_TEXT_PRIMARY)
        elif state == "done":
            frm.config(bg=self._STEP_DONE)
            lbl.config(bg=self._STEP_DONE, fg="#0A1620")
        else:  # idle / reset
            frm.config(bg=self._STEP_IDLE)
            lbl.config(bg=self._STEP_IDLE, fg=C_TEXT_MUTED)

    def _reset_tracker(self):
        """Resets all pipeline step indicators to idle state."""
        for i in range(len(self._step_frames)):
            self._set_step(i, "idle")
        self._spinner_var.set("")

    # -----------------------------------------------------------------------
    # Helpers
    # -----------------------------------------------------------------------

    def _set_statusbar(self, text: str):
        self._statusbar_var.set(text)


# ===========================================================================
# Application Entry Point
# ===========================================================================

def main():
    """Configures logging and launches the Tkinter event loop."""
    utils.setup_logger("SecureAuditor")
    logging.basicConfig(
        level=logging.DEBUG,
        format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
        datefmt="%H:%M:%S",
    )

    root = tk.Tk()

    # Apply a dark theme to ttk widgets where possible
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass

    app = AuditorApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
