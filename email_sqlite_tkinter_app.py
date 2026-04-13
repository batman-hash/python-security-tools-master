#!/usr/bin/env python3
"""Tkinter app to load CSV emails, preview them, and store into SQLite on demand."""

import csv
import dns.resolver
import re
import sqlite3
import smtplib
import time
from datetime import datetime
from email.message import EmailMessage
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk

try:
    from google.auth.transport.requests import Request
    from google.oauth2.credentials import Credentials
    from google_auth_oauthlib.flow import InstalledAppFlow
    from googleapiclient.discovery import build
except Exception:
    Request = None
    Credentials = None
    InstalledAppFlow = None
    build = None


DEFAULT_DB = "emails.db"
DEFAULT_TABLE = "emails"


def quote_identifier(name: str) -> str:
    """Return a safely quoted SQLite identifier."""
    return '"' + name.replace('"', '""') + '"'


class EmailSQLiteApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Email CSV Loader + SQLite Store")

        self.csv_path = tk.StringVar()
        self.db_path = tk.StringVar(value=str(Path.cwd() / DEFAULT_DB))
        self.table_name = tk.StringVar(value=DEFAULT_TABLE)
        self.data_source = tk.StringVar(value="preview")
        self.filter_column = tk.StringVar(value="")
        self.filter_value = tk.StringVar(value="")
        self.limit_var = tk.IntVar(value=300)
        self.status_var = tk.StringVar(value="Ready")
        self.recipient_column = tk.StringVar(value="")
        self.sender_email = tk.StringVar(value="matteopennacchia43@gmail.com")
        self.smtp_host = tk.StringVar(value="smtp.gmail.com")
        self.smtp_port = tk.IntVar(value=587)
        self.smtp_user = tk.StringVar(value="matteopennacchia43@gmail.com")
        self.smtp_password = tk.StringVar(value="")
        self.smtp_ssl_mode = tk.StringVar(value="STARTTLS")
        self.sender_mode = tk.StringVar(value="fixed")
        self.sender_column = tk.StringVar(value="")
        self.template_name = tk.StringVar(value="default")
        self.email_subject = tk.StringVar(value="")
        self.email_provider = tk.StringVar(value="Custom")
        self.bulk_batch_size = tk.IntVar(value=100)
        self.bulk_retry_count = tk.IntVar(value=2)
        self.bulk_delay_ms = tk.IntVar(value=150)
        self.bulk_reconnect_every = tk.IntVar(value=150)
        self.gmail_api_email = tk.StringVar(value="Not connected")
        self.gmail_credentials_file = Path.cwd() / "credentials.json"
        self.gmail_token_file = Path.cwd() / "gmail_api_token.json"

        self.preview_headers: list[str] = []
        self.preview_rows: list[tuple[str, ...]] = []
        self.recipients: list[str] = []
        self.recipients_sender_map: dict[str, str] = {}

        self._build_ui()
        self._setup_context_menu()
        self._setup_scroll_bindings()
        self._set_root_geometry()
        self._init_email_tables()

    def _build_ui(self) -> None:
        top = ttk.Frame(self.root, padding=10)
        top.pack(fill=tk.X)

        loader = ttk.LabelFrame(top, text="1) CSV Loader (Preview Only)", padding=10)
        loader.grid(row=0, column=0, sticky="nsew", padx=(0, 8))

        db_store = ttk.LabelFrame(top, text="2) SQLite Storage (Store When Ready)", padding=10)
        db_store.grid(row=0, column=1, sticky="nsew")

        top.columnconfigure(0, weight=1)
        top.columnconfigure(1, weight=1)

        ttk.Label(loader, text="CSV File:").grid(row=0, column=0, sticky="w")
        ttk.Entry(loader, textvariable=self.csv_path).grid(row=0, column=1, sticky="ew", padx=5)
        ttk.Button(loader, text="Browse", command=self.browse_csv).grid(row=0, column=2, padx=5)
        ttk.Button(loader, text="Load CSV Preview", command=self.load_csv_preview).grid(row=1, column=2, padx=5, pady=(6, 0))
        loader.columnconfigure(1, weight=1)

        ttk.Label(db_store, text="SQLite DB:").grid(row=0, column=0, sticky="w")
        ttk.Entry(db_store, textvariable=self.db_path).grid(row=0, column=1, sticky="ew", padx=5)
        ttk.Button(db_store, text="Browse", command=self.browse_db).grid(row=0, column=2, padx=5)

        ttk.Label(db_store, text="Table:").grid(row=1, column=0, sticky="w")
        ttk.Entry(db_store, textvariable=self.table_name, width=25).grid(row=1, column=1, sticky="w", padx=5)
        ttk.Button(db_store, text="Store Preview -> SQLite", command=self.store_preview_to_sqlite).grid(
            row=1, column=2, padx=5
        )
        ttk.Button(db_store, text="Load From DB", command=self.load_rows_from_db).grid(row=2, column=2, padx=5, pady=(6, 0))
        db_store.columnconfigure(1, weight=1)

        body = ttk.Panedwindow(self.root, orient=tk.HORIZONTAL)
        body.pack(fill=tk.BOTH, expand=True)

        data_side = ttk.Frame(body)
        email_side = ttk.Frame(body)
        body.add(data_side, weight=3)
        body.add(email_side, weight=2)

        controls = ttk.Frame(data_side, padding=(10, 0, 10, 10))
        controls.pack(fill=tk.X)

        ttk.Label(controls, text="Source:").grid(row=0, column=0, sticky="w")
        self.source_combo = ttk.Combobox(
            controls,
            textvariable=self.data_source,
            state="readonly",
            width=12,
            values=["preview", "database"],
        )
        self.source_combo.grid(row=0, column=1, padx=5, sticky="w")
        self.source_combo.bind("<<ComboboxSelected>>", lambda _e: self.load_rows())

        ttk.Label(controls, text="Filter Column:").grid(row=0, column=2, sticky="w")
        self.filter_column_combo = ttk.Combobox(
            controls,
            textvariable=self.filter_column,
            state="readonly",
            width=25,
            values=[],
        )
        self.filter_column_combo.grid(row=0, column=3, padx=5, sticky="w")

        ttk.Label(controls, text="Contains:").grid(row=0, column=4, sticky="w")
        ttk.Entry(controls, textvariable=self.filter_value, width=30).grid(row=0, column=5, padx=5, sticky="w")

        ttk.Label(controls, text="Limit:").grid(row=0, column=6, sticky="w")
        ttk.Entry(controls, textvariable=self.limit_var, width=8).grid(row=0, column=7, padx=5, sticky="w")

        ttk.Button(controls, text="Load Rows", command=self.load_rows).grid(row=0, column=8, padx=5)
        ttk.Button(controls, text="Clear Filter", command=self.clear_filter).grid(row=0, column=9)
        ttk.Button(controls, text="View Emails Only", command=self.view_emails_only).grid(row=0, column=10, padx=5)

        table_frame = ttk.Frame(data_side, padding=10)
        table_frame.pack(fill=tk.BOTH, expand=True)

        self.tree = ttk.Treeview(table_frame, show="headings", selectmode="extended")
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        # Ctrl+A to select all rows in the table
        self.tree.bind("<Control-a>", lambda _e: self.select_all_rows())
        self.tree.bind("<Control-A>", lambda _e: self.select_all_rows())

        yscroll = ttk.Scrollbar(table_frame, orient=tk.VERTICAL, command=self.tree.yview)
        yscroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.tree.configure(yscrollcommand=yscroll.set)

        xscroll = ttk.Scrollbar(data_side, orient=tk.HORIZONTAL, command=self.tree.xview)
        xscroll.pack(fill=tk.X)
        self.tree.configure(xscrollcommand=xscroll.set)

        pick_row = ttk.Frame(data_side, padding=(10, 0, 10, 6))
        pick_row.pack(fill=tk.X)
        ttk.Button(pick_row, text="Select All",
                   command=self.select_all_rows).pack(side=tk.LEFT, padx=(0, 4))
        ttk.Button(pick_row, text="Deselect All",
                   command=self.deselect_all_rows).pack(side=tk.LEFT, padx=(0, 10))
        ttk.Separator(pick_row, orient=tk.VERTICAL).pack(side=tk.LEFT, fill=tk.Y, padx=(0, 10))

        ttk.Label(pick_row, text="Column:").pack(side=tk.LEFT)
        self.add_col_combo = ttk.Combobox(pick_row, state="readonly", width=20, values=[])
        self.add_col_combo.pack(side=tk.LEFT, padx=(4, 4))
        ttk.Button(pick_row, text="Add All Column → Recipients",
                   command=self._add_all_column_to_recipients).pack(side=tk.LEFT, padx=(0, 4))
        ttk.Button(pick_row, text="Add All Columns → Recipients",
                   command=self._add_all_columns_to_recipients).pack(side=tk.LEFT, padx=(0, 6))

        ttk.Separator(pick_row, orient=tk.VERTICAL).pack(side=tk.LEFT, fill=tk.Y, padx=(0, 10))
        ttk.Button(pick_row, text="Add Selected Rows → Recipients",
                   command=self.add_rows_to_recipients).pack(side=tk.LEFT)

        # -- scrollable right panel ------------------------------------------
        self._email_canvas = tk.Canvas(email_side, highlightthickness=0)
        self._email_vsb = ttk.Scrollbar(email_side, orient=tk.VERTICAL,
                                         command=self._email_canvas.yview)
        self._email_canvas.configure(yscrollcommand=self._email_vsb.set)
        self._email_vsb.pack(side=tk.RIGHT, fill=tk.Y)
        self._email_canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        composer = ttk.LabelFrame(self._email_canvas,
                                  text="Email Template + Sender", padding=10)
        self._email_canvas_win = self._email_canvas.create_window(
            (0, 0), window=composer, anchor="nw")

        def _on_composer_configure(_e):
            self._email_canvas.configure(scrollregion=self._email_canvas.bbox("all"))

        def _on_canvas_configure(e):
            self._email_canvas.itemconfig(self._email_canvas_win, width=e.width)

        composer.bind("<Configure>", _on_composer_configure)
        self._email_canvas.bind("<Configure>", _on_canvas_configure)

        # mousewheel scrolling on the right panel
        def _on_mousewheel(e):
            self._email_canvas.yview_scroll(int(-1 * (e.delta or e.num == 4 and -1 or 1) * 3), "units")

        def _bind_mousewheel(_e):
            self._email_canvas.bind_all("<Button-4>",
                                        lambda e: self._email_canvas.yview_scroll(-3, "units"))
            self._email_canvas.bind_all("<Button-5>",
                                        lambda e: self._email_canvas.yview_scroll(3, "units"))

        def _unbind_mousewheel(_e):
            self._email_canvas.unbind_all("<Button-4>")
            self._email_canvas.unbind_all("<Button-5>")

        self._email_canvas.bind("<Enter>", _bind_mousewheel)
        self._email_canvas.bind("<Leave>", _unbind_mousewheel)

        ttk.Label(composer, text="Template Name:").grid(row=0, column=0, sticky="w")
        ttk.Entry(composer, textvariable=self.template_name, width=22).grid(row=0, column=1, sticky="ew", padx=5)
        ttk.Button(composer, text="Save Template", command=self.save_template).grid(row=0, column=2, padx=2)
        ttk.Button(composer, text="Load Template", command=self.load_template).grid(row=0, column=3, padx=2)

        default_tpl_row = ttk.Frame(composer)
        default_tpl_row.grid(row=0, column=4, sticky="w", padx=(6, 0))
        ttk.Button(default_tpl_row, text="Load Default Template",
                   command=self._load_default_template).pack(side=tk.LEFT)

        ttk.Label(composer, text="From:").grid(row=1, column=0, sticky="nw", pady=(6, 0))
        sender_frame = ttk.Frame(composer)
        sender_frame.grid(row=1, column=1, columnspan=3, sticky="ew", padx=5, pady=(6, 0))
        ttk.Radiobutton(sender_frame, text="Fixed:", variable=self.sender_mode, value="fixed").pack(side=tk.LEFT)
        ttk.Entry(sender_frame, textvariable=self.sender_email, width=28).pack(side=tk.LEFT, padx=(2, 10))
        ttk.Radiobutton(sender_frame, text="From column:", variable=self.sender_mode, value="column").pack(side=tk.LEFT)
        self.sender_col_combo = ttk.Combobox(
            sender_frame, textvariable=self.sender_column, state="readonly", width=16, values=[]
        )
        self.sender_col_combo.pack(side=tk.LEFT, padx=2)

        ttk.Label(composer, text="Subject:").grid(row=2, column=0, sticky="w", pady=(6, 0))
        ttk.Entry(composer, textvariable=self.email_subject).grid(row=2, column=1, columnspan=3, sticky="ew", padx=5, pady=(6, 0))

        ttk.Label(composer, text="Body Template ({subject}, {from}, {to}, {date}):").grid(
            row=3, column=0, columnspan=4, sticky="w", pady=(8, 2)
        )
        self.body_text = tk.Text(composer, height=10, wrap="word")
        self.body_text.grid(row=4, column=0, columnspan=4, sticky="nsew")

        recip = ttk.LabelFrame(composer, text="Receivers", padding=8)
        recip.grid(row=5, column=0, columnspan=4, sticky="nsew", pady=(8, 0))

        ttk.Label(recip, text="Recipient Column:").grid(row=0, column=0, sticky="w")
        self.recipient_col_combo = ttk.Combobox(
            recip,
            textvariable=self.recipient_column,
            state="readonly",
            width=18,
            values=[],
        )
        self.recipient_col_combo.grid(row=0, column=1, sticky="w", padx=5)
        ttk.Button(recip, text="Load From Current Rows", command=self.load_recipients).grid(row=0, column=2, padx=4)

        # -- column select & load row ----------------------------------------
        col_pick_row = ttk.Frame(recip)
        col_pick_row.grid(row=1, column=0, columnspan=3, sticky="ew", pady=(4, 0))

        ttk.Label(col_pick_row, text="Pick Column:").pack(side=tk.LEFT)
        self.recv_pick_col_combo = ttk.Combobox(
            col_pick_row, state="readonly", width=20, values=[]
        )
        self.recv_pick_col_combo.pack(side=tk.LEFT, padx=4)

        ttk.Button(col_pick_row, text="Load Column",
                   command=self._load_picked_column).pack(side=tk.LEFT, padx=2)
        ttk.Button(col_pick_row, text="Remove Selected",
                   command=self._remove_selected_recipients).pack(side=tk.RIGHT, padx=2)
        ttk.Separator(col_pick_row, orient=tk.VERTICAL).pack(side=tk.RIGHT, fill=tk.Y, padx=4)
        ttk.Button(col_pick_row, text="Deduplicate",
                   command=self._deduplicate_recipients).pack(side=tk.RIGHT, padx=2)

        self.recipients_list = tk.Listbox(recip, selectmode=tk.EXTENDED, height=8)
        self.recipients_list.grid(row=2, column=0, columnspan=3, sticky="nsew", pady=5)
        recipients_scroll = ttk.Scrollbar(recip, orient=tk.VERTICAL, command=self.recipients_list.yview)
        recipients_scroll.grid(row=2, column=3, sticky="ns", pady=5)
        self.recipients_list.configure(yscrollcommand=recipients_scroll.set)

        manual_row = ttk.Frame(recip)
        manual_row.grid(row=3, column=0, columnspan=4, sticky="ew")
        self.manual_recipient = tk.StringVar(value="")
        ttk.Entry(manual_row, textvariable=self.manual_recipient).pack(side=tk.LEFT, fill=tk.X, expand=True)
        ttk.Button(manual_row, text="Add", command=self.add_manual_recipient).pack(side=tk.LEFT, padx=4)
        ttk.Button(manual_row, text="Clear", command=self.clear_recipients).pack(side=tk.LEFT)

        smtp = ttk.LabelFrame(composer, text="SMTP", padding=8)
        smtp.grid(row=6, column=0, columnspan=4, sticky="ew", pady=(8, 0))

        ttk.Label(smtp, text="Provider").grid(row=0, column=0, sticky="w")
        self.provider_combo = ttk.Combobox(
            smtp, textvariable=self.email_provider, state="readonly", width=16,
            values=["Custom", "Gmail", "Outlook / Hotmail", "Yahoo",
                    "iCloud", "Zoho", "AOL", "GMX", "Mail.ru",
                    "ProtonMail Bridge"],
        )
        self.provider_combo.grid(row=0, column=1, padx=4, sticky="w")
        self.provider_combo.bind("<<ComboboxSelected>>", self._on_provider_change)

        ttk.Label(smtp, text="Host").grid(row=1, column=0, sticky="w", pady=(4, 0))
        ttk.Entry(smtp, textvariable=self.smtp_host, width=18).grid(row=1, column=1, padx=4, sticky="w", pady=(4, 0))
        ttk.Label(smtp, text="Port").grid(row=1, column=2, sticky="w", pady=(4, 0))
        ttk.Entry(smtp, textvariable=self.smtp_port, width=8).grid(row=1, column=3, padx=4, sticky="w", pady=(4, 0))
        ttk.Label(smtp, text="User").grid(row=2, column=0, sticky="w", pady=(4, 0))
        ttk.Entry(smtp, textvariable=self.smtp_user).grid(row=2, column=1, columnspan=3, sticky="ew", pady=(4, 0))
        ttk.Label(smtp, text="Password").grid(row=3, column=0, sticky="w", pady=(4, 0))
        ttk.Entry(smtp, textvariable=self.smtp_password, show="*").grid(row=3, column=1, columnspan=3, sticky="ew", pady=(4, 0))
        ttk.Label(smtp, text="Mode").grid(row=4, column=0, sticky="w", pady=(4, 0))
        self.ssl_mode_combo = ttk.Combobox(
            smtp, textvariable=self.smtp_ssl_mode, state="readonly", width=12,
            values=["STARTTLS", "SSL/TLS"],
        )
        self.ssl_mode_combo.grid(row=4, column=1, padx=4, sticky="w", pady=(4, 0))
        self.ssl_mode_combo.bind("<<ComboboxSelected>>", self._on_ssl_mode_change)
        ttk.Button(smtp, text="Test Connection", command=self.test_smtp_connection).grid(
            row=4, column=2, columnspan=2, padx=4, pady=(4, 0), sticky="w"
        )
        ttk.Button(smtp, text="Connect Gmail API", command=self.connect_gmail_api).grid(
            row=5, column=0, columnspan=2, padx=4, pady=(6, 0), sticky="w"
        )
        ttk.Label(smtp, text="API Account").grid(row=5, column=2, sticky="w", pady=(6, 0))
        ttk.Label(smtp, textvariable=self.gmail_api_email).grid(
            row=5, column=3, sticky="w", padx=4, pady=(6, 0)
        )
        ttk.Label(smtp, text="Bulk").grid(row=6, column=0, sticky="w", pady=(6, 0))
        bulk_cfg = ttk.Frame(smtp)
        bulk_cfg.grid(row=6, column=1, columnspan=3, sticky="ew", pady=(6, 0))
        ttk.Label(bulk_cfg, text="Batch").pack(side=tk.LEFT)
        ttk.Entry(bulk_cfg, textvariable=self.bulk_batch_size, width=6).pack(side=tk.LEFT, padx=(3, 10))
        ttk.Label(bulk_cfg, text="Retries").pack(side=tk.LEFT)
        ttk.Entry(bulk_cfg, textvariable=self.bulk_retry_count, width=5).pack(side=tk.LEFT, padx=(3, 10))
        ttk.Label(bulk_cfg, text="Delay ms").pack(side=tk.LEFT)
        ttk.Entry(bulk_cfg, textvariable=self.bulk_delay_ms, width=7).pack(side=tk.LEFT, padx=(3, 10))
        ttk.Label(bulk_cfg, text="Reconnect every").pack(side=tk.LEFT)
        ttk.Entry(bulk_cfg, textvariable=self.bulk_reconnect_every, width=7).pack(side=tk.LEFT, padx=(3, 0))

        action_row = ttk.Frame(composer)
        action_row.grid(row=7, column=0, columnspan=4, sticky="ew", pady=(8, 0))
        ttk.Label(action_row, text="IMPORTANT: Fill all fields before submit.").pack(side=tk.LEFT, padx=(0, 10))
        ttk.Button(action_row, text="Test Send (1)", command=self.send_test_email).pack(side=tk.LEFT)
        ttk.Button(action_row, text="Send Selected", command=self.send_selected_emails).pack(side=tk.LEFT)
        ttk.Button(action_row, text="Validate Emails", command=self.validate_all_recipients).pack(side=tk.LEFT, padx=5)
        ttk.Button(action_row, text="Check & Send All", command=self.check_and_send).pack(side=tk.LEFT, padx=5)
        ttk.Button(action_row, text="Refresh Sent Log", command=self.load_sent_log).pack(side=tk.LEFT, padx=5)

        ttk.Label(composer, text="Sent Emails Log").grid(row=8, column=0, columnspan=4, sticky="w", pady=(8, 2))
        sent_frame = ttk.Frame(composer)
        sent_frame.grid(row=9, column=0, columnspan=4, sticky="nsew")
        self.sent_tree = ttk.Treeview(sent_frame, show="headings", height=7)
        self.sent_tree.grid(row=0, column=0, sticky="nsew")
        sent_scroll = ttk.Scrollbar(sent_frame, orient=tk.VERTICAL, command=self.sent_tree.yview)
        sent_scroll.grid(row=0, column=1, sticky="ns")
        self.sent_tree.configure(yscrollcommand=sent_scroll.set)
        self.sent_tree["columns"] = ["sent_at", "receiver", "subject"]
        self.sent_tree.heading("sent_at", text="Sent At")
        self.sent_tree.heading("receiver", text="Receiver")
        self.sent_tree.heading("subject", text="Subject")
        self.sent_tree.column("sent_at", width=150, anchor="w")
        self.sent_tree.column("receiver", width=180, anchor="w")
        self.sent_tree.column("subject", width=220, anchor="w")
        sent_frame.columnconfigure(0, weight=1)
        sent_frame.rowconfigure(0, weight=1)

        composer.columnconfigure(1, weight=1)
        composer.rowconfigure(4, weight=1)
        composer.rowconfigure(5, weight=1)
        composer.rowconfigure(9, weight=1)
        recip.columnconfigure(0, weight=1)
        recip.columnconfigure(3, weight=0)
        recip.rowconfigure(2, weight=1)
        smtp.columnconfigure(1, weight=1)
        smtp.columnconfigure(3, weight=1)

        status = ttk.Label(self.root, textvariable=self.status_var, padding=10, relief=tk.SUNKEN, anchor="w")
        status.pack(fill=tk.X)

    def _center_window(self, window: tk.Misc, width: int, height: int) -> None:
        """Center a window on screen and clamp dimensions to screen size."""
        screen_w = window.winfo_screenwidth()
        screen_h = window.winfo_screenheight()
        width = min(width, screen_w)
        height = min(height, screen_h)
        x = max((screen_w - width) // 2, 0)
        y = max((screen_h - height) // 2, 0)
        window.geometry(f"{width}x{height}+{x}+{y}")

    def _set_root_geometry(self) -> None:
        """Resize and center the app window according to current screen."""
        screen_w = self.root.winfo_screenwidth()
        screen_h = self.root.winfo_screenheight()
        width = max(1000, min(1500, int(screen_w * 0.92)))
        height = max(680, min(980, int(screen_h * 0.9)))
        width = min(width, screen_w)
        height = min(height, screen_h)
        self._center_window(self.root, width, height)
        self.root.minsize(min(width, 1000), min(height, 680))

    def _setup_scroll_bindings(self) -> None:
        """Enable mouse wheel and keyboard scrolling for list/text/table widgets."""
        self.root.bind_all("<MouseWheel>", self._on_mousewheel, add="+")
        self.root.bind_all("<Shift-MouseWheel>", self._on_shift_mousewheel, add="+")
        self.root.bind_all("<Button-4>", self._on_mousewheel, add="+")
        self.root.bind_all("<Button-5>", self._on_mousewheel, add="+")
        self.root.bind_all("<Shift-Button-4>", self._on_shift_mousewheel, add="+")
        self.root.bind_all("<Shift-Button-5>", self._on_shift_mousewheel, add="+")
        self.root.bind_all("<Prior>", self._on_page_up_down, add="+")
        self.root.bind_all("<Next>", self._on_page_up_down, add="+")

    def _scroll_target_widget(self, event: "tk.Event | None" = None) -> tk.Misc | None:
        widget = None
        if event is not None and hasattr(event, "x_root") and hasattr(event, "y_root"):
            widget = self.root.winfo_containing(event.x_root, event.y_root)
        if widget is None:
            widget = self.root.focus_get()
        while widget is not None:
            if hasattr(widget, "yview_scroll") or hasattr(widget, "xview_scroll"):
                return widget
            widget = widget.master
        return None

    @staticmethod
    def _wheel_steps(event: "tk.Event") -> int:
        delta = getattr(event, "delta", 0)
        if delta:
            return -1 if delta > 0 else 1
        num = getattr(event, "num", 0)
        if num == 4:
            return -1
        if num == 5:
            return 1
        return 0

    def _on_mousewheel(self, event: "tk.Event") -> str | None:
        widget = self._scroll_target_widget(event)
        steps = self._wheel_steps(event)
        if not widget or not steps or not hasattr(widget, "yview_scroll"):
            return None
        try:
            widget.yview_scroll(steps, "units")
            return "break"
        except Exception:
            return None

    def _on_shift_mousewheel(self, event: "tk.Event") -> str | None:
        widget = self._scroll_target_widget(event)
        steps = self._wheel_steps(event)
        if not widget or not steps or not hasattr(widget, "xview_scroll"):
            return None
        try:
            widget.xview_scroll(steps, "units")
            return "break"
        except Exception:
            return None

    def _on_page_up_down(self, event: "tk.Event") -> str | None:
        widget = self._scroll_target_widget()
        if not widget or not hasattr(widget, "yview_scroll"):
            return None
        direction = -1 if getattr(event, "keysym", "") == "Prior" else 1
        try:
            widget.yview_scroll(direction, "pages")
            return "break"
        except Exception:
            return None

    def _popup(self, popup_fn, *args, **kwargs):
        """Safe popup wrapper that avoids TclError when app is closing/destroyed."""
        try:
            if "parent" not in kwargs and self.root.winfo_exists():
                kwargs["parent"] = self.root
            return popup_fn(*args, **kwargs)
        except tk.TclError:
            # When the app is closing, Tk grab operations can fail.
            if popup_fn is messagebox.askyesno:
                return False
            return None

    def _popup_info(self, *args, **kwargs):
        return self._popup(messagebox.showinfo, *args, **kwargs)

    def _popup_error(self, *args, **kwargs):
        return self._popup(messagebox.showerror, *args, **kwargs)

    def _popup_warning(self, *args, **kwargs):
        return self._popup(messagebox.showwarning, *args, **kwargs)

    def _popup_askyesno(self, *args, **kwargs) -> bool:
        return bool(self._popup(messagebox.askyesno, *args, **kwargs))

    def _dialog_openfilename(self, **kwargs) -> str:
        try:
            if "parent" not in kwargs and self.root.winfo_exists():
                kwargs["parent"] = self.root
            return filedialog.askopenfilename(**kwargs) or ""
        except tk.TclError:
            return ""

    def _dialog_saveasfilename(self, **kwargs) -> str:
        try:
            if "parent" not in kwargs and self.root.winfo_exists():
                kwargs["parent"] = self.root
            return filedialog.asksaveasfilename(**kwargs) or ""
        except tk.TclError:
            return ""

    def _dialog_askstring(self, title: str, prompt: str, **kwargs) -> str | None:
        try:
            if "parent" not in kwargs and self.root.winfo_exists():
                kwargs["parent"] = self.root
            return simpledialog.askstring(title, prompt, **kwargs)
        except tk.TclError:
            return None

    def _setup_context_menu(self) -> None:
        """Bind a right-click Cut / Copy / Paste / Select All popup to every
        Entry, Text, Listbox, and Treeview widget in the application."""
        self._ctx_menu = tk.Menu(self.root, tearoff=0)

        def _show_menu(event: "tk.Event") -> None:
            widget = event.widget
            menu = self._ctx_menu
            menu.delete(0, tk.END)

            is_text = isinstance(widget, tk.Text)
            is_entry = isinstance(widget, (tk.Entry, ttk.Entry))
            is_listbox = isinstance(widget, tk.Listbox)
            is_tree = isinstance(widget, ttk.Treeview)

            if is_text or is_entry:
                menu.add_command(label="Cut", accelerator="Ctrl+X",
                                 command=lambda: widget.event_generate("<<Cut>>"))
                menu.add_command(label="Copy", accelerator="Ctrl+C",
                                 command=lambda: widget.event_generate("<<Copy>>"))
                menu.add_command(label="Paste", accelerator="Ctrl+V",
                                 command=lambda: widget.event_generate("<<Paste>>"))
                menu.add_separator()
                if is_text:
                    menu.add_command(label="Select All", accelerator="Ctrl+A",
                                     command=lambda: (widget.tag_add("sel", "1.0", "end"),
                                                      widget.mark_set("insert", "end")))
                else:
                    menu.add_command(label="Select All", accelerator="Ctrl+A",
                                     command=lambda: (widget.select_range(0, tk.END),
                                                      widget.icursor(tk.END)))
            elif is_listbox:
                menu.add_command(label="Copy Selected",
                                 command=lambda: self._copy_listbox(widget))
            elif is_tree:
                menu.add_command(label="Copy Row",
                                 command=lambda: self._copy_tree_row(widget))
                menu.add_command(label="Copy Cell",
                                 command=lambda: self._copy_tree_cell(widget, event))
            else:
                return

            try:
                menu.tk_popup(event.x_root, event.y_root)
            except tk.TclError:
                return
            finally:
                try:
                    menu.grab_release()
                except tk.TclError:
                    pass

        # Recursively bind to all matching widgets
        def _bind_all(parent: tk.Misc) -> None:
            for child in parent.winfo_children():
                if isinstance(child, (tk.Entry, ttk.Entry, tk.Text,
                                      tk.Listbox, ttk.Treeview)):
                    child.bind("<Button-3>", _show_menu)
                _bind_all(child)

        _bind_all(self.root)

    def _copy_listbox(self, lb: tk.Listbox) -> None:
        sel = lb.curselection()
        if sel:
            text = "\n".join(lb.get(i) for i in sel)
            self.root.clipboard_clear()
            self.root.clipboard_append(text)

    def _copy_tree_row(self, tree: ttk.Treeview) -> None:
        sel = tree.selection()
        if sel:
            lines = []
            for item_id in sel:
                vals = tree.item(item_id, "values")
                lines.append("\t".join(str(v) for v in vals))
            self.root.clipboard_clear()
            self.root.clipboard_append("\n".join(lines))

    def _copy_tree_cell(self, tree: ttk.Treeview, event: "tk.Event") -> None:
        row_id = tree.identify_row(event.y)
        col_id = tree.identify_column(event.x)
        if row_id and col_id:
            col_index = int(col_id.replace("#", "")) - 1
            vals = tree.item(row_id, "values")
            if 0 <= col_index < len(vals):
                self.root.clipboard_clear()
                self.root.clipboard_append(str(vals[col_index]))

    # -- select / deselect all rows -----------------------------------------
    def select_all_rows(self) -> None:
        """Select all rows in the data table."""
        children = self.tree.get_children()
        if children:
            self.tree.selection_set(children)
            self.status_var.set(f"Selected all {len(children)} rows")

    def deselect_all_rows(self) -> None:
        """Deselect all rows in the data table."""
        self.tree.selection_remove(*self.tree.get_children())
        self.status_var.set("Deselected all rows")

    def _add_all_column_to_recipients(self) -> None:
        """Add all values from the chosen column dropdown to the recipients list."""
        col = self.add_col_combo.get().strip()
        cols = list(self.tree["columns"])
        if not col or col not in cols:
            self._popup_error("Column Error",
                                 "Pick a column from the dropdown first.")
            return
        idx = cols.index(col)
        added = 0
        added_emails: list[str] = []
        for item_id in self.tree.get_children():
            vals = self.tree.item(item_id, "values")
            if idx < len(vals):
                email = self._extract_email(str(vals[idx]))
                if email and "@" in email and email not in self.recipients:
                    self.recipients.append(email)
                    added_emails.append(email)
                    added += 1
        self._refresh_recipients_listbox()
        self._save_loaded_recipients(added_emails, f"all_column:{col}")
        self.status_var.set(f"Added {added} emails from column '{col}'")

    def _add_all_columns_to_recipients(self) -> None:
        """Scan every column of every visible row for email addresses and add
        them all to the recipients list."""
        cols = list(self.tree["columns"])
        if not cols:
            self._popup_error("No Data", "Load data first.")
            return
        added = 0
        added_emails: list[str] = []
        for item_id in self.tree.get_children():
            vals = self.tree.item(item_id, "values")
            for v in vals:
                email = self._extract_email(str(v))
                if email and "@" in email and email not in self.recipients:
                    self.recipients.append(email)
                    added_emails.append(email)
                    added += 1
        self._refresh_recipients_listbox()
        self._save_loaded_recipients(added_emails, "all_columns")
        self.status_var.set(f"Added {added} emails from all {len(cols)} columns")

    # -- provider presets ----------------------------------------------------
    _GMAIL_API_SCOPES = [
        "https://www.googleapis.com/auth/gmail.readonly",
        "https://www.googleapis.com/auth/gmail.send",
    ]

    _PROVIDERS = {
        "Gmail":              ("smtp.gmail.com",        587, "STARTTLS"),
        "Outlook / Hotmail":  ("smtp-mail.outlook.com", 587, "STARTTLS"),
        "Yahoo":              ("smtp.mail.yahoo.com",   587, "STARTTLS"),
        "iCloud":             ("smtp.mail.me.com",      587, "STARTTLS"),
        "Zoho":               ("smtp.zoho.com",         587, "STARTTLS"),
        "AOL":                ("smtp.aol.com",          587, "STARTTLS"),
        "GMX":                ("mail.gmx.com",          587, "STARTTLS"),
        "Mail.ru":            ("smtp.mail.ru",          465, "SSL/TLS"),
        "ProtonMail Bridge":  ("127.0.0.1",            1025, "STARTTLS"),
    }

    def _on_provider_change(self, _event=None) -> None:
        provider = self.email_provider.get()
        preset = self._PROVIDERS.get(provider)
        if preset:
            host, port, mode = preset
            self.smtp_host.set(host)
            self.smtp_port.set(port)
            self.smtp_ssl_mode.set(mode)
            self.status_var.set(f"SMTP preset loaded: {provider}")

    def _run_gmail_oauth_browser_flow(self):
        """Run Gmail OAuth via local browser callback with resilient port fallback."""
        attempts = (8080, 0)
        errors: list[str] = []
        for port in attempts:
            try:
                flow = InstalledAppFlow.from_client_secrets_file(
                    str(self.gmail_credentials_file), self._GMAIL_API_SCOPES
                )
                return flow.run_local_server(
                    host="localhost",
                    port=port,
                    open_browser=True,
                    authorization_prompt_message="Open this URL in your browser:\n{url}",
                    success_message=(
                        "Gmail authentication completed. You can close this tab and return to the app."
                    ),
                )
            except Exception as exc:
                errors.append(f"port {port}: {exc}")
        raise RuntimeError(
            "OAuth browser callback failed.\n"
            + "\n".join(errors)
            + "\n\nEnsure your browser can open http://localhost and allow callback."
        )

    def _gmail_connect_help_message(self, detail: str) -> str:
        return (
            "Could not connect to Gmail API.\n\n"
            "Try these fixes:\n"
            "1. Enable Gmail API in Google Cloud Console.\n"
            "2. OAuth consent screen in Testing mode + add your Gmail as Test user.\n"
            "3. OAuth Client type must be Desktop app.\n"
            f"4. Delete token and retry:\n{self.gmail_token_file}\n"
            "5. Allow browser redirect to http://localhost.\n\n"
            f"Technical details:\n{detail}"
        )

    def connect_gmail_api(self) -> None:
        """Authorize Gmail API and show the connected account in the UI."""
        if not all([Request, Credentials, InstalledAppFlow, build]):
            self._popup_error(
                "Gmail API Unavailable",
                "Missing Gmail API libraries.\n\nInstall with:\n"
                ".venv/bin/pip install google-api-python-client google-auth-httplib2 google-auth-oauthlib",
            )
            return

        if not self.gmail_credentials_file.exists():
            self._popup_error(
                "Missing credentials.json",
                "Gmail API OAuth credentials were not found.\n\n"
                f"Expected file:\n{self.gmail_credentials_file}",
            )
            return

        self.status_var.set("Connecting to Gmail API...")
        self.root.update_idletasks()

        creds = None
        try:
            if self.gmail_token_file.exists():
                try:
                    creds = Credentials.from_authorized_user_file(
                        str(self.gmail_token_file), self._GMAIL_API_SCOPES
                    )
                except Exception:
                    self.gmail_token_file.unlink(missing_ok=True)
                    creds = None

            if creds and creds.expired and creds.refresh_token:
                try:
                    creds.refresh(Request())
                except Exception:
                    self.gmail_token_file.unlink(missing_ok=True)
                    creds = None

            if creds and not creds.has_scopes(self._GMAIL_API_SCOPES):
                creds = None

            if not creds or not creds.valid:
                creds = self._run_gmail_oauth_browser_flow()
                self.gmail_token_file.write_text(creds.to_json(), encoding="utf-8")

            service = build("gmail", "v1", credentials=creds)
            profile = service.users().getProfile(userId="me").execute()
            account = profile.get("emailAddress", "").strip()
            if not account:
                raise RuntimeError("Gmail profile did not return an account email.")

            self.gmail_api_email.set(account)
            self.email_provider.set("Gmail")
            self._on_provider_change()
            self.sender_email.set(account)
            self.smtp_user.set(account)
            self.status_var.set(f"Gmail API connected: {account}")
            self._popup_info(
                "Gmail API Connected",
                f"Connected as: {account}\n\nToken saved to:\n{self.gmail_token_file}",
            )
        except Exception as exc:
            self.status_var.set("Gmail API connection failed")
            self._popup_error(
                "Gmail API Connection Failed",
                self._gmail_connect_help_message(str(exc)),
            )

    # -- email validation ---------------------------------------------------

    _EMAIL_RE = re.compile(
        r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$"
    )

    @classmethod
    def _validate_email_format(cls, email: str) -> bool:
        """Check basic email format via regex."""
        return bool(cls._EMAIL_RE.match(email))

    @staticmethod
    def _validate_mx(domain: str) -> bool:
        """Check if the domain has at least one MX record."""
        try:
            answers = dns.resolver.resolve(domain, "MX")
            return len(answers) > 0
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN,
                dns.resolver.NoNameservers, dns.resolver.Timeout,
                Exception):
            return False

    def _validate_recipients(self, recipients: list[str]) -> tuple[
        list[str], list[str], list[str]
    ]:
        """Return (valid, bad_format, bad_mx) lists."""
        valid: list[str] = []
        bad_format: list[str] = []
        bad_mx: list[str] = []
        mx_cache: dict[str, bool] = {}

        for email in recipients:
            if not self._validate_email_format(email):
                bad_format.append(email)
                continue
            domain = email.rsplit("@", 1)[1].lower()
            if domain not in mx_cache:
                mx_cache[domain] = self._validate_mx(domain)
            if mx_cache[domain]:
                valid.append(email)
            else:
                bad_mx.append(email)

        return valid, bad_format, bad_mx

    def validate_all_recipients(self) -> None:
        """Validate all recipients: format + DNS MX check. Show results in a popup."""
        receivers = list(self.recipients)
        if not receivers:
            self._popup_info("No Recipients", "Load recipients first.")
            return

        self.status_var.set(f"Validating {len(receivers)} email(s)\u2026")
        self.root.update_idletasks()

        valid, bad_format, bad_mx = self._validate_recipients(receivers)
        self._mark_recipients_validation(valid, bad_format, bad_mx)

        lines = [f"\u2705 Valid: {len(valid)}"]
        if bad_format:
            lines.append(f"\u274c Bad format: {len(bad_format)}")
            for e in bad_format[:20]:
                lines.append(f"   {e}")
            if len(bad_format) > 20:
                lines.append(f"   \u2026 and {len(bad_format) - 20} more")
        if bad_mx:
            lines.append(f"\u26a0\ufe0f No MX record (domain invalid): {len(bad_mx)}")
            for e in bad_mx[:20]:
                lines.append(f"   {e}")
            if len(bad_mx) > 20:
                lines.append(f"   \u2026 and {len(bad_mx) - 20} more")

        total_bad = len(bad_format) + len(bad_mx)
        if total_bad > 0:
            remove = self._popup_askyesno(
                "Validation Results",
                "\n".join(lines)
                + f"\n\nRemove {total_bad} invalid email(s) from recipients?",
            )
            if remove:
                self.recipients = valid
                self._refresh_recipients_listbox()
                self.status_var.set(
                    f"Removed {total_bad} invalid, {len(valid)} valid and ready to send"
                )
            else:
                self.status_var.set(
                    f"Validation done: {len(valid)} valid, {total_bad} invalid (kept)"
                )
        else:
            self._popup_info("Validation Passed",
                                f"\u2705 All {len(valid)} emails are valid!")
            self.status_var.set(f"All {len(valid)} emails validated and ready to send")

    # -- default template ----------------------------------------------------

    _DEFAULT_SUBJECT = (
        "\U0001f917\U0001f381 Matteo ti offre un bonus BeMyEye 1 \u20ac"
    )
    _DEFAULT_BODY = (
        "\U0001f4b8\U0001f4b0\U0001f911 Ti offro un bonus BeMyEye 1 \u20ac "
        "per la tua prima missione in negozio!\n"
        "Un modo davvero semplice per fare soldi nel tuo tempo libero.\n\n"
        "Il mio codice: xqxv16e\n"
        "https://invitation.bemyeye.com/invitation/xqxv16e?lc=it_IT\n\n"
        "Buona giornata!\n"
        "{date}"
    )

    def _load_default_template(self) -> None:
        """Fill subject and body with the default BeMyEye template."""
        self.email_subject.set(self._DEFAULT_SUBJECT)
        self.body_text.delete("1.0", tk.END)
        self.body_text.insert("1.0", self._DEFAULT_BODY)
        self.status_var.set("Default template loaded")

    # -- check & send --------------------------------------------------------

    def check_and_send(self) -> None:
        """Validate connection, recipients, subject, body — then send all."""
        errors: list[str] = []

        # 1. Recipients
        receivers = self._selected_receivers()
        if not receivers:
            errors.append("No recipients loaded.")

        # 1b. Validate email format + MX
        if receivers:
            self.status_var.set("Validating recipient emails\u2026")
            self.root.update_idletasks()
            valid, bad_format, bad_mx = self._validate_recipients(receivers)
            self._mark_recipients_validation(valid, bad_format, bad_mx)
            if bad_format:
                errors.append(f"{len(bad_format)} email(s) have invalid format.")
            if bad_mx:
                errors.append(f"{len(bad_mx)} email(s) have no MX record (domain doesn't accept mail).")
            if bad_format or bad_mx:
                errors.append("Run 'Validate Emails' to review and remove them.")

        # 2. Sender
        sender = self.sender_email.get().strip()
        if not sender or "@" not in sender:
            errors.append("Sender email is missing or invalid.")

        # 3. Subject
        subject = self.email_subject.get().strip()
        if not subject:
            errors.append("Subject is empty.")

        # 4. Body
        body = self.body_text.get("1.0", tk.END).strip()
        if not body:
            errors.append("Body template is empty.")

        # 5. SMTP fields
        host = self.smtp_host.get().strip()
        user = self.smtp_user.get().strip()
        password = self.smtp_password.get()
        ssl_mode = self.smtp_ssl_mode.get()
        try:
            port = int(self.smtp_port.get())
        except Exception:
            errors.append("SMTP port is not a valid number.")
            port = 0

        if not host:
            errors.append("SMTP host is empty.")
        if not user:
            errors.append("SMTP user is empty.")
        if not password:
            errors.append("SMTP password is empty.")

        if errors:
            self._popup_error("Pre-Send Check Failed",
                                 "IMPORTANT: Fill all fields before submit.\n\n"
                                 "Fix these issues before sending:\n\n"
                                 + "\n".join(f"\u2022 {e}" for e in errors))
            return

        # 6. Test SMTP connection
        self.status_var.set("Testing SMTP connection\u2026")
        self.root.update_idletasks()
        try:
            conn = self._smtp_open(host, port, user, password, ssl_mode)
            conn.quit()
        except Exception as exc:
            self._popup_error("SMTP Connection Failed",
                                 f"Cannot connect to {host}:{port}\n\n{exc}")
            self.status_var.set("SMTP connection failed")
            return

        # 7. Confirm
        bulk_opts = self._bulk_send_options()
        ok = self._popup_askyesno(
            "Ready to Send",
            f"\u2705 All checks passed!\n\n"
            f"SMTP: {host}:{port} ({ssl_mode})  \u2714\n"
            f"From: {sender}\n"
            f"Subject: {subject}\n"
            f"Recipients: {len(receivers)}\n"
            f"Batch: {bulk_opts['batch_size']} | Retries: {bulk_opts['retries']} | "
            f"Delay: {bulk_opts['delay_ms']} ms | Reconnect every: {bulk_opts['reconnect_every']}\n\n"
            f"For 1000+ emails, keep delay >= 100 ms to reduce provider throttling.\n\n"
            f"Send {len(receivers)} email(s) now?",
        )
        if not ok:
            self.status_var.set("Send cancelled")
            return

        self._send_emails(receivers, mode="bulk")

    # -- add to recipients from table selection ------------------------------
    def add_column_to_recipients(self) -> None:
        """Add emails from the recipient-column of ALL visible rows to the
        recipients list."""
        col = self.recipient_column.get().strip()
        cols = list(self.tree["columns"])
        if not col or col not in cols:
            self._popup_error("Column Error",
                                 "Select a valid Recipient Column first.")
            return

        idx = cols.index(col)
        added = 0
        added_emails: list[str] = []
        for item_id in self.tree.get_children():
            vals = self.tree.item(item_id, "values")
            if idx < len(vals):
                email = self._extract_email(str(vals[idx]))
                if email and "@" in email and email not in self.recipients:
                    self.recipients.append(email)
                    added_emails.append(email)
                    added += 1

        self._refresh_recipients_listbox()
        self._save_loaded_recipients(added_emails, f"recipient_column:{col}")
        self.status_var.set(f"Added {added} emails from column '{col}'")

    def add_rows_to_recipients(self) -> None:
        """Scan every cell of the selected rows in the data table for email
        addresses and add them to the recipients list."""
        selected = self.tree.selection()
        if not selected:
            self._popup_info("No Selection",
                                "Select one or more rows in the data table first.")
            return

        added = 0
        added_emails: list[str] = []
        for item_id in selected:
            vals = self.tree.item(item_id, "values")
            for v in vals:
                email = self._extract_email(str(v))
                if email and "@" in email and email not in self.recipients:
                    self.recipients.append(email)
                    added_emails.append(email)
                    added += 1

        self._refresh_recipients_listbox()
        self._save_loaded_recipients(added_emails, "selected_rows")
        self.status_var.set(f"Added {added} emails from {len(selected)} selected row(s)")

    def browse_csv(self) -> None:
        chosen = self._dialog_openfilename(
            title="Select CSV file",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
        )
        if chosen:
            self.csv_path.set(chosen)

    def browse_db(self) -> None:
        chosen = self._dialog_saveasfilename(
            title="Select or create SQLite DB",
            defaultextension=".db",
            filetypes=[("SQLite DB", "*.db *.sqlite *.sqlite3"), ("All files", "*.*")],
        )
        if chosen:
            self.db_path.set(chosen)

    def _connect(self) -> sqlite3.Connection:
        db_file = self.db_path.get().strip()
        if not db_file:
            raise ValueError("Please choose a SQLite database file.")
        Path(db_file).parent.mkdir(parents=True, exist_ok=True)
        return sqlite3.connect(db_file)

    def _save_loaded_recipients(self, emails: list[str], source: str) -> None:
        """Persist loaded recipients as pending validation."""
        if not emails:
            return

        unique: list[str] = []
        seen: set[str] = set()
        for raw in emails:
            email = self._extract_email(str(raw)).strip()
            if not email or "@" not in email:
                continue
            key = email.lower()
            if key in seen:
                continue
            seen.add(key)
            unique.append(email)

        if not unique:
            return

        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self._connect() as conn:
            cur = conn.cursor()
            cur.executemany(
                """
                INSERT INTO recipient_queue (
                    email, source, loaded_at, validation_status,
                    is_ready_to_send, validated_at, send_status, last_sent_at, last_error
                )
                VALUES (?, ?, ?, 'pending', 0, NULL, 'not_sent', NULL, NULL)
                ON CONFLICT(email) DO UPDATE SET
                    source=excluded.source,
                    loaded_at=excluded.loaded_at,
                    validation_status='pending',
                    is_ready_to_send=0,
                    validated_at=NULL,
                    send_status='not_sent',
                    last_sent_at=NULL,
                    last_error=NULL
                """,
                [(email, source, ts) for email in unique],
            )
            conn.commit()

    def _ensure_recipients_in_queue(self, emails: list[str], source: str = "runtime") -> None:
        """Insert recipients in queue table if missing."""
        if not emails:
            return
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self._connect() as conn:
            cur = conn.cursor()
            cur.executemany(
                """
                INSERT OR IGNORE INTO recipient_queue (
                    email, source, loaded_at, validation_status,
                    is_ready_to_send, validated_at, send_status, last_sent_at, last_error
                )
                VALUES (?, ?, ?, 'pending', 0, NULL, 'not_sent', NULL, NULL)
                """,
                [(email, source, ts) for email in emails if email],
            )
            conn.commit()

    def _mark_recipients_validation(
        self, valid: list[str], bad_format: list[str], bad_mx: list[str]
    ) -> None:
        """Persist validation outcome and ready-to-send status."""
        all_emails = valid + bad_format + bad_mx
        if not all_emails:
            return

        self._ensure_recipients_in_queue(all_emails, source="validation")
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self._connect() as conn:
            cur = conn.cursor()
            if valid:
                cur.executemany(
                    """
                    UPDATE recipient_queue
                    SET validation_status='valid',
                        is_ready_to_send=1,
                        validated_at=?,
                        last_error=NULL
                    WHERE email=?
                    """,
                    [(ts, email) for email in valid],
                )
            if bad_format:
                cur.executemany(
                    """
                    UPDATE recipient_queue
                    SET validation_status='invalid_format',
                        is_ready_to_send=0,
                        validated_at=?,
                        last_error='Invalid email format'
                    WHERE email=?
                    """,
                    [(ts, email) for email in bad_format],
                )
            if bad_mx:
                cur.executemany(
                    """
                    UPDATE recipient_queue
                    SET validation_status='invalid_mx',
                        is_ready_to_send=0,
                        validated_at=?,
                        last_error='Domain has no MX record'
                    WHERE email=?
                    """,
                    [(ts, email) for email in bad_mx],
                )
            conn.commit()

    def _mark_recipients_send_result(
        self, sent_receivers: list[str], failed_rows: list[tuple[str, str]]
    ) -> None:
        """Persist send status for recipients."""
        all_emails = list(sent_receivers) + [email for email, _ in failed_rows]
        if not all_emails:
            return

        self._ensure_recipients_in_queue(all_emails, source="send")
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self._connect() as conn:
            cur = conn.cursor()
            if sent_receivers:
                cur.executemany(
                    """
                    UPDATE recipient_queue
                    SET send_status='sent',
                        last_sent_at=?,
                        last_error=NULL
                    WHERE email=?
                    """,
                    [(ts, email) for email in sent_receivers],
                )
            if failed_rows:
                cur.executemany(
                    """
                    UPDATE recipient_queue
                    SET send_status='failed',
                        last_sent_at=?,
                        last_error=?
                    WHERE email=?
                    """,
                    [(ts, err, email) for email, err in failed_rows],
                )
            conn.commit()

    def _init_email_tables(self) -> None:
        try:
            with self._connect() as conn:
                cur = conn.cursor()
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS email_templates (
                        template_name TEXT PRIMARY KEY,
                        sender_email TEXT,
                        subject TEXT,
                        body TEXT,
                        recipient_column TEXT,
                        updated_at TEXT
                    )
                    """
                )
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS sent_emails (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        sent_at TEXT,
                        receiver TEXT,
                        sender_email TEXT,
                        subject TEXT,
                        body TEXT
                    )
                    """
                )
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS recipient_queue (
                        email TEXT PRIMARY KEY COLLATE NOCASE,
                        source TEXT,
                        loaded_at TEXT,
                        validation_status TEXT,
                        is_ready_to_send INTEGER DEFAULT 0,
                        validated_at TEXT,
                        send_status TEXT DEFAULT 'not_sent',
                        last_sent_at TEXT,
                        last_error TEXT
                    )
                    """
                )
                conn.commit()
        except Exception as exc:
            self._popup_error("DB Error", f"Failed to initialize email tables: {exc}")

    def load_csv_preview(self) -> None:
        csv_file = self.csv_path.get().strip()

        if not csv_file:
            self._popup_error("Error", "Please choose a CSV file.")
            return

        path = Path(csv_file)
        if not path.exists() or not path.is_file():
            self._popup_error("Error", f"CSV file not found: {csv_file}")
            return

        try:
            with path.open("r", encoding="utf-8", newline="") as f:
                reader = csv.DictReader(f)
                headers = reader.fieldnames
                if not headers:
                    raise ValueError("CSV does not contain a header row.")
                rows = [tuple((row.get(col, "") or "") for col in headers) for row in reader]

            self.preview_headers = headers
            self.preview_rows = rows
            self.data_source.set("preview")
            self.status_var.set(f"Loaded CSV preview: {len(rows)} rows from {path.name}")
            self.refresh_filter_columns()
            self.load_rows()
            self._auto_prepare_recipients_after_csv_load()
        except Exception as exc:
            self._popup_error("CSV Load Error", str(exc))

    def _auto_prepare_recipients_after_csv_load(self) -> None:
        """Auto-load, validate, and persist recipient readiness after CSV load."""
        emails = self._extract_emails_from_rows(self.preview_rows)
        if not emails:
            self.status_var.set("CSV loaded, but no email addresses found for auto-prepare")
            return

        self.recipients_sender_map = {}
        self.recipients = emails
        self._refresh_recipients_listbox()
        self._save_loaded_recipients(emails, "auto_csv_load")

        self.status_var.set(f"Auto-loaded {len(emails)} recipient(s). Validating…")
        self.root.update_idletasks()
        valid, bad_format, bad_mx = self._validate_recipients(emails)
        self._mark_recipients_validation(valid, bad_format, bad_mx)

        # Keep the recipients panel focused on send-ready emails.
        self.recipients = valid
        self._refresh_recipients_listbox()

        invalid_count = len(bad_format) + len(bad_mx)
        self.status_var.set(
            f"Auto-ready: {len(valid)} valid recipient(s), {invalid_count} invalid filtered out"
        )

        if not valid:
            self._popup_warning(
                "Auto Prepare Complete",
                "No valid recipient emails found after validation.\n"
                "Load another CSV or review your data columns.",
            )
            return

        conn_label = (
            "Gmail API connected"
            if self.gmail_api_email.get().strip() and self.gmail_api_email.get().strip() != "Not connected"
            else "SMTP"
        )
        send_now = self._popup_askyesno(
            "Recipients Ready",
            f"CSV auto-processing complete.\n\n"
            f"Valid and ready to send: {len(valid)}\n"
            f"Invalid removed: {invalid_count}\n"
            f"Send mode: {conn_label}\n\n"
            f"Open send confirmation now?",
        )
        if send_now:
            self.check_and_send()

    def store_preview_to_sqlite(self) -> None:
        table = self.table_name.get().strip() or DEFAULT_TABLE

        if not self.preview_headers:
            self._popup_error("No preview data", "Load a CSV preview first.")
            return

        should_store = self._popup_askyesno(
            "Store to SQLite",
            f"Store {len(self.preview_rows)} rows into table '{table}'?\n"
            "If table exists, it will be replaced.",
        )
        if not should_store:
            return

        try:
            quoted_headers = ", ".join(
                f"{quote_identifier(col)} TEXT" for col in self.preview_headers
            )
            placeholders = ", ".join("?" for _ in self.preview_headers)
            quoted_cols = ", ".join(quote_identifier(col) for col in self.preview_headers)

            with self._connect() as conn:
                cur = conn.cursor()
                cur.execute(f"DROP TABLE IF EXISTS {quote_identifier(table)}")
                cur.execute(f"CREATE TABLE {quote_identifier(table)} ({quoted_headers})")
                if self.preview_rows:
                    cur.executemany(
                        f"INSERT INTO {quote_identifier(table)} ({quoted_cols}) VALUES ({placeholders})",
                        self.preview_rows,
                    )
                conn.commit()

            self.status_var.set(
                f"Stored {len(self.preview_rows)} rows into {self.db_path.get()} :: {table}"
            )
        except Exception as exc:
            self._popup_error("Store Error", str(exc))

    def load_rows_from_db(self) -> None:
        self.data_source.set("database")
        self.refresh_filter_columns()
        self.load_rows()

    def refresh_filter_columns(self) -> None:
        try:
            if self.data_source.get() == "preview":
                cols = list(self.preview_headers)
            else:
                table = self.table_name.get().strip() or DEFAULT_TABLE
                with self._connect() as conn:
                    cur = conn.cursor()
                    cur.execute(f"PRAGMA table_info({quote_identifier(table)})")
                    cols = [row[1] for row in cur.fetchall()]

            current = self.filter_column.get()
            self.filter_column_combo["values"] = [""] + cols
            if current in cols:
                self.filter_column.set(current)
            elif cols:
                self.filter_column.set(cols[0])
            else:
                self.filter_column.set("")

            current_recip = self.recipient_column.get()
            self.recipient_col_combo["values"] = [""] + cols
            if current_recip in cols:
                self.recipient_column.set(current_recip)
            elif "to" in cols:
                self.recipient_column.set("to")
            elif cols:
                self.recipient_column.set(cols[0])
            else:
                self.recipient_column.set("")

            current_sender_col = self.sender_column.get()
            self.sender_col_combo["values"] = [""] + cols
            if current_sender_col in cols:
                self.sender_column.set(current_sender_col)
            elif "from" in cols:
                self.sender_column.set("from")
            else:
                self.sender_column.set("")

            # pick-column combo in Receivers toolbar
            self.recv_pick_col_combo["values"] = cols
            cur_pick = self.recv_pick_col_combo.get()
            if cur_pick not in cols and cols:
                self.recv_pick_col_combo.current(0)

            # add-column combo in data table toolbar
            self.add_col_combo["values"] = cols
            cur_add = self.add_col_combo.get()
            if cur_add not in cols and cols:
                self.add_col_combo.current(0)
        except sqlite3.Error:
            self.filter_column_combo["values"] = []
            self.filter_column.set("")
            self.recipient_col_combo["values"] = []
            self.recipient_column.set("")
            self.sender_col_combo["values"] = []
            self.sender_column.set("")
            self.recv_pick_col_combo["values"] = []
            self.add_col_combo["values"] = []

    # -- receiver toolbar helpers -------------------------------------------
    def _load_picked_column(self) -> None:
        """Load emails from the column chosen in the Pick Column combo."""
        col = self.recv_pick_col_combo.get().strip()
        cols = list(self.tree["columns"])
        if not col or col not in cols:
            self._popup_error("Column Error",
                                 "Choose a column from the Pick Column dropdown.")
            return
        idx = cols.index(col)
        added = 0
        added_emails: list[str] = []
        for item_id in self.tree.get_children():
            vals = self.tree.item(item_id, "values")
            if idx < len(vals):
                email = self._extract_email(str(vals[idx]))
                if email and "@" in email and email not in self.recipients:
                    self.recipients.append(email)
                    added_emails.append(email)
                    added += 1
        self._refresh_recipients_listbox()
        self._save_loaded_recipients(added_emails, f"picked_column:{col}")
        self.status_var.set(f"Added {added} email(s) from column '{col}'")

    def _remove_selected_recipients(self) -> None:
        """Remove the selected entries from the recipients listbox."""
        selected = list(self.recipients_list.curselection())
        if not selected:
            self._popup_info("No Selection",
                                "Select one or more recipients to remove.")
            return
        for idx in reversed(selected):
            if 0 <= idx < len(self.recipients):
                self.recipients.pop(idx)
        self._refresh_recipients_listbox()
        self.status_var.set(f"Removed {len(selected)} recipient(s)")

    def _deduplicate_recipients(self) -> None:
        """Remove duplicate emails from the recipients list."""
        seen: set[str] = set()
        unique: list[str] = []
        for r in self.recipients:
            low = r.lower()
            if low not in seen:
                seen.add(low)
                unique.append(r)
        removed = len(self.recipients) - len(unique)
        self.recipients = unique
        self._refresh_recipients_listbox()
        self.status_var.set(f"Removed {removed} duplicate(s), {len(unique)} remain")

    def clear_filter(self) -> None:
        self.filter_value.set("")
        self.load_rows()

    def _show_rows(self, cols: list[str], data: list[tuple[str, ...]], source_name: str) -> None:
        self.tree.delete(*self.tree.get_children())
        self.tree["columns"] = cols

        for col in cols:
            self.tree.heading(col, text=col)
            self.tree.column(col, width=180, anchor="w")

        for row in data:
            self.tree.insert("", tk.END, values=row)

        self.status_var.set(f"Loaded {len(data)} rows from {source_name}")

    def _load_rows_from_preview(self, limit: int, filter_col: str, filter_val: str) -> None:
        if not self.preview_headers:
            self._popup_error("No preview data", "Load a CSV preview first.")
            return

        if filter_col and filter_col in self.preview_headers and filter_val:
            idx = self.preview_headers.index(filter_col)
            filtered = [
                row for row in self.preview_rows if filter_val.lower() in (row[idx] or "").lower()
            ]
        else:
            filtered = self.preview_rows

        self._show_rows(self.preview_headers, filtered[:limit], "CSV preview")

    def _load_rows_from_database(self, limit: int, filter_col: str, filter_val: str) -> None:
        table = self.table_name.get().strip() or DEFAULT_TABLE
        with self._connect() as conn:
            cur = conn.cursor()
            cur.execute(f"PRAGMA table_info({quote_identifier(table)})")
            cols = [row[1] for row in cur.fetchall()]
            if not cols:
                self._popup_error("Error", f"Table '{table}' not found or has no columns.")
                return

            sql = f"SELECT * FROM {quote_identifier(table)}"
            params = []
            if filter_col and filter_col in cols and filter_val:
                sql += f" WHERE {quote_identifier(filter_col)} LIKE ?"
                params.append(f"%{filter_val}%")
            sql += " LIMIT ?"
            params.append(limit)

            cur.execute(sql, params)
            data = cur.fetchall()

        self._show_rows(cols, data, f"SQLite table: {table}")

    def load_rows(self) -> None:
        filter_col = self.filter_column.get().strip()
        filter_val = self.filter_value.get().strip()

        try:
            limit = max(1, int(self.limit_var.get()))
        except Exception:
            self._popup_error("Invalid limit", "Limit must be a positive integer.")
            return

        try:
            if self.data_source.get() == "preview":
                self._load_rows_from_preview(limit, filter_col, filter_val)
            else:
                self._load_rows_from_database(limit, filter_col, filter_val)
            self.refresh_filter_columns()
        except Exception as exc:
            self._popup_error("Load Error", str(exc))

    def view_emails_only(self) -> None:
        """Open a popup showing only email addresses for easy copy/paste."""
        col = self.recipient_column.get().strip()
        cols = list(self.tree["columns"])
        if not col or col not in cols:
            self._popup_error("Column Error", "Select a valid recipient column first.")
            return

        idx = cols.index(col)
        emails: list[str] = []
        for item_id in self.tree.get_children():
            values = self.tree.item(item_id, "values")
            if idx < len(values):
                email = self._extract_email(str(values[idx]))
                if email and "@" in email and email not in emails:
                    emails.append(email)

        if not emails:
            self._popup_info("No Emails", "No emails found in the selected column.")
            return

        win = tk.Toplevel(self.root)
        win.title(f"Emails Only — {len(emails)} addresses")
        pop_w = max(480, min(900, int(self.root.winfo_screenwidth() * 0.55)))
        pop_h = max(380, min(760, int(self.root.winfo_screenheight() * 0.7)))
        self._center_window(win, pop_w, pop_h)

        toolbar = ttk.Frame(win, padding=5)
        toolbar.pack(fill=tk.X)
        ttk.Label(toolbar, text=f"{len(emails)} emails from '{col}'").pack(side=tk.LEFT)
        ttk.Button(toolbar, text="Select All", command=lambda: (txt.tag_add(tk.SEL, "1.0", tk.END), txt.focus_set())).pack(side=tk.RIGHT, padx=2)
        ttk.Button(toolbar, text="Copy All", command=lambda: (
            win.clipboard_clear(),
            win.clipboard_append(txt.get("1.0", tk.END).strip()),
            self.status_var.set(f"Copied {len(emails)} emails to clipboard"),
        )).pack(side=tk.RIGHT, padx=2)
        ttk.Button(toolbar, text="Load to Recipients", command=lambda: self._load_emails_to_recipients(emails, win)).pack(side=tk.RIGHT, padx=2)

        txt = tk.Text(win, wrap="word", font=("Consolas", 11))
        txt.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        txt.insert("1.0", "\n".join(emails))

        scroll = ttk.Scrollbar(txt, orient=tk.VERTICAL, command=txt.yview)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)
        txt.configure(yscrollcommand=scroll.set)

        self.status_var.set(f"Viewing {len(emails)} emails from '{col}'")

    def _load_emails_to_recipients(self, emails: list[str], win: tk.Toplevel) -> None:
        """Load the email list into the recipients panel."""
        self.recipients = list(emails)
        self._refresh_recipients_listbox()
        self._save_loaded_recipients(self.recipients, "emails_popup")
        self.status_var.set(
            f"Loaded {len(emails)} emails into recipients and saved as pending validation"
        )
        win.destroy()

    @staticmethod
    def _extract_email(value: str) -> str:
        text = (value or "").strip()
        if "<" in text and ">" in text:
            start = text.find("<") + 1
            end = text.find(">", start)
            text = text[start:end].strip()
        return text

    def _extract_emails_from_rows(self, rows: list[tuple[str, ...]]) -> list[str]:
        """Extract unique email addresses from all cells of all rows."""
        found: list[str] = []
        seen: set[str] = set()
        for row in rows:
            for cell in row:
                text = str(cell or "")
                # Find direct emails even when surrounded by extra text.
                for raw in re.findall(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", text):
                    email = self._extract_email(raw)
                    key = email.lower()
                    if key not in seen:
                        seen.add(key)
                        found.append(email)
        return found

    def load_recipients(self) -> None:
        col = self.recipient_column.get().strip()
        sender_col = self.sender_column.get().strip()
        cols = list(self.tree["columns"])
        if not col or col not in cols:
            self._popup_error("Column Error", "Select a valid recipient column.")
            return

        idx = cols.index(col)
        sender_idx = cols.index(sender_col) if sender_col and sender_col in cols else None
        found: list[str] = []
        self.recipients_sender_map = {}
        for item_id in self.tree.get_children():
            values = self.tree.item(item_id, "values")
            if idx < len(values):
                email = self._extract_email(str(values[idx]))
                if email and "@" in email and email not in found:
                    found.append(email)
                    if sender_idx is not None and sender_idx < len(values):
                        s_email = self._extract_email(str(values[sender_idx]))
                        if s_email and "@" in s_email:
                            self.recipients_sender_map[email] = s_email

        self.recipients = found
        self._refresh_recipients_listbox()
        self._save_loaded_recipients(found, f"load_recipients:{col}")
        mapped = len(self.recipients_sender_map)
        self.status_var.set(
            f"Loaded {len(found)} receivers from '{col}'"
            + (f", {mapped} with sender from '{sender_col}'" if mapped else "")
            + ", saved as pending validation"
        )

    def _refresh_recipients_listbox(self) -> None:
        self.recipients_list.delete(0, tk.END)
        for r in self.recipients:
            self.recipients_list.insert(tk.END, r)

    def add_manual_recipient(self) -> None:
        value = self._extract_email(self.manual_recipient.get())
        if not value or "@" not in value:
            self._popup_error("Invalid Email", "Enter a valid recipient email.")
            return
        if value not in self.recipients:
            self.recipients.append(value)
            self._refresh_recipients_listbox()
            self._save_loaded_recipients([value], "manual_add")
        self.manual_recipient.set("")

    def clear_recipients(self) -> None:
        self.recipients = []
        self._refresh_recipients_listbox()

    def save_template(self) -> None:
        name = self.template_name.get().strip()
        if not name:
            self._popup_error("Template Error", "Template name is required.")
            return

        body = self.body_text.get("1.0", tk.END).strip()
        try:
            with self._connect() as conn:
                cur = conn.cursor()
                cur.execute(
                    """
                    INSERT INTO email_templates (
                        template_name, sender_email, subject, body, recipient_column, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(template_name) DO UPDATE SET
                        sender_email=excluded.sender_email,
                        subject=excluded.subject,
                        body=excluded.body,
                        recipient_column=excluded.recipient_column,
                        updated_at=excluded.updated_at
                    """,
                    (
                        name,
                        self.sender_email.get().strip(),
                        self.email_subject.get().strip(),
                        body,
                        self.recipient_column.get().strip(),
                        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    ),
                )
                conn.commit()
            self.status_var.set(f"Template '{name}' saved")
        except Exception as exc:
            self._popup_error("Template Save Error", str(exc))

    def load_template(self) -> None:
        name = self.template_name.get().strip()
        if not name:
            self._popup_error("Template Error", "Template name is required.")
            return

        try:
            with self._connect() as conn:
                cur = conn.cursor()
                cur.execute(
                    """
                    SELECT sender_email, subject, body, recipient_column
                    FROM email_templates
                    WHERE template_name = ?
                    """,
                    (name,),
                )
                row = cur.fetchone()

            if not row:
                self._popup_info("Template", f"Template '{name}' not found.")
                return

            sender_email, subject, body, recipient_col = row
            self.sender_email.set(sender_email or "")
            self.email_subject.set(subject or "")
            self.body_text.delete("1.0", tk.END)
            self.body_text.insert("1.0", body or "")
            if recipient_col:
                self.recipient_column.set(recipient_col)
            self.status_var.set(f"Template '{name}' loaded")
        except Exception as exc:
            self._popup_error("Template Load Error", str(exc))

    def _selected_receivers(self) -> list[str]:
        selected_idx = self.recipients_list.curselection()
        if selected_idx:
            return [self.recipients_list.get(i) for i in selected_idx]
        return list(self.recipients)

    def send_selected_emails(self) -> None:
        receivers = self._selected_receivers()
        self._send_emails(receivers, mode="bulk")

    def send_test_email(self) -> None:
        receiver = self._dialog_askstring(
            "Test Send",
            "Enter one receiver email for test send:",
        )
        if receiver is None:
            return

        receiver = self._extract_email(receiver)
        if not receiver or "@" not in receiver:
            self._popup_error("Invalid Email", "Enter a valid test receiver email.")
            return

        self._send_emails([receiver], mode="test")

    def _smtp_open(self, host: str, port: int, user: str, password: str, ssl_mode: str) -> smtplib.SMTP:
        if ssl_mode == "SSL/TLS":
            conn: smtplib.SMTP = smtplib.SMTP_SSL(host, port, timeout=20)
        else:
            conn = smtplib.SMTP(host, port, timeout=20)
            conn.starttls()
        conn.login(user, password)
        return conn

    def _on_ssl_mode_change(self, _event=None) -> None:
        self.smtp_port.set(465 if self.smtp_ssl_mode.get() == "SSL/TLS" else 587)

    @staticmethod
    def _clamp_int(value: object, default: int, min_value: int, max_value: int) -> int:
        try:
            val = int(value)
        except Exception:
            val = default
        return max(min_value, min(max_value, val))

    def _bulk_send_options(self) -> dict[str, int]:
        batch_size = self._clamp_int(self.bulk_batch_size.get(), default=100, min_value=1, max_value=1000)
        retries = self._clamp_int(self.bulk_retry_count.get(), default=2, min_value=0, max_value=6)
        delay_ms = self._clamp_int(self.bulk_delay_ms.get(), default=150, min_value=0, max_value=5000)
        reconnect_every = self._clamp_int(
            self.bulk_reconnect_every.get(), default=150, min_value=1, max_value=5000
        )
        self.bulk_batch_size.set(batch_size)
        self.bulk_retry_count.set(retries)
        self.bulk_delay_ms.set(delay_ms)
        self.bulk_reconnect_every.set(reconnect_every)
        return {
            "batch_size": batch_size,
            "retries": retries,
            "delay_ms": delay_ms,
            "reconnect_every": reconnect_every,
        }

    def test_smtp_connection(self) -> None:
        host = self.smtp_host.get().strip()
        user = self.smtp_user.get().strip()
        password = self.smtp_password.get()
        ssl_mode = self.smtp_ssl_mode.get()
        try:
            port = int(self.smtp_port.get())
        except Exception:
            self._popup_error("SMTP Error", "Port must be a number.")
            return
        if not host or not user or not password:
            self._popup_error("SMTP Error", "Host, user and password are required.")
            return
        try:
            conn = self._smtp_open(host, port, user, password, ssl_mode)
            conn.quit()
            self._popup_info("Connected", f"SMTP connection to {host}:{port} ({ssl_mode}) successful.")
            self.status_var.set(f"SMTP connected: {host}:{port} ({ssl_mode})")
        except Exception as exc:
            self._popup_error("Connection Failed", str(exc))

    def _send_emails(self, receivers: list[str], mode: str = "bulk") -> None:
        default_sender = self.sender_email.get().strip()
        sender_is_column = self.sender_mode.get() == "column"
        subject = self.email_subject.get().strip()
        body_template = self.body_text.get("1.0", tk.END).strip()

        if not receivers:
            self._popup_error("Send Error", "No receivers selected.")
            return
        if not default_sender:
            self._popup_error("Send Error", "Sender email is required.")
            return
        if not subject:
            self._popup_error("Send Error", "Subject is required.")
            return
        if not body_template:
            self._popup_error("Send Error", "Body template is required.")
            return

        host = self.smtp_host.get().strip()
        user = self.smtp_user.get().strip()
        password = self.smtp_password.get()
        ssl_mode = self.smtp_ssl_mode.get()
        try:
            port = int(self.smtp_port.get())
        except Exception:
            self._popup_error("SMTP Error", "SMTP port must be a valid number.")
            return

        if not host or not user or not password:
            self._popup_error("SMTP Error", "SMTP host, user and password are required.")
            return

        bulk_opts = self._bulk_send_options()
        batch_size = bulk_opts["batch_size"] if mode == "bulk" else 1
        retries = bulk_opts["retries"] if mode == "bulk" else max(1, bulk_opts["retries"])
        delay_ms = bulk_opts["delay_ms"] if mode == "bulk" else 0
        reconnect_every = bulk_opts["reconnect_every"] if mode == "bulk" else 1

        sent_count = 0
        errors: list[str] = []
        sent_receivers: list[str] = []
        failed_rows: list[tuple[str, str]] = []
        sent_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        total = len(receivers)
        sent_since_reconnect = 0
        conn: smtplib.SMTP | None = None

        def _close_conn() -> None:
            nonlocal conn
            if conn is not None:
                try:
                    conn.quit()
                except Exception:
                    pass
                conn = None

        def _open_conn() -> None:
            nonlocal conn
            _close_conn()
            conn = self._smtp_open(host, port, user, password, ssl_mode)

        self.status_var.set(f"Bulk send started: 0/{total}")
        self.root.update_idletasks()

        try:
            _open_conn()
            for idx, receiver in enumerate(receivers, start=1):
                # Reconnect periodically for very large runs and at explicit batch boundaries.
                should_rotate_by_batch = idx > 1 and batch_size > 0 and (idx - 1) % batch_size == 0
                should_rotate_by_count = reconnect_every > 0 and sent_since_reconnect >= reconnect_every
                if should_rotate_by_batch or should_rotate_by_count:
                    _open_conn()
                    sent_since_reconnect = 0

                from_addr = (
                    self.recipients_sender_map.get(receiver, default_sender)
                    if sender_is_column
                    else default_sender
                )
                msg = EmailMessage()
                msg["From"] = from_addr
                msg["To"] = receiver
                msg["Subject"] = subject
                msg_body = body_template.format(
                    subject=subject,
                    from_email=from_addr,
                    to=receiver,
                    date=sent_at,
                )
                msg.set_content(msg_body)

                sent_ok = False
                last_err = ""
                for attempt in range(1, retries + 2):
                    try:
                        if conn is None:
                            _open_conn()
                        conn.send_message(msg)
                        sent_ok = True
                        break
                    except Exception as exc:
                        last_err = str(exc)
                        # Rebuild connection for next attempt
                        _close_conn()
                        if attempt <= retries:
                            time.sleep(min(3.0, 0.8 * attempt))

                if sent_ok:
                    sent_count += 1
                    sent_since_reconnect += 1
                    sent_receivers.append(receiver)
                    self._log_sent_email(sent_at, receiver, from_addr, subject, msg_body)
                else:
                    failed_rows.append((receiver, last_err))
                    errors.append(f"{receiver}: {last_err}")

                if idx % 10 == 0 or idx == total:
                    self.status_var.set(
                        f"Sending {idx}/{total} | Sent: {sent_count} | Failed: {len(errors)}"
                    )
                    self.root.update_idletasks()

                if delay_ms > 0 and idx < total:
                    time.sleep(delay_ms / 1000.0)
        except Exception as exc:
            self._popup_error("SMTP Send Error", str(exc))
            return
        finally:
            _close_conn()

        self._mark_recipients_send_result(sent_receivers, failed_rows)
        self.load_sent_log()
        if errors:
            self._popup_warning(
                "Send Completed with Errors" if mode == "bulk" else "Test Send Completed with Errors",
                f"Sent: {sent_count}\nFailed: {len(errors)}\n\n" + "\n".join(errors[:10]),
            )
        else:
            if mode == "test":
                self._popup_info("Test Send Completed", "Test email sent successfully.")
            else:
                self._popup_info("Send Completed", f"Sent {sent_count} emails successfully.")

        if mode == "test":
            self.status_var.set("Test email sent")
        else:
            self.status_var.set(f"Sent {sent_count} emails")

    def _log_sent_email(self, sent_at: str, receiver: str, sender: str, subject: str, body: str) -> None:
        with self._connect() as conn:
            cur = conn.cursor()
            cur.execute(
                """
                INSERT INTO sent_emails (sent_at, receiver, sender_email, subject, body)
                VALUES (?, ?, ?, ?, ?)
                """,
                (sent_at, receiver, sender, subject, body),
            )
            conn.commit()

    def load_sent_log(self) -> None:
        self.sent_tree.delete(*self.sent_tree.get_children())
        try:
            with self._connect() as conn:
                cur = conn.cursor()
                cur.execute(
                    """
                    SELECT sent_at, receiver, subject
                    FROM sent_emails
                    ORDER BY id DESC
                    LIMIT 200
                    """
                )
                rows = cur.fetchall()

            for row in rows:
                self.sent_tree.insert("", tk.END, values=row)
        except Exception as exc:
            self._popup_error("Sent Log Error", str(exc))


def main() -> None:
    root = tk.Tk()
    app = EmailSQLiteApp(root)
    app.refresh_filter_columns()
    app.load_sent_log()
    root.mainloop()


if __name__ == "__main__":
    main()
