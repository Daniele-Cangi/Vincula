# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Desktop QR window for an explicitly selected Discovery controller."""

from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4


def show(discovery):
    try:
        import qrcode
        import tkinter as tk
        from tkinter import ttk
    except ImportError as error:
        raise ValueError("Install the optional Professional QR dependencies in this environment.") from error

    root = tk.Tk()
    root.title("Vincula Professional · Associa dispositivo")
    frame = ttk.Frame(root, padding=24)
    frame.grid(sticky="nsew")
    ttk.Label(frame, text="Associa un dispositivo", font=("TkDefaultFont", 16, "bold")).grid(row=0, sticky="w")
    status = ttk.Label(frame, text="Preparo il codice temporaneo…", wraplength=300)
    status.grid(row=1, sticky="w", pady=(8, 12))
    qr = tk.Canvas(frame, width=300, height=300, background="white", highlightthickness=0)
    qr.grid(row=2)
    close = ttk.Button(frame, text="Annulla")
    close.grid(row=3, sticky="e", pady=(12, 0))
    session = str(uuid4())
    executor = ThreadPoolExecutor(max_workers=1)
    active = True
    complete = False
    associated = None

    def dispatch(action, callback):
        future = executor.submit(discovery.pairing, action, session)

        def check():
            if not active:
                return
            if not future.done():
                root.after(75, check)
                return
            try:
                result = future.result()
            except (OSError, ValueError, KeyError, TypeError) as error:
                status.configure(text=str(error))
                if action == "status":
                    root.after(1500, poll)
                elif action == "cancel":
                    close.state(["!disabled"])
                else:
                    close.configure(text="Chiudi", command=finish)
                    root.protocol("WM_DELETE_WINDOW", finish)
                return
            callback(result)

        root.after(75, check)

    def poll():
        if active and not complete:
            dispatch("status", show_state)

    def show_state(result):
        nonlocal complete, associated
        state = result["state"]
        if state in ("waiting", "awaiting_proof"):
            status.configure(text="Inquadra il codice con il dispositivo."
                             if state == "waiting" else "Verifica del dispositivo in corso…")
            root.after(1000, poll)
            return
        complete = True
        if state == "associated":
            associated = result["node_id"]
        qr.delete("all")
        message = {"associated": "Dispositivo associato.", "expired": "Codice scaduto.",
                   "cancelled": "Associazione annullata.", "revoked": "Dispositivo revocato."}
        status.configure(text=message[state])
        close.configure(text="Chiudi")

    def show_code(result):
        value = qrcode.QRCode(border=4)
        value.add_data(result["activation"]["qr_text"])
        value.make(fit=True)
        matrix = value.get_matrix()
        size = 300 // len(matrix)
        offset = (300 - size * len(matrix)) // 2
        for y, row in enumerate(matrix):
            for x, filled in enumerate(row):
                if filled:
                    left, top = offset + x * size, offset + y * size
                    qr.create_rectangle(left, top, left + size, top + size, width=0, fill="black")
        poll()

    def finish(_=None):
        nonlocal active
        active = False
        root.destroy()

    def cancel():
        if complete:
            finish()
        else:
            close.state(["disabled"])
            dispatch("cancel", finish)

    close.configure(command=cancel)
    root.protocol("WM_DELETE_WINDOW", cancel)
    dispatch("start", show_code)
    try:
        root.mainloop()
    finally:
        executor.shutdown(wait=False, cancel_futures=True)
    return associated
