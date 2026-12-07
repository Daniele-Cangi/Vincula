# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Desktop QR window for an explicitly selected Discovery controller."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from threading import Event
from time import monotonic, time
from uuid import uuid4


def show(discovery, parent=None):
    try:
        import qrcode
        import tkinter as tk
        from tkinter import ttk
    except ImportError as error:
        raise ValueError("Install the optional Professional QR dependencies in this environment.") from error

    root = tk.Tk() if parent is None else tk.Toplevel(parent)
    root.title("Vincula Professional · Associa dispositivo")
    if parent is not None:
        root.transient(parent)
        root.grab_set()
    frame = ttk.Frame(root, padding=24)
    frame.grid(sticky="nsew")
    ttk.Label(frame, text="Associa con Vincula Mobile", font=("TkDefaultFont", 16, "bold")).grid(row=0, sticky="w")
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
            status.configure(text="Apri Vincula Mobile → Nodo → Collegamento → Scansiona QR di associazione."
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
        if parent is None:
            root.mainloop()
        else:
            parent.wait_window(root)
    finally:
        executor.shutdown(wait=False, cancel_futures=True)
    return associated


def device_rows(snapshot, now=None):
    """Project authenticated Discovery associations for display."""
    now = time() if now is None else now
    result = []
    for row in snapshot["nodes"]:
        if row.get("authorization") != "associated":
            continue
        presence = row.get("presence") or {}
        expires = presence.get("expires_at")
        online = presence.get("state") == "available" and type(expires) is int and expires > now
        capabilities = row.get("capabilities") or {}
        claims = capabilities.get("claims") or {}
        platform = claims.get("os")
        name = {"android": "Android", "linux": "Linux", "windows": "Windows"}.get(platform, "Dispositivo")
        endpoint = row.get("endpoint") or {}
        address = endpoint.get("address") if online and endpoint.get("source") == "authenticated_discovery_connection" else None
        node_id = row["node_id"]
        result.append((name + " " + node_id[:8], "Online" if online else "Non raggiungibile", address or "—"))
    return result


DHCP_MESSAGES = {
    "unconfigured": "Nessuna fonte DHCP configurata.",
    "unavailable": "Fonte DHCP non disponibile. Controlla il profilo e il file dei lease.",
    "out_of_scope": "Nessuna fonte DHCP per le reti locali correnti.",
    "runtime_update": "Aggiorna Discovery per leggere il profilo DHCP.",
    "partial": "Fonte DHCP letta solo in parte.",
    "read": "Lease letti dall’export configurato.",
}


def inventory_values(row):
    states = {"observed": "Osservato", "stale": "In cache", "unknown": "Incerto"}
    leases = {"active": "Lease attivo", "expired": "Lease scaduto", "infinite": "Senza scadenza",
              "unknown": "Scadenza ignota"}
    source = row["source"]
    status = (leases.get(row["lease_state"], "Incerto") if source == "dhcp"
              else states.get(row["status"], "Incerto"))
    label = "ARP attivo" if source == "arp-active" else source.upper()
    if source == "arp-active" and row.get("collected_at"):
        observed = datetime.fromisoformat(row["collected_at"].replace("Z", "+00:00")).astimezone()
        status = f"{status} · {observed:%H:%M}"
    return (row.get("name") or "Dispositivo sconosciuto", row["address"], row["mac"], row["interface"] or "—",
            label, status)


def show_devices(discovery, controller_status, search, inventory, arp_scan, arp_preferences):
    """Offer one entry point for local discovery, QR and PC onboarding."""
    import tkinter as tk
    from tkinter import ttk

    from professional_inventory import combine_inventory

    root = tk.Tk()
    root.title("Vincula · Aggiungi dispositivo")
    root.minsize(690, 320)
    root.columnconfigure(0, weight=1)
    root.rowconfigure(0, weight=1)
    pane = ttk.Frame(root, padding=18)
    pane.grid(sticky="nsew")
    pane.columnconfigure(0, weight=1)
    pane.rowconfigure(1, weight=1)
    status = ttk.Label(pane, text="Ricerca dei dispositivi Vincula sulla rete locale…", wraplength=480)
    status.grid(row=0, sticky="w", pady=(0, 8))
    tabs = ttk.Notebook(pane)
    tabs.grid(row=1, sticky="nsew")

    def table(title, columns):
        frame = ttk.Frame(tabs, padding=6)
        tabs.add(frame, text=title)
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(0, weight=1)
        view = ttk.Treeview(frame, columns=tuple(column for column, *_ in columns),
                            show="headings", selectmode="browse", height=5)
        for column, label, width in columns:
            view.heading(column, text=label)
            view.column(column, width=width, minwidth=65)
        scroll = ttk.Scrollbar(frame, orient="vertical", command=view.yview)
        horizontal = ttk.Scrollbar(frame, orient="horizontal", command=view.xview)
        view.configure(yscrollcommand=scroll.set, xscrollcommand=horizontal.set)
        view.grid(sticky="nsew")
        scroll.grid(row=0, column=1, sticky="ns")
        horizontal.grid(row=1, column=0, sticky="ew")
        return view

    found = table("Associabili", (("name", "Dispositivo", 150), ("network", "Scheda locale", 185),
                              ("state", "Stato", 110)))
    network = table("In rete", (("name", "Nome", 139), ("address", "Indirizzo IP", 123), ("mac", "MAC", 117),
                                ("interface", "Scheda locale", 91), ("source", "Fonte", 87), ("state", "Riscontro", 126)))
    paired = table("Associati", (("name", "Dispositivo", 155), ("presence", "Presenza", 115),
                                ("address", "Indirizzo osservato", 175)))
    presence = ttk.Label(pane, text="Verifica del controller Discovery…", wraplength=480)
    presence.grid(row=2, sticky="w", pady=(8, 0))

    controls = ttk.Frame(pane)
    controls.grid(row=3, sticky="ew", pady=(12, 0))
    controls.columnconfigure(2, weight=1)
    retry = ttk.Button(controls, text="Cerca di nuovo")
    retry.grid(row=0, column=0, sticky="w", padx=(0, 6), pady=(0, 6))
    advanced = ttk.Menubutton(controls, text="Altre opzioni")
    advanced.grid(row=1, column=0, sticky="w", padx=(0, 6))
    pair_pc = ttk.Button(controls, text="Associa PC selezionato", state="disabled")
    pair_pc.grid(row=0, column=1, sticky="w", pady=(0, 6))
    pair = ttk.Button(controls, text="Associa con QR", state="disabled")
    pair.grid(row=1, column=1, sticky="w")
    close_button = ttk.Button(controls, text="Chiudi")
    close_button.grid(row=1, column=2, sticky="e")

    arp_controls = ttk.Frame(network.master)
    arp_controls.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(8, 0))
    arp_controls.columnconfigure(0, weight=1)
    arp_network = ttk.Combobox(arp_controls, state="readonly")
    arp_network.grid(row=0, column=0, sticky="ew", padx=(0, 6))
    arp_button = ttk.Button(arp_controls, text="Cerca via ARP", state="disabled")
    arp_button.grid(row=0, column=1, padx=(0, 6))
    arp_auto = tk.BooleanVar(value=False)
    arp_check = ttk.Checkbutton(arp_controls, variable=arp_auto, text="Ricerca automatica", state="disabled")
    arp_check.grid(row=0, column=2)
    arp_status = ttk.Label(arp_controls, wraplength=560)
    arp_status.grid(row=1, column=0, columnspan=3, sticky="w", pady=(4, 0))

    executor = ThreadPoolExecutor(max_workers=2)
    arp_executor = ThreadPoolExecutor(max_workers=1)
    arp_task = None
    arp_cancel = Event()
    arp_results, arp_last = {}, {}
    timers = {}
    scopes = []
    passive_result = None
    scan_task = inventory_task = status_task = None
    in_pairing = False
    last_devices = None
    choices, outcome = {}, {"selection": "closed"}
    searched_message = "Ricerca dei dispositivi Vincula sulla rete locale…"
    inventory_message = "Lettura dell’inventario di rete…"
    associated_message = "Lettura delle associazioni Discovery…"
    running = False

    def close():
        arp_cancel.set()
        for timer in timers.values():
            root.after_cancel(timer)
        root.destroy()

    close_button.configure(command=close)
    root.protocol("WM_DELETE_WINDOW", close)

    def complete(selection, bind=None):
        outcome.update(selection=selection)
        if bind is not None:
            outcome["bind"] = bind
        close()

    menu = tk.Menu(advanced, tearoff=False)
    menu.add_command(label="Associa un PC con ticket", command=lambda: complete("pc"))
    menu.add_command(label="Associa questo PC", command=lambda: complete("join"))
    menu.add_separator()
    menu.add_command(label="Configura un PC manualmente", command=lambda: complete("manual"))
    advanced.configure(menu=menu)

    def selected():
        selection = found.selection()
        return choices.get(selection[0]) if selection else None

    def selection_changed(_event=None):
        row = selected()
        pair_pc.configure(state="normal" if tabs.select() == str(found.master) and row
                          and row["compatible"] else "disabled")

    def pair_selected():
        row = selected()
        if row and row["compatible"]:
            complete("pc", row["bind"])

    def start_search():
        nonlocal scan_task, searched_message
        if scan_task is None:
            searched_message = "Ricerca dei dispositivi Vincula sulla rete locale…"
            scan_task = executor.submit(search, discovery)
            set_controls()

    def start_inventory(*, background=False):
        nonlocal inventory_task, inventory_message
        if inventory_task is None:
            if not background:
                inventory_message = "Lettura dell’inventario di rete…"
            inventory_task = executor.submit(inventory)
            set_controls()

    def controller_snapshot():
        try:
            active = controller_status(discovery)
        except (ImportError, OSError, ValueError, KeyError, TypeError):
            active = False
        try:
            devices = device_rows(discovery.read_snapshot())
        except (OSError, ValueError, KeyError, TypeError):
            devices = None
        return active, devices

    def start_status():
        nonlocal status_task
        if status_task is None and not in_pairing:
            status_task = executor.submit(controller_snapshot)
            set_controls()

    def render_search(result):
        nonlocal searched_message
        remembered = selected()
        found.delete(*found.get_children())
        choices.clear()
        for row in result["devices"]:
            item = found.insert("", "end", values=(row["name"], row["network"],
                                                   "Compatibile" if row["compatible"] else "Da verificare"))
            choices[item] = row
            if remembered and (row["instance"], row["bind"]) == (remembered["instance"], remembered["bind"]):
                found.selection_set(item)
        selection_changed()
        count = len(choices)
        if not result["inspected"]:
            message = "Ricerca non disponibile sulle reti locali. Controlla la connessione e riprova."
        elif count:
            message = "1 dispositivo rilevato." if count == 1 else f"{count} dispositivi rilevati."
        else:
            message = "Nessun dispositivo Vincula rilevato. Verifica che il dispositivo annunci la sua presenza sulla stessa rete."
        if result["inspected"] and result["failed"]:
            message += " Alcune schede non hanno risposto."
        searched_message = message

    def scope_key(scope):
        return scope["profile"], scope["network"], scope["interface"], scope["bind"]

    def current_scope():
        index = arp_network.current()
        return scopes[index] if 0 <= index < len(scopes) else None

    def sync_arp_controls(_event=None):
        scope = current_scope()
        arp_auto.set(bool(scope and arp_preferences.enabled(scope)))
        arp_button.configure(state="normal" if scope and arp_task is None else "disabled")
        arp_check.configure(state="normal" if scope and scope["profile"] else "disabled")

    def start_arp(scope=None):
        nonlocal arp_task
        scope = scope or current_scope()
        if scope is None or arp_task is not None:
            return
        key = scope_key(scope)
        arp_last[key] = monotonic()
        arp_cancel.clear()
        arp_task = (scope, arp_executor.submit(arp_scan, scope, arp_cancel.is_set))
        arp_status.configure(text=f"Ricerca ARP su {scope['network']}…")
        sync_arp_controls()

    def schedule_arp():
        current = monotonic()
        for scope in scopes:
            if current - arp_last.get(scope_key(scope), float("-inf")) >= 90 and arp_preferences.enabled(scope):
                start_arp(scope)
                break

    def change_arp_auto():
        scope = current_scope()
        if scope is None:
            return
        try:
            enabled = arp_auto.get()
            arp_preferences.change(scope, enabled)
            if enabled:
                start_arp(scope)
            elif arp_task is not None and arp_task[0] == scope:
                arp_cancel.set()
        except (OSError, ValueError):
            arp_status.configure(text="Impossibile salvare la preferenza di ricerca ARP.")
        sync_arp_controls()

    def render_inventory_rows():
        nonlocal inventory_message
        if passive_result is None:
            return
        result = passive_result
        selection = network.selection()
        selected_row = network.item(selection[0], "values") if selection else ()
        network.delete(*network.get_children())
        now = monotonic()
        live_scopes = {scope_key(scope) for scope in scopes}
        active = [row for key, (observed, rows) in arp_results.items()
                  if now - observed < 180 and key in live_scopes for row in rows]
        devices = combine_inventory(result["devices"], active)
        for row in devices:
            values = inventory_values(row)
            item = network.insert("", "end", values=values)
            if values[1:5] == selected_row[1:5]:
                network.selection_set(item)
        count = len(devices)
        if not result["available"] and not active:
            inventory_message = "Inventario di rete non disponibile."
        elif not count:
            inventory_message = "Nessun dispositivo nelle fonti disponibili."
        else:
            inventory_message = "1 riscontro." if count == 1 else f"{count} riscontri."
        if result["available"] and result["partial"]:
            inventory_message += " Copertura parziale."
        inventory_message += " " + DHCP_MESSAGES[result["dhcp_status"]]

    def render_inventory(result):
        nonlocal scopes, passive_result
        previous = current_scope()
        scopes = result.get("links", [])
        passive_result = result
        arp_network.configure(values=[f"{scope['interface']} · {scope['network']}" for scope in scopes])
        if arp_task is not None and arp_task[0] not in scopes:
            arp_cancel.set()
        if scopes:
            if not previous and arp_task is None:
                arp_status.configure(text="")
            index = scopes.index(previous) if previous in scopes else next(
                (i for i, scope in enumerate(scopes) if arp_preferences.enabled(scope)), 0)
            arp_network.current(index)
        else:
            arp_network.set("")
            arp_status.configure(text="Nessuna rete disponibile per la ricerca via ARP.")
        current_keys = {scope_key(scope) for scope in scopes}
        for cache in (arp_results, arp_last):
            for key in cache.keys() - current_keys:
                del cache[key]
        sync_arp_controls()
        render_inventory_rows()
        if tabs.select() == str(network.master):
            schedule_arp()

    def render_arp(scope, result):
        arp_results[scope_key(scope)] = (monotonic(), result["devices"])
        details = {
            "permission_required": "Ricerca ARP non disponibile senza l’accesso ARP di sistema.",
            "unavailable": "La scheda non ha potuto inviare le richieste ARP.",
            "unsupported": "Ricerca ARP non disponibile su questo sistema.",
            "network_changed": "La rete selezionata è cambiata. Aggiorna l’inventario.",
            "cancelled": "Ricerca ARP interrotta.",
        }
        state = result["status"]
        message = details.get(state)
        if message is None:
            count = len(result["devices"])
            message = (f"{count} riscontri ARP. {result['attempted']} indirizzi controllati su {result['total']}.")
        arp_status.configure(text=message)
        render_inventory_rows()

    def set_controls():
        inventory_tab = tabs.select() == str(network.master)
        associated_tab = tabs.select() == str(paired.master)
        if inventory_tab:
            status.configure(text=inventory_message)
            presence.configure(text="Inventario per consultare nome, indirizzo e fonte dei riscontri di rete.")
            retry.configure(text="Aggiorna inventario", command=start_inventory,
                            state="disabled" if inventory_task else "normal")
            for control in (advanced, pair_pc, pair):
                control.grid_remove()
        else:
            status.configure(text=associated_message if associated_tab else searched_message)
            if associated_tab:
                hint = "Qui trovi le associazioni Discovery di questo PC. I PC operativi sono nella scheda Nodi."
            elif running:
                hint = "Seleziona un PC compatibile per avviare l’associazione con ticket. Per Android usa Vincula Mobile."
            else:
                hint = "Il QR per Vincula Mobile richiede il controller Discovery attivo sulla stessa rete."
            presence.configure(text=hint)
            retry.configure(text="Aggiorna elenco" if associated_tab else "Cerca di nuovo",
                            command=start_status if associated_tab else start_search,
                            state="disabled" if (status_task if associated_tab else scan_task) else "normal")
            for control in (advanced, pair_pc, pair):
                if associated_tab:
                    control.grid_remove()
                else:
                    control.grid()
            pair.configure(text="QR per Vincula Mobile", state="normal" if running and not in_pairing else "disabled")
        selection_changed()

    def select_tab(_event=None):
        if tabs.select() == str(network.master):
            start_inventory()
        else:
            arp_cancel.set()
        set_controls()

    def render():
        nonlocal scan_task, inventory_task, status_task, last_devices, running, searched_message, inventory_message
        nonlocal associated_message, arp_task
        changed = False
        if arp_task is not None and arp_task[1].done():
            scope, pending = arp_task
            arp_task = None
            try:
                if scope in scopes:
                    render_arp(scope, pending.result())
                else:
                    arp_status.configure(text="La rete selezionata è cambiata. Aggiorna l’inventario.")
            except (ImportError, OSError, ValueError, KeyError, TypeError):
                arp_status.configure(text="Ricerca ARP non disponibile. Controlla il runtime Discovery.")
            sync_arp_controls()
            changed = True
        if scan_task is not None and scan_task.done():
            try:
                render_search(scan_task.result())
            except (OSError, ValueError, KeyError, TypeError):
                searched_message = "Ricerca non disponibile. Controlla il runtime Discovery e la connessione."
            scan_task = None
            changed = True
        if inventory_task is not None and inventory_task.done():
            try:
                render_inventory(inventory_task.result())
            except (ImportError, OSError, ValueError, KeyError, TypeError):
                inventory_message = "Inventario non disponibile. Verifica il runtime Discovery."
            inventory_task = None
            changed = True
        if status_task is not None and status_task.done():
            try:
                running, devices = status_task.result()
            except (OSError, ValueError, KeyError, TypeError):
                running, devices = False, None
            if devices is not None and devices != last_devices:
                paired.delete(*paired.get_children())
                for row in devices:
                    paired.insert("", "end", values=row)
                last_devices = devices
            associated_message = ("Registro Discovery non disponibile." if devices is None
                                  else "Nessuna associazione Discovery su questo PC." if not devices
                                  else "Associazioni Discovery di questo PC.")
            if devices is None and last_devices:
                associated_message += " Risultati dell’ultima lettura."
            status_task = None
            changed = True
        if changed:
            set_controls()
        timers["render"] = root.after(100, render)

    def periodically():
        start_status()
        timers["status"] = root.after(6500, periodically)

    def refresh_visible_inventory():
        if tabs.select() == str(network.master):
            start_inventory(background=True)
        timers["inventory"] = root.after(30000, refresh_visible_inventory)

    def associate():
        nonlocal in_pairing
        in_pairing = True
        pair.configure(state="disabled")
        try:
            if show(discovery, root) is not None:
                tabs.select(paired.master)
        finally:
            in_pairing = False
            start_status()

    arp_network.bind("<<ComboboxSelected>>", sync_arp_controls)
    arp_button.configure(command=start_arp)
    arp_check.configure(command=change_arp_auto)
    found.bind("<<TreeviewSelect>>", selection_changed)
    tabs.bind("<<NotebookTabChanged>>", select_tab)
    retry.configure(command=start_search)
    pair_pc.configure(command=pair_selected)
    pair.configure(command=associate)
    start_search()
    periodically()
    timers["inventory"] = root.after(30000, refresh_visible_inventory)
    render()
    try:
        root.mainloop()
    finally:
        arp_cancel.set()
        executor.shutdown(wait=False, cancel_futures=True)
        arp_executor.shutdown(wait=False, cancel_futures=True)
    return outcome
