#!/usr/bin/python3 -B
# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""GTK desktop console for the Windows Dock Ethernet link."""

from datetime import datetime
from ipaddress import IPv4Address
import json
import os
from pathlib import Path, PureWindowsPath
import subprocess
import sys
from threading import Event, Lock, Thread
from uuid import UUID, uuid4

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
gi.require_version("GdkPixbuf", "2.0")
gi.require_version("GdkX11", "3.0")
from gi.repository import Gdk, GdkPixbuf, GdkX11, Gio, GLib, Gtk, Pango

import node_catalog
import windows_ssh as windows
from remote_desktop import share_input, show_windows


NODE_CHECK_LABEL = "Verifica nodo"
GROUP_LAYOUT_BUSY = "Ferma il gruppo prima di modificarne la disposizione."


STYLE = b"""
window.dock, .dock viewport, .dock scrolledwindow { background-color: #0a111a; color: #e8f2f8; }
.dock label { color: #e8f2f8; }
.dock button {
    min-height: 29px;
    padding: 3px 12px;
    border-radius: 6px;
    border: 1px solid #2b4051;
    background-image: none;
    background-color: #152333;
    color: #e8f2f8;
    text-shadow: none;
    box-shadow: none;
}
.dock button:hover { background-color: #203446; border-color: #476376; }
.dock button.suggested-action { background-color: #56e0df; border-color: #56e0df; color: #07222a; }
.dock button.suggested-action:hover { background-color: #8ceceb; border-color: #8ceceb; }
.dock button.stop-action { background-color: #48232c; border-color: #bb6674; color: #ffc3c8; }
.dock button.stop-action:hover { background-color: #612e39; }
.dock button:disabled { background-color: #111a25; border-color: #223141; color: #8193a5; }
.dock button label { color: inherit; }
.dock button:focus, .dock entry:focus {
    outline: 2px solid #56e0df;
    outline-offset: -3px;
}
.dock entry {
    min-height: 28px;
    padding: 3px 9px;
    border-radius: 5px;
    border: 1px solid #2b4051;
    background: #0b1520;
    color: #e8f2f8;
    caret-color: #56e0df;
    box-shadow: none;
}
.dock entry:focus { border-color: #56e0df; }
.dock entry placeholder { color: #9aafc2; }
.dock .hero {
    background: #0e1926;
    padding: 18px 24px;
    border-bottom: 1px solid #26394a;
    box-shadow: inset 3px 0 #56e0df;
}
.dock .hero-title { font-size: 27px; font-weight: bold; }
.dock .hero-meta { color: #9eb5c7; font-family: monospace; font-size: 11px; }
.dock .connection {
    color: #f6d295; background: #30271c; border: 1px solid #5c4931;
    border-radius: 6px; padding: 6px 9px;
    font-family: monospace; font-size: 11px; font-weight: bold;
}
.dock .connection.online { color: #82edb4; background: #173329; border-color: #306450; }
.dock .navigation button {
    border-radius: 0;
    border-color: transparent;
    border-bottom: 2px solid transparent;
    background-color: #0a111a;
    color: #a2b7c9;
}
.dock .navigation button:hover { background-color: #142333; color: #e8f2f8; }
.dock .navigation button:checked {
    border-bottom-color: #56e0df;
    background-color: #101e2b;
    color: #56e0df;
    font-weight: bold;
}
.dock .section-title { font-size: 20px; font-weight: bold; }
.dock .card {
    padding: 14px 16px;
    border-radius: 8px;
    background: #132131;
    border: 1px solid #2b4051;
}
.dock .card-title { color: #c0d3e4; font-weight: bold; }
.dock .screen-primary { border-color: #56e0df; }
.dock .screen-primary .card-title { color: #56e0df; }
.dock .metric { font-size: 21px; font-weight: bold; }
.dock .muted { color: #a2b7c9; }
.dock .session-online { color: #82edb4; }
.dock .session-waiting { color: #f6d295; }
.dock .session-failed { color: #ffc3c8; }
.dock .footer {
    background-color: #0e1926; color: #a2b7c9; padding: 9px 24px;
    border-top: 1px solid #26394a;
}
.dock .footer.failed { color: #ffc3c8; }
.dock treeview { background-color: #0b1520; color: #e8f2f8; }
.dock treeview:selected { background-color: #203446; color: #e8f2f8; }
.dock .console text { background: #0b1520; color: #e8f2f8; }
.dock .console text selection, .dock entry selection { background: #56e0df; color: #07222a; }
.dock progressbar trough { background: #243648; border-color: #243648; }
.dock progressbar progress { background: #56e0df; border-color: #56e0df; }
"""


def label(text="", style=None):
    widget = Gtk.Label(label=text, xalign=0)
    if style:
        widget.get_style_context().add_class(style)
    return widget


def vertical(spacing=8):
    return Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=spacing)


def add(box, widget, expand=False):
    box.pack_start(widget, expand, expand, 0)


def card(title):
    panel = vertical(9)
    panel.get_style_context().add_class("card")
    add(panel, label(title, "card-title"))
    return panel


def action_button(text, handler, suggested=False):
    button = Gtk.Button(label=text)
    button.connect("clicked", handler)
    if suggested:
        button.get_style_context().add_class("suggested-action")
    return button


def gib(value):
    return f"{value / (1024 ** 3):.1f}".replace(".", ",") + " GiB"


def uptime(seconds):
    minutes = max(0, seconds) // 60
    hours, minutes = divmod(minutes, 60)
    days, hours = divmod(hours, 24)
    return (f"{days} g " if days else "") + f"{hours} h {minutes} min"


class ProfessionalPairEditor(Gtk.Window):
    def __init__(self, parent, preferred_bind=None):
        super().__init__(title="Associa un nodo Professional", transient_for=parent,
                         modal=True, destroy_with_parent=True)
        self.preferred_bind = preferred_bind
        self.get_style_context().add_class("dock")
        self.set_default_size(540, 300)
        self.set_position(Gtk.WindowPosition.CENTER_ON_PARENT)
        self.alive = True
        self.child = None
        self.origin = None
        self.active_node = None
        self.layout_requested = False
        self.ticket = None
        self.phase = None
        self.cancelled = False
        self.group_supported = False
        self.connect("delete-event", self.closing)
        self.connect("destroy", self.destroyed)
        body = vertical(12)
        body.set_border_width(18)
        self.add(body)
        self.mode = Gtk.ComboBoxText()
        self.mode.set_no_show_all(True)
        for key, text in (("single", "Questo controller"), ("group", "Gruppo di controller"),
                          ("delegate", "Autorizza raccolta dei ticket")):
            self.mode.append(key, text)
        self.mode.set_active_id("single")
        add(body, self.mode)
        self.network_label = label("Rete del nuovo computer")
        self.network_label.set_no_show_all(True)
        add(body, self.network_label)
        self.networks = Gtk.ComboBoxText()
        self.networks.set_no_show_all(True)
        self.networks.connect("changed", lambda *_: self.controls())
        add(body, self.networks)
        self.peer_lists, self.peers = {}, {}
        for key, text in (("group", "Controller che emettono i ticket"), ("delegate", "Origini abilitate alla raccolta")):
            section = vertical(4)
            add(section, label(text))
            choices = vertical(2)
            pane = Gtk.ScrolledWindow()
            pane.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
            pane.set_min_content_height(85)
            pane.add(choices)
            add(section, pane)
            section.show_all()
            section.set_no_show_all(True)
            add(body, section)
            self.peer_lists[key] = (section, choices)
            self.peers[key] = {}
        self.status = label("Caricamento delle reti disponibili…", "muted")
        self.status.set_line_wrap(True)
        self.status.set_selectable(True)
        add(body, self.status, True)
        actions = Gtk.Box(spacing=9)
        self.close_button = action_button("Chiudi", lambda *_: self.close())
        self.start_button = action_button("Crea ticket", self.start, True)
        self.layout_button = action_button("Aggiungi al gruppo di schermi", self.open_layout, True)
        self.layout_button.set_no_show_all(True)
        add(actions, self.close_button)
        add(actions, self.start_button)
        add(actions, self.layout_button)
        add(body, actions)
        self.mode.connect("changed", lambda *_: self.controls())
        self.run_core("options")

    def selected_peers(self, mode):
        return [node for node, button in self.peers[mode].items() if button.get_active()]

    def add_peer(self, mode, row, enabled=False):
        identity = str(UUID(row["id"]))
        if identity in self.peers[mode]:
            return
        choices = self.peer_lists[mode][1]
        button = Gtk.CheckButton.new_with_label(row["label"])
        button.set_tooltip_text(identity)
        button.set_active(enabled)
        button.connect("toggled", lambda *_: self.controls())
        self.peers[mode][identity] = button
        add(choices, button)
        button.show()

    def controls(self):
        mode = self.mode.get_active_id()
        ready = self.child is None and self.active_node is None and self.origin is not None
        self.mode.set_visible(self.group_supported)
        self.mode.set_sensitive(ready)
        self.network_label.set_visible(mode != "group")
        self.networks.set_visible(mode != "group")
        self.networks.set_sensitive(ready)
        for key, (section, _) in self.peer_lists.items():
            section.set_visible(key == mode)
            section.set_sensitive(ready)
        ready_input = (2 <= len(self.selected_peers("group")) <= 16 if mode == "group"
                       else self.networks.get_active_id() is not None)
        self.start_button.set_label("Salva delega" if mode == "delegate" else "Crea ticket")
        self.start_button.set_visible(self.active_node is None)
        self.start_button.set_sensitive(ready and ready_input)
        self.layout_button.set_visible(self.active_node is not None and self.child is None)
        waiting = self.child is not None and self.ticket is not None and self.phase != "verifying"
        self.close_button.set_label("Annulla" if waiting else "Chiudi")
        self.close_button.set_sensitive(self.child is None or (waiting and not self.cancelled))

    def open_layout(self, *_args):
        self.layout_requested = True
        self.close()

    def end_input(self):
        if self.child is not None:
            try:
                self.child.get_stdin_pipe().close(None)
            except GLib.Error:
                pass  # The child has already closed its end.

    def closing(self, *_):
        if self.child is None:
            return False
        if self.ticket is not None and self.phase != "verifying" and not self.cancelled:
            self.cancelled = True
            self.status.set_text("Annullamento dell’attesa in corso…")
            self.end_input()
            self.controls()
        return True

    def destroyed(self, *_):
        self.alive = False
        self.end_input()

    def start(self, *_):
        mode = self.mode.get_active_id()
        address = self.networks.get_active_id()
        if self.child is not None or (mode != "group" and not address):
            return
        if mode == "delegate":
            args = [value for peer in self.selected_peers(mode) for value in ("--initiator", peer)]
            self.ticket = None
            self.run_core("configure-ticket-provider", "--bind", address, *args)
            return
        peers = self.selected_peers(mode) if mode == "group" else []
        if mode == "group" and not 2 <= len(peers) <= 16:
            return
        chooser = Gtk.FileChooserDialog(title="Salva il ticket di associazione", transient_for=self,
                                        modal=True, action=Gtk.FileChooserAction.SAVE)
        chooser.add_button("Annulla", Gtk.ResponseType.CANCEL)
        chooser.add_button("Crea ticket", Gtk.ResponseType.ACCEPT)
        chooser.set_current_name("vincula-gruppo.json" if mode == "group" else "vincula-ticket.json")
        path = chooser.get_filename() if chooser.run() == Gtk.ResponseType.ACCEPT else None
        chooser.destroy()
        if not path:
            return
        if os.path.lexists(path):
            self.status.set_text("Il file esiste già. Scegli un nome nuovo per il ticket.")
            return
        self.status.set_text("Preparazione del ticket…")
        self.ticket = path
        if peers:
            args = [value for peer in peers for value in ("--controller", peer)]
            self.run_core("collect-tickets", "--cancel-stdin", "--ticket-output", path, *args)
        else:
            self.run_core("pair", "--origin", self.origin, "--bind", address, "--ticket-output", path)

    def run_core(self, *arguments):
        self.phase = arguments[0]
        self.cancelled = False
        self.reply = None
        self.error = None
        try:
            flags = Gio.SubprocessFlags.STDIN_PIPE | Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_SILENCE
            self.child = Gio.Subprocess.new([str(node_catalog.CORE_LAUNCHER), "professional", *arguments], flags)
        except GLib.Error:
            self.status.set_text("Impossibile avviare Vincula Core. Verifica l’installazione locale.")
        else:
            output = Gio.DataInputStream.new(self.child.get_stdout_pipe())
            output.read_line_async(GLib.PRIORITY_DEFAULT, None, self.read_reply)
        self.controls()

    def read_reply(self, output, result):
        if not self.alive:
            return
        try:
            line, _ = output.read_line_finish_utf8(result)
        except GLib.Error:
            self.error = "Impossibile leggere l’esito dell’associazione."
            self.end_input()
            self.child.wait_async(None, self.finished)
            return
        if line is None:
            self.child.wait_async(None, self.finished)
            return
        if self.error is None:
            try:
                self.update_pairing(json.loads(line))
            except (ValueError, KeyError, TypeError, RecursionError):
                self.error = "Risposta di associazione non valida. Verifica il pacchetto Core."
                self.end_input()
        output.read_line_async(GLib.PRIORITY_DEFAULT, None, self.read_reply)

    def update_pairing(self, reply):
        state = reply["state"]
        if self.reply is not None:
            raise ValueError("Multiple terminal responses")
        if state == "failed":
            message = reply.get("message")
            self.error = message if isinstance(message, str) and message else "Associazione non completata."
            self.end_input()
        elif state == "ticket" and self.phase in ("pair", "collect-tickets"):
            self.phase = state
            if not self.cancelled:
                self.status.set_text(f"Consegna il ticket temporaneo al proprietario e lascia aperta questa finestra.\n{self.ticket}")
        elif state == "verifying" and self.phase == "ticket":
            self.phase = state
            self.status.set_text("Associazione ricevuta. Verifica del nodo via SSH…")
        elif (state == "options" and self.phase == "options"
              or state in ("active", "activation_pending") and self.phase == "verifying"
              or state == "group-results" and self.phase == "ticket"
              or state == "configured" and self.phase == "configure-ticket-provider"
              or state == "cancelled" and self.phase in ("pair", "collect-tickets", "ticket")):
            self.reply = reply
        else:
            raise ValueError("Unexpected association state")
        self.controls()

    def finished(self, child, result):
        if not self.alive:
            return
        self.end_input()
        self.child = None
        try:
            child.wait_finish(result)
            if self.error is not None or self.reply is None:
                raise ValueError("Missing association result")
            if not child.get_successful() and self.reply["state"] != "group-results":
                raise ValueError("Association failed")
            self.show_result(self.reply)
        except (GLib.Error, ValueError, KeyError, TypeError, AttributeError):
            self.status.set_text(self.error or "Il Core si è chiuso senza confermare l’associazione. Verifica l’installazione.")
        self.controls()

    def show_result(self, reply):
        if reply["state"] == "options":
            origin = str(UUID(reply["origin"]))
            networks = [(str(IPv4Address(item["address"])), item["name"]) for item in reply["networks"]]
            for address, name in networks:
                self.networks.append(address, f"{name} · {address}")
            self.origin = origin
            self.group_supported = "controllers" in reply and "delegation" in reply
            delegation = reply.get("delegation", {})
            if self.preferred_bind in {address for address, _ in networks}:
                self.networks.set_active_id(self.preferred_bind)
            elif delegation.get("bind") in {address for address, _ in networks}:
                self.networks.set_active_id(delegation["bind"])
            elif len(networks) == 1:
                self.networks.set_active(0)
            for mode, field in (("group", "controllers"), ("delegate", "initiators")):
                for row in reply.get(field, []):
                    self.add_peer(mode, row, mode == "delegate" and row["id"] in delegation.get("initiators", []))
            if not networks and len(self.peers["group"]) >= 2:
                self.mode.set_active_id("group")
            self.status.set_text("Scegli il controller o il gruppo che userà il nuovo nodo.")
        elif reply["state"] == "active":
            self.active_node = str(UUID(reply["node"]))
            self.status.set_text(f"Nodo associato e disponibile agli agenti MCP.\n{self.active_node}")
        elif reply["state"] == "activation_pending":
            self.status.set_text("Associazione salvata. MCP riproverà la verifica automaticamente.")
        elif reply["state"] == "configured":
            self.add_peer("group", reply["controller"])
            self.status.set_text("Delega salvata per le origini selezionate.")
        elif reply["state"] == "group-results":
            controllers = reply["controllers"]
            active = [row for row in controllers if row["status"] == "active"]
            self.status.set_text(f"Nodo disponibile via MCP su {len(active)} di {len(controllers)} controller.")
            local = next((row for row in active if row["controller_id"] == self.origin), None)
            if local is not None:
                self.active_node = str(UUID(local["node_id"]))
        else:
            self.status.set_text("Attesa dell’associazione terminata.")


class NodeEditor(Gtk.Window):
    def __init__(self, owner, node=None):
        super().__init__(title="Modifica nodo" if node else "Aggiungi nodo")
        self.owner = owner
        self.node = node
        snapshot = owner.nodes_snapshot
        registry = snapshot["registry"]
        self.local = registry is None or bool(node and node["id"] == registry["local"])
        self.revision = snapshot["revision"]
        self.saving = False
        self.fields = {}
        self.get_style_context().add_class("dock")
        self.set_transient_for(owner)
        self.set_destroy_with_parent(True)
        self.set_default_size(590, 650)
        self.connect("delete-event", lambda *_args: self.saving)
        self.connect("destroy", lambda *_args: setattr(owner, "node_editor", None))
        body = vertical(12)
        body.set_border_width(18)
        self.add(body)
        self.pair_button = None
        self.join_button = None
        if node is None and node_catalog.CORE_LAUNCHER.is_file():
            pairing = Gtk.Box(spacing=9)
            if registry is not None:
                self.pair_button = action_button("Associa un nodo Professional", self.pair_professional, True)
                add(pairing, self.pair_button)
            self.join_button = action_button("Associa questo PC", self.join_professional)
            add(pairing, self.join_button)
            add(body, pairing)
        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        self.form = Gtk.Grid(column_spacing=14, row_spacing=9)
        scroll.add(self.form)
        add(body, scroll, True)

        def field(key, title, value="", editable=True):
            row = len(self.fields)
            self.form.attach(label(title), 0, row, 1, 1)
            entry = Gtk.Entry(text=str(value))
            entry.set_hexpand(True)
            entry.set_editable(editable)
            self.form.attach(entry, 1, row, 1, 1)
            self.fields[key] = entry
            return entry

        current = node or {}
        suggested_id = str(uuid4()) if self.local else ""
        field("id", "UUID del computer", current.get("id", suggested_id), node is None)
        field("label", "Nome", current.get("label", ""))
        row = len(self.fields)
        self.form.attach(label("Sistema"), 0, row, 1, 1)
        self.family = Gtk.ComboBoxText()
        self.family.append("linux", "Linux")
        self.family.append("windows", "Windows")
        self.family.set_active_id(current.get("family", "linux"))
        self.family.set_sensitive(not self.local)
        self.form.attach(self.family, 1, row, 1, 1)
        # Keep subsequent form rows after the two selector rows.
        self.fields["family"] = self.family
        row += 1
        self.form.attach(label("Collegamento"), 0, row, 1, 1)
        self.route = Gtk.ComboBoxText()
        if self.local:
            self.route.append("local", "Questo computer")
            mode = "local"
        else:
            self.route.append("none", "Da configurare")
            self.route.append("ssh", "SSH esplicito")
            if current.get("legacy_route"):
                self.route.append("legacy", "Profilo SSH esistente")
            mode = "none"
            if current.get("legacy_route"):
                mode = "legacy"
            if "ssh" in current:
                mode = "ssh"
        self.route.set_active_id(mode)
        self.form.attach(self.route, 1, row, 1, 1)
        self.fields["route"] = self.route
        ssh = current.get("ssh", {})
        field("host", "Indirizzo SSH", ssh.get("host", ""))
        field("port", "Porta SSH", ssh.get("port", 22))
        field("user", "Utente SSH", ssh.get("user", ""))
        field("identity_file", "Chiave SSH su questo PC", ssh.get("identity_file", ""))
        field("identity_agent", "Socket agent SSH locale (facoltativo)", ssh.get("identity_agent", ""))
        field("bind_address", "Indirizzo locale di partenza (facoltativo)", ssh.get("bind_address", ""))
        field("known_hosts_file", "known_hosts su questo PC", ssh.get("known_hosts_file", ""))
        field("network", "Rete", ssh.get("network", ""))
        self.fields["id"].set_tooltip_text("Per un computer remoto usa il suo UUID Vincula verificato.")
        if not self.local and node is None:
            self.fields["id"].set_placeholder_text("UUID verificato del computer remoto")
        self.fields["identity_file"].set_tooltip_text("Percorso assoluto dell’identità su questo PC; con un socket agent usa il selettore pubblico .pub.")
        self.fields["known_hosts_file"].set_tooltip_text("Percorso assoluto del file con la chiave host verificata.")
        self.route.connect("changed", lambda *_args: self.update_route())
        self.update_route()
        self.status = label("Salva identità e percorso SSH; accesso e capacità restano da verificare.", "muted")
        self.status.set_line_wrap(True)
        add(body, self.status)
        actions = Gtk.Box(spacing=9)
        add(actions, action_button("Chiudi", lambda *_args: self.close()))
        self.save_button = action_button("Salva nodo", self.save, True)
        add(actions, self.save_button)
        add(body, actions)

    def update_route(self):
        explicit = self.route.get_active_id() == "ssh"
        for key in ("host", "port", "user", "identity_file", "identity_agent", "bind_address", "known_hosts_file", "network"):
            self.fields[key].set_sensitive(explicit)

    def ssh_fields(self):
        ssh = dict(self.node.get("ssh", {})) if self.node else {}
        ssh.update({key: self.fields[key].get_text().strip()
                    for key in ("host", "user", "identity_file", "known_hosts_file")})
        ssh["port"] = int(self.fields["port"].get_text())
        for key in ("network", "identity_agent", "bind_address"):
            value = self.fields[key].get_text().strip()
            if value:
                ssh[key] = value
            else:
                ssh.pop(key, None)
        return ssh

    def request_payload(self):
        changes = {"label": self.fields["label"].get_text().strip(), "family": self.family.get_active_id()}
        mode = self.route.get_active_id()
        if mode == "ssh":
            changes.update(ssh=self.ssh_fields(), legacy_route=None)
        elif mode == "none":
            changes.update(ssh=None, legacy_route=None)
        if self.node:
            payload = {"action": "update", "node_id": self.node["id"], "changes": changes}
        else:
            legacy = self.local and windows.IDENTITY.is_file() and windows.HOST_KEY.is_file()
            node = {"id": self.fields["id"].get_text().strip(), "aliases": ["ubuntu"] if legacy else [], **changes}
            node = {key: value for key, value in node.items() if value is not None}
            payload = {"action": "add", "node": node, "local": self.local}
        payload["expected_revision"] = self.revision
        return payload

    def save(self, *_args):
        if self.owner.nodes_busy:
            self.status.set_text("Attendi il completamento dell’operazione sul catalogo.")
            return
        try:
            payload = self.request_payload()
        except ValueError:
            self.status.set_text("La porta SSH deve essere un numero intero.")
            return
        self.saving = True
        self.input_controls(False)
        self.status.set_text("Salvataggio del catalogo…")
        self.owner.catalog_request(payload, self.saved, self.show_result)

    def saved(self, _reply):
        self.saving = False
        self.close()

    def show_result(self, message):
        self.saving = False
        self.input_controls(True)
        self.status.set_text(message)

    def input_controls(self, available):
        for control in (self.form, self.save_button, self.pair_button, self.join_button):
            if control is not None:
                control.set_sensitive(available)

    def pair_professional(self, *_args):
        editor = ProfessionalPairEditor(self)

        def finish(*_args):
            if editor.active_node is None:
                return
            self.close()
            if editor.layout_requested:
                self.owner.configure_desktop_group(node_id=editor.active_node)
            else:
                self.owner.catalog_request({"action": "list"})

        editor.connect("destroy", finish)
        editor.show_all()

    def join_professional(self, *_args):
        chooser = Gtk.FileChooserDialog(title="Seleziona il ticket del controller", transient_for=self,
                                        modal=True, action=Gtk.FileChooserAction.OPEN)
        chooser.add_button("Annulla", Gtk.ResponseType.CANCEL)
        chooser.add_button("Associa con accesso Full", Gtk.ResponseType.ACCEPT)
        chooser.set_response_sensitive(Gtk.ResponseType.ACCEPT, False)
        file_filter = Gtk.FileFilter()
        file_filter.set_name("Ticket Vincula (*.json)")
        file_filter.add_pattern("*.json")
        chooser.add_filter(file_filter)
        details = label("Seleziona il ticket consegnato dal controller.")
        details.set_line_wrap(True)
        details.show()
        chooser.set_extra_widget(details)
        previews = {}

        def preview(*_args):
            selected = chooser.get_filename()
            previews.clear()
            message = "Seleziona il ticket consegnato dal controller."
            if selected:
                try:
                    ticket, controllers = node_catalog.professional_ticket(selected)
                    previews[selected] = ticket
                    message = ("\n".join(controllers) + "\n\n"
                               "Con accesso Full, i controller elencati possono eseguire programmi "
                               "con i permessi di questo account.")
                except node_catalog.CatalogError as error:
                    message = str(error)
            details.set_text(message)
            chooser.set_response_sensitive(Gtk.ResponseType.ACCEPT, bool(previews))

        chooser.connect("selection-changed", preview)
        response = chooser.run()
        approved = previews.get(chooser.get_filename()) if response == Gtk.ResponseType.ACCEPT else None
        chooser.destroy()
        if approved is None:
            return
        self.saving = True
        self.input_controls(False)
        self.status.set_text("Associazione Professional in corso…")

        def finish(message):
            if self.owner.node_editor is self:
                self.show_result(message)

        def work():
            try:
                message = node_catalog.join_professional(approved)
            except node_catalog.CatalogError as error:
                message = str(error)
            GLib.idle_add(finish, message)

        Thread(target=work, daemon=True).start()


class NodeCheckEditor(Gtk.Window):
    CHECKS = (("ssh", "SSH autenticato"), ("identity", "UUID persistente"), ("helper", "Helper su disco"),
              ("policy", "Permessi osservati"), ("worker", "Worker autonomo"), ("desktop", "Desktop"))

    def __init__(self, owner, node):
        super().__init__(title=NODE_CHECK_LABEL)
        self.owner, self.node_id = owner, node["id"]
        self.alive, self.running = True, False
        self.request_revision = None
        self.origin_id = None
        self.values = {}
        self.get_style_context().add_class("dock")
        self.set_transient_for(owner)
        self.set_destroy_with_parent(True)
        self.set_default_size(680, 610)
        self.connect("destroy", self.closed)
        body = vertical(12)
        body.set_border_width(18)
        self.add(body)
        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        content = vertical(12)
        scroll.add(content)
        add(body, scroll, True)
        identity = label(f'{node["label"]}\nUUID {self.node_id}', "muted")
        identity.set_line_wrap(True)
        identity.set_selectable(True)
        add(content, identity)
        for key, caption in self.CHECKS:
            row = card(caption)
            value = label("Non verificato")
            value.set_line_wrap(True)
            value.set_selectable(True)
            add(row, value)
            add(content, row)
            self.values[key] = value
        self.metadata = label("Nessuna verifica eseguita.", "muted")
        self.metadata.set_line_wrap(True)
        self.metadata.set_selectable(True)
        add(content, self.metadata)
        self.message = label("La presenza dell’helper non prova l’avvio del servizio.\n"
                             "Worker senza sessione grafica e desktop richiedono collaudi separati.", "muted")
        self.message.set_line_wrap(True)
        add(body, self.message)
        actions = Gtk.Box(spacing=8)
        add(actions, action_button("Chiudi", lambda *_: self.close()))
        self.check_button = action_button(NODE_CHECK_LABEL, self.submit, True)
        add(actions, self.check_button)
        add(body, actions)

    def closed(self, *_):
        self.alive = False
        if self.owner.node_check_editor is self:
            self.owner.node_check_editor = None

    @staticmethod
    def description(name, check):
        state = check.get("state")
        if check.get("reason") == "termination_unconfirmed":
            return "Arresto della verifica non confermato"
        descriptions = {
            ("ssh", "authenticated"): "Autenticazione SSH riuscita",
            ("ssh", "failed"): "Autenticazione o collegamento SSH non riusciti",
            ("identity", "match"): "UUID persistente corrispondente",
            ("identity", "mismatch"): "UUID diverso: identità del nodo non confermata",
            ("identity", "ambiguous"): "Identità ambigua: verifica la configurazione del destinatario",
            ("identity", "unavailable"): "UUID persistente non disponibile",
            ("helper", "compatible_on_disk"): "Helper compatibile su disco; avvio del servizio non provato",
            ("helper", "missing"): "Helper non presente",
            ("helper", "unverified"): "Compatibilità dell’helper non verificata",
            ("worker", "unverified"): "Servizio autonomo non verificato",
            ("desktop", "unchecked"): "Consensi e sessione desktop non verificati",
            ("desktop", "verified"): "Runtime desktop e supervisore verificati. Il consenso grafico si controlla all’avvio del gruppo.",
            ("desktop", "not_installed"): "Componente desktop da installare sul nodo.",
            ("desktop", "requires_update"): "Aggiorna Vincula Core sul nodo per la verifica desktop.",
            ("desktop", "unavailable"): "Verifica la sessione grafica, il componente desktop e l’eventuale gruppo già attivo.",
        }
        if name == "ssh" and check.get("reason") == "local_node":
            return "Nodo locale: SSH non necessario"
        if name == "ssh" and check.get("reason") == "legacy_route_requires_explicit":
            return "Profilo precedente: configura una rotta SSH esplicita"
        if name == "policy" and state == "observed":
            mode = {"full": "Accesso completo", "ask": "Richiede approvazione"}.get(check.get("mode"), "Profilo non riconosciuto")
            native = check.get("native_enabled")
            if native is True:
                execution = "abilitata"
            elif native is False:
                execution = "disabilitata"
            else:
                execution = "non verificata"
            return f"{mode}; esecuzione generale {execution}"
        return descriptions.get((name, state), "Non verificato")

    def submit(self, *_):
        if not self.alive or self.running:
            return
        if self.owner.nodes_busy:
            self.message.set_text("Attendi il completamento dell’operazione sul catalogo.")
            return
        snapshot = self.owner.nodes_snapshot
        registry = snapshot.get("registry") if snapshot else None
        if not registry or not any(node["id"] == self.node_id for node in registry["nodes"]):
            self.message.set_text("Il nodo non è più nel catalogo. Aggiorna l’elenco.")
            return
        self.request_revision, self.origin_id = snapshot["revision"], registry["local"]
        self.running = True
        self.check_button.set_sensitive(False)
        for value in self.values.values():
            value.set_text("In attesa della verifica")
        self.metadata.set_text(f"Revisione richiesta {self.request_revision[:12]}")
        self.message.set_text("Verifica in corso. Puoi chiudere questa finestra; lo stop della condivisione resta disponibile.")
        self.owner.catalog_request({"action": "enrollment_check", "node_id": self.node_id,
                                    "expected_revision": self.request_revision}, self.finished, self.failed)

    def failed(self, error):
        if not self.alive:
            return
        self.running = False
        self.check_button.set_sensitive(True)
        for value in self.values.values():
            value.set_text("Verifica non conclusa")
        if isinstance(error, str) and "75 secondi" in error:
            self.message.set_text("La verifica non ha risposto entro 75 secondi. Riprova; i permessi restano invariati.")
        elif isinstance(error, str) and ("node_probe.py" in error or "node_enrollment.py" in error):
            self.message.set_text("Aggiorna il runtime Vincula per abilitare la verifica del nodo. Il catalogo manuale resta disponibile.")
        else:
            self.message.set_text("Verifica non conclusa. Il catalogo può essere cambiato oppure il runtime richiede un aggiornamento. "
                                  "Aggiorna l’elenco e riprova; i permessi restano invariati.")

    def finished(self, reply):
        if not self.alive:
            return
        result = reply.get("node_check", {})
        if (not isinstance(result, dict) or result.get("node_id") != self.node_id or result.get("origin_id") != self.origin_id
                or result.get("revision") != self.request_revision or reply.get("revision") != self.request_revision):
            self.failed(None)
            return
        self.running = False
        self.check_button.set_sensitive(True)
        checks = result.get("checks", {})
        if not isinstance(checks, dict) or any(not isinstance(checks.get(key), dict) for key, _ in self.CHECKS):
            self.failed(None)
            return
        for key, _caption in self.CHECKS:
            self.values[key].set_text(self.description(key, checks.get(key, {})))
        try:
            checked_at = datetime.fromisoformat(result["checked_at"].replace("Z", "+00:00")).astimezone().strftime("%d/%m/%Y %H:%M:%S")
        except (KeyError, TypeError, ValueError, AttributeError):
            checked_at = "Data non disponibile"
        digest = result.get("route_digest", "")
        route = digest[:12] if isinstance(digest, str) and len(digest) == 64 and all(c in "0123456789abcdef" for c in digest) else "non disponibile"
        self.metadata.set_text(f"Revisione {self.request_revision[:12]} · Rotta {route}\nVerificato il {checked_at}")
        self.message.set_text("Resoconto di questa identità e rotta. Permessi invariati.\n"
                              "Helper su disco, servizio autonomo e desktop sono verifiche distinte.")


class InvitationEditor(Gtk.Window):
    """Public enrollment documents and credentials belonging to this computer."""

    def __init__(self, owner, invitation=None):
        super().__init__(title="Importa invito" if invitation else "Esporta invito")
        self.owner, self.invitation = owner, invitation
        self.revision = owner.nodes_snapshot["revision"]
        self.operation_id = str(uuid4())
        self.setup_plan = None
        self.saving = False
        self.fields, self.endpoints = {}, []
        self.get_style_context().add_class("dock")
        self.set_transient_for(owner)
        self.set_destroy_with_parent(True)
        self.set_default_size(680, 690)
        self.connect("delete-event", lambda *_: self.saving)
        self.connect("destroy", lambda *_: setattr(owner, "invitation_editor", None))
        body = vertical(12)
        body.set_border_width(18)
        self.add(body)
        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        self.form = vertical(10)
        scroll.add(self.form)
        add(body, scroll, True)
        registry = owner.nodes_snapshot["registry"]
        if invitation:
            node, key = invitation["node"], invitation["ssh_host_key"]
            self.note(f'{node["label"]} · {node["family"]}\nUUID {node["id"]}\n'
                      f'Impronta host SSH\n{key["fingerprint"]}')
            self.endpoint = Gtk.ComboBoxText()
            for index, endpoint in enumerate(invitation["endpoints"]):
                self.endpoint.append(str(index), f'{endpoint["user"]}@{endpoint["host"]}:{endpoint["port"]}'
                                     f' · {endpoint.get("network", "")}')
            self.endpoint.set_active(0)
            self.endpoint.get_cells()[0].set_property("ellipsize", Pango.EllipsizeMode.END)
            self.endpoint.get_cells()[0].set_property("max-width-chars", 60)
            add(self.form, label("Indirizzo da usare da questo PC"))
            add(self.form, self.endpoint)
            identities = {tuple(node.get("ssh", {}).get(key, "") for key in
                                ("identity_file", "identity_agent", "bind_address"))
                          for node in registry["nodes"] if node.get("ssh", {}).get("identity_file")}
            identity = next(iter(identities)) if len(identities) == 1 else ("", "", "")
            self.field("identity_file", "Identità SSH locale (percorso, contenuto mai letto)", identity[0], browse=True)
            self.field("identity_agent", "Socket agent locale (facoltativo)", identity[1])
            self.field("bind_address", "Indirizzo locale di partenza (facoltativo)", identity[2])
            self.note("Con un socket agent usa il selettore pubblico .pub della tua identità. "
                      "La chiave pubblica di questa origine deve essere autorizzata sul nuovo PC.")
            add(self.form, label("Profilo richiesto al proprietario del nuovo PC"))
            self.profile = Gtk.ComboBoxText()
            self.profile.append("ask", "Richiedi approvazione")
            self.profile.append("full", "Accesso completo preautorizzato")
            self.profile.set_active_id("ask")
            add(self.form, self.profile)
            self.note("La richiesta del profilo viene inclusa nel piano. I permessi si applicano sul nuovo PC; "
                      "la registrazione da qui non li modifica.")
            self.verified = Gtk.CheckButton(label="Ho confrontato l’impronta sul nuovo PC")
            self.verified.get_child().set_line_wrap(True)
            self.verified.get_child().set_max_width_chars(55)
            self.verified.connect("toggled", lambda *_: self.submit_button.set_sensitive(self.verified.get_active()))
            add(self.form, self.verified)
        else:
            local = next(node for node in registry["nodes"] if node["id"] == registry["local"])
            self.note(f'Invito pubblico di {local["label"]}\nUUID persistente {local["id"]}\n'
                      "Indica gli indirizzi raggiungibili e la chiave host pubblica del listener SSH effettivo.")
            self.endpoint_box = vertical(12)
            add(self.form, self.endpoint_box)
            self.add_endpoint()
            add(self.form, action_button("Aggiungi indirizzo", lambda *_: self.add_endpoint()))
            self.field("public_host_key", "Chiave host SSH pubblica (.pub)", browse=True, public=True)
            self.note("Solo dati pubblici. Non esporta credenziali, non configura SSH, worker o desktop.")
        self.message = label("La registrazione lascia SSH, runtime e desktop da verificare.", "muted")
        self.message.set_line_wrap(True)
        add(body, self.message)
        actions = Gtk.Box(spacing=9)
        add(actions, action_button("Chiudi", lambda *_: self.close()))
        self.submit_button = action_button("Prepara aggiunta" if invitation else "Genera e salva invito", self.submit, True)
        self.submit_button.set_sensitive(invitation is None)
        add(actions, self.submit_button)
        if invitation:
            self.node_check_button = action_button(NODE_CHECK_LABEL, lambda *_: owner.edit_node_check(invitation["node"]["id"]))
            self.node_check_button.set_sensitive(False)
            add(actions, self.node_check_button)
        add(body, actions)

    def note(self, text):
        widget = label(text, "muted")
        widget.set_line_wrap(True)
        widget.set_selectable(True)
        add(self.form, widget)

    def field(self, key, caption, value="", *, browse=False, public=False):
        add(self.form, label(caption))
        row = Gtk.Box(spacing=8)
        entry = Gtk.Entry(text=value)
        add(row, entry, True)
        if browse:
            def choose(*_):
                dialog = Gtk.FileChooserNative.new(caption, self, Gtk.FileChooserAction.OPEN, "Seleziona", "Annulla")
                if public:
                    file_filter = Gtk.FileFilter()
                    file_filter.set_name("Chiavi pubbliche SSH (*.pub)")
                    file_filter.add_pattern("*.pub")
                    dialog.add_filter(file_filter)
                if dialog.run() == Gtk.ResponseType.ACCEPT:
                    entry.set_text(dialog.get_filename())
                dialog.destroy()
            add(row, action_button("Sfoglia…", choose))
        add(self.form, row)
        self.fields[key] = entry

    def add_endpoint(self):
        group = card(f"Indirizzo {len(self.endpoints) + 1}")
        grid = Gtk.Grid(column_spacing=10, row_spacing=7)
        fields = {}
        for index, (key, caption, default) in enumerate((("host", "Host / IP", ""), ("user", "Utente SSH", ""),
                                                       ("port", "Porta", "22"), ("network", "Rete", ""))):
            grid.attach(label(caption), 0, index, 1, 1)
            entry = Gtk.Entry(text=default)
            entry.set_hexpand(True)
            grid.attach(entry, 1, index, 1, 1)
            fields[key] = entry
        add(group, grid)
        add(self.endpoint_box, group)
        self.endpoints.append(fields)
        group.show_all()

    def submit(self, *_):
        if self.saving or self.owner.nodes_busy:
            return
        try:
            if self.invitation:
                if not self.verified.get_active():
                    return
                if self.setup_plan is not None:
                    payload = {"action": "setup_apply", "plan": self.setup_plan["plan"],
                               "expected_plan_sha256": self.setup_plan["plan_sha256"]}
                else:
                    connection = {key: entry.get_text().strip() for key, entry in self.fields.items() if entry.get_text().strip()}
                    if not connection.get("identity_file"):
                        raise ValueError("Indica il percorso dell’identità SSH locale.")
                    payload = {"action": "setup_plan", "operation_id": self.operation_id, "invitation": self.invitation,
                               "expected_revision": self.revision, "expected_fingerprint": self.invitation["ssh_host_key"]["fingerprint"],
                               "endpoint_index": self.endpoint.get_active(), "local_connection": connection,
                               "requested_profile": self.profile.get_active_id(), "authorized_roots": []}
            else:
                endpoints = []
                for fields in self.endpoints:
                    endpoint = {key: entry.get_text().strip() for key, entry in fields.items()}
                    endpoint["port"] = int(endpoint["port"])
                    endpoints.append(endpoint)
                public_key = node_catalog.read_public_text(self.fields["public_host_key"].get_text(), 8192, host_key=True)
                payload = {"action": "enrollment_export", "endpoints": endpoints, "public_host_key": public_key}
        except (OSError, ValueError, node_catalog.CatalogError) as error:
            self.message.set_text(str(error))
            return
        self.saving = True
        self.form.set_sensitive(False)
        self.submit_button.set_sensitive(False)
        self.message.set_text("Validazione dell’invito…")
        self.owner.catalog_request(payload, self.finished, self.failed)

    def failed(self, error):
        self.saving = False
        self.form.set_sensitive(self.setup_plan is None)
        self.submit_button.set_sensitive(not self.invitation or self.verified.get_active())
        self.message.set_text(error)

    def finished(self, reply):
        self.saving = False
        if self.invitation:
            if reply.get("state") == "planned":
                self.setup_plan = reply
                profile = "accesso completo" if self.profile.get_active_id() == "full" else "richiedi approvazione"
                alternate = reply.get("alternate_network")
                network = f"Rete alternativa · {alternate}\n" if alternate else ""
                self.message.set_text("Il piano registra il nodo e verifica SSH e runtime.\n"
                                      f"{network}Profilo richiesto · {profile}\n"
                                      "Permessi sul nuovo PC, worker e desktop restano da completare.")
                self.submit_button.set_label("Registra e verifica")
                self.submit_button.set_sensitive(True)
                return
            self._finish_registration(reply)
            return
        dialog = Gtk.FileChooserNative.new("Salva invito pubblico", self, Gtk.FileChooserAction.SAVE, "Salva", "Annulla")
        dialog.set_current_name("vincula-invito.json")
        dialog.set_do_overwrite_confirmation(True)
        try:
            if dialog.run() == Gtk.ResponseType.ACCEPT:
                Path(dialog.get_filename()).write_text(json.dumps(reply["invitation"], ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                self.message.set_text("Invito pubblico salvato. Confronta l’impronta sul PC che lo importerà.")
            else:
                self.message.set_text("Invito validato; salvataggio annullato.")
        except OSError as error:
            self.message.set_text("Impossibile salvare l’invito: " + str(error))
        finally:
            dialog.destroy()
            self.form.set_sensitive(True)
            self.submit_button.set_sensitive(True)

    def _finish_registration(self, reply):
        steps = reply.get("remaining_steps", reply.get("next_steps", []))
        details = "\n".join(str(step) for step in steps) if isinstance(steps, list) else str(steps)
        if "stages" in reply:
            details = ("Sul nuovo PC: autorizza il collegamento e configura runtime e profilo.\n"
                       "Verifica il worker con un lavoro autorizzato.\n"
                       "Per mouse e tastiera, completa il gruppo e il consenso desktop.")
        stage_labels = {"registry": "Registro", "ssh": "SSH", "identity": "Identità", "runtime": "Runtime",
                        "worker": "Worker", "permissions": "Permessi", "desktop": "Desktop"}
        states = {"registered": "registrato", "authenticated": "autenticato", "match": "verificata",
                  "compatible_on_disk": "helper compatibili su disco",
                  "unchecked": "da verificare", "unverified": "non verificato",
                  "mismatch": "UUID diverso: identità non confermata", "ambiguous": "identità discordante",
                  "unavailable": "non disponibile", "missing": "non presente",
                  "requires_destination_owner": "da configurare sul nuovo PC", "failed": "non riuscito"}
        stages = reply.get("stages", {})
        observations = "\n".join(f"{caption}: {states.get(stages.get(key, {}).get('state'), 'da verificare')}"
                                  for key, caption in stage_labels.items()) if stages else ""
        self.message.set_text("Nodo registrato. " + ("Verifica completata; consulta le fasi del piano.\n"
                              if reply.get("state") == "checked" else "Configurazione ancora da completare.\n")
                              + observations + "\n" + details)
        self.owner.nodes_status.set_text("Nodo registrato; collegamento, runtime e desktop da verificare.")
        self.node_check_button.set_sensitive(True)


class DesktopEditor(Gtk.Window):
    def __init__(self, owner, node_id=None, draft=None):
        super().__init__(title="Configura gruppo di schermi")
        self.owner = owner
        registry = owner.nodes_snapshot["registry"]
        self.revision = owner.nodes_snapshot["revision"]
        self.saved_profile = registry.get("desktop")
        self.saving = False
        self.members = []
        self.adjusting = False
        self.names = {node["id"]: node["label"] for node in registry["nodes"]}
        self.get_style_context().add_class("dock")
        self.set_transient_for(owner)
        self.set_destroy_with_parent(True)
        self.set_default_size(820, 740)
        self.set_size_request(640, 510)
        self.connect("delete-event", lambda *_args: self.saving)
        self.connect("destroy", lambda *_args: setattr(owner, "desktop_editor", None))
        outer = vertical(10)
        outer.set_border_width(18)
        self.add(outer)
        viewport = Gtk.ScrolledWindow()
        viewport.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        self.form = body = vertical(12)
        viewport.add(body)
        add(outer, viewport, True)
        guide = label("Scegli il PC con mouse e tastiera. Celle adiacenti: X verso destra, Y verso il basso.\n"
                      "Ogni PC rappresenta il suo desktop logico. Il salvataggio non avvia la condivisione.", "muted")
        guide.set_line_wrap(True)
        add(body, guide)
        profile = draft if draft is not None else self.saved_profile
        if profile is None:
            local = registry["local"]
            profile = {"primary": local, "clipboard": True, "members": [{"node_id": local, "x": 0, "y": 0}]}
            target = next((node for node in registry["nodes"] if node["id"] == node_id), None)
            if target is not None and node_id != local and target["family"] == "windows":
                profile["primary"] = node_id
                profile["members"].append({"node_id": node_id, "x": 1, "y": 0})
        positions = {member["node_id"]: member for member in profile["members"]}
        self.primary = Gtk.ComboBoxText()
        for node in registry["nodes"]:
            self.primary.append(node["id"], node["label"] + " · " + node["id"][:8])
        for cell in self.primary.get_cells():
            cell.set_property("ellipsize", Pango.EllipsizeMode.END)
            cell.set_property("max-width-chars", 28)
        self.primary.set_active_id(profile["primary"])
        self.current_primary = profile["primary"]
        add(body, label("Principale (mouse e tastiera collegati qui)"))
        add(body, self.primary)
        self.clipboard = Gtk.CheckButton(label="Condividi gli appunti tra i membri")
        self.clipboard.set_active(profile["clipboard"])
        add(body, self.clipboard)
        add(body, label("Computer inclusi nel gruppo", "card-title"))
        member_list = vertical(4)
        add(body, member_list)
        grid = Gtk.Grid(column_spacing=10, row_spacing=8)
        grid.set_hexpand(True)
        for column, caption in enumerate(("Computer", "X", "Y")):
            grid.attach(label(caption, "muted"), column, 0, 1, 1)
        for row, node in enumerate(registry["nodes"], 1):
            position = positions.get(node["id"])
            selected = Gtk.CheckButton(label=node["label"] + " · " + node["id"][:8])
            selected.set_active(position is not None)
            selected.set_tooltip_text(node["label"] + "\n" + node["id"])
            selected.get_child().set_ellipsize(Pango.EllipsizeMode.END)
            add(member_list, selected)
            name = label(node["label"])
            name.set_ellipsize(Pango.EllipsizeMode.END)
            name.set_hexpand(True)
            grid.attach(name, 0, row, 1, 1)
            coordinates = []
            for column, axis in enumerate(("x", "y"), 1):
                entry = Gtk.Entry(text=str(position[axis] if position else 0), width_chars=6)
                entry.set_hexpand(False)
                grid.attach(entry, column, row, 1, 1)
                coordinates.append(entry)
            self.members.append((node["id"], selected, *coordinates))
        add(body, label("Disposizione degli schermi · anteprima", "card-title"))
        move_row = Gtk.FlowBox(selection_mode=Gtk.SelectionMode.NONE, homogeneous=False,
                               min_children_per_line=1, max_children_per_line=6)
        move_row.set_column_spacing(6)
        move_row.set_row_spacing(6)
        self.screen_choice = Gtk.ComboBoxText()
        for node in registry["nodes"]:
            self.screen_choice.append(node["id"], node["label"])
        for cell in self.screen_choice.get_cells():
            cell.set_property("ellipsize", Pango.EllipsizeMode.END)
            cell.set_property("max-width-chars", 24)
        self.screen_choice.set_active_id(profile["primary"])
        move_row.add(self.screen_choice)
        self.move_buttons = []
        for caption, dx, dy in (("←", -1, 0), ("→", 1, 0), ("↑", 0, -1), ("↓", 0, 1)):
            button = action_button(caption, lambda *_args, x=dx, y=dy: self.move_screen(x, y))
            button.set_tooltip_text("Sposta lo schermo selezionato. Una cella occupata scambia i due schermi.")
            self.move_buttons.append(button)
            move_row.add(button)
        add(body, move_row)
        self.map_grid = Gtk.Grid(column_spacing=10, row_spacing=10, halign=Gtk.Align.START,
                                 valign=Gtk.Align.START)
        map_scroll = Gtk.ScrolledWindow()
        map_scroll.set_min_content_height(170)
        map_scroll.add(self.map_grid)
        add(body, map_scroll)
        self.map_status = label("", "muted")
        self.map_status.set_line_wrap(True)
        add(body, self.map_status)
        advanced = Gtk.Expander(label="Coordinate avanzate")
        advanced.add(grid)
        add(body, advanced)
        self.preview = Gtk.TextView(editable=False, cursor_visible=False, monospace=True)
        self.preview.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        result_scroll = Gtk.ScrolledWindow()
        result_scroll.set_min_content_height(150)
        result_scroll.add(self.preview)
        details = Gtk.Expander(label="Dettagli della verifica")
        details.add(result_scroll)
        add(body, details)
        self.message = label("Anteprima e controlli locali; accesso remoto e TLS restano da verificare.", "muted")
        self.message.set_line_wrap(True)
        add(outer, self.message)
        actions = Gtk.FlowBox(selection_mode=Gtk.SelectionMode.NONE, homogeneous=False,
                             min_children_per_line=1, max_children_per_line=4)
        actions.set_column_spacing(6)
        actions.set_row_spacing(6)
        self.buttons = [action_button("Anteprima", lambda *_: self.submit("desktop_preview"), True),
                        action_button("Salva layout", lambda *_: self.submit("desktop")),
                        action_button("Rimuovi layout", lambda *_: self.submit("desktop", clear=True)),
                        action_button("Chiudi", lambda *_: self.destroy())]
        for button in self.buttons:
            actions.add(button)
        add(outer, actions)
        for identity, selected, x, y in self.members:
            selected.connect("toggled", lambda widget, node=identity: self.select_member(node))
            x.connect("changed", lambda *_: self.update_map())
            y.connect("changed", lambda *_: self.update_map())
        self.primary.connect("changed", self.change_primary)
        self.screen_choice.connect("changed", lambda *_: self.update_map())
        self.update_map()
        if node_id is not None:
            self.include_node(node_id)

    def include_node(self, node_id):
        if self.saving:
            return
        member = next((row for row in self.members if row[0] == node_id), None)
        if member is None:
            self.message.set_text("Salva o chiudi questo layout prima di aggiungere il nuovo nodo.")
            return
        if not member[1].get_active():
            member[1].set_active(True)
        if member[1].get_active():
            self.screen_choice.set_active_id(node_id)

    def free_position(self, excluded):
        occupied = set()
        for node_id, selected, x, y in self.members:
            if node_id != excluded and selected.get_active():
                occupied.add((int(x.get_text()), int(y.get_text())))
        if not occupied:
            return 0, 0
        for x, y in sorted(occupied, key=lambda point: (point[1], point[0])):
            for dx, dy in ((1, 0), (-1, 0), (0, 1), (0, -1)):
                if (x + dx, y + dy) not in occupied:
                    return x + dx, y + dy

    def select_member(self, identity):
        if self.adjusting:
            return
        member = next(row for row in self.members if row[0] == identity)
        if member[1].get_active():
            try:
                x, y = self.free_position(identity)
            except ValueError:
                member[1].set_active(False)
                self.message.set_text("Correggi le coordinate prima di aggiungere uno schermo.")
                return
            self.adjusting = True
            member[2].set_text(str(x))
            member[3].set_text(str(y))
            self.adjusting = False
            self.screen_choice.set_active_id(identity)
        self.update_map()

    def change_primary(self, *_args):
        identity = self.primary.get_active_id()
        for node_id, selected, _x, _y in self.members:
            if node_id == identity and not selected.get_active():
                selected.set_active(True)
                if not selected.get_active():
                    self.primary.set_active_id(self.current_primary)
                    return
        self.current_primary = identity
        self.update_map()

    def move_screen(self, dx, dy):
        try:
            profile = self.profile()
        except ValueError as error:
            self.message.set_text(str(error))
            return
        identity = self.screen_choice.get_active_id()
        position = next((entry for entry in profile["members"] if entry["node_id"] == identity), None)
        if position is None:
            return
        target = position["x"] + dx, position["y"] + dy
        other = next((entry["node_id"] for entry in profile["members"]
                      if (entry["x"], entry["y"]) == target), None)
        self.adjusting = True
        for node_id, _selected, x, y in self.members:
            if node_id == identity:
                x.set_text(str(target[0]))
                y.set_text(str(target[1]))
            elif node_id == other:
                x.set_text(str(position["x"]))
                y.set_text(str(position["y"]))
        self.adjusting = False
        self.update_map()

    def update_map(self):
        if self.adjusting:
            return
        for child in self.map_grid.get_children():
            child.destroy()
        primary = self.primary.get_active_id()
        self.primary.set_tooltip_text(self.names.get(primary, ""))
        self.screen_choice.set_tooltip_text(self.names.get(self.screen_choice.get_active_id(), ""))
        for node_id, selected, x, y in self.members:
            selected.set_sensitive(node_id != primary)
            x.set_sensitive(selected.get_active())
            y.set_sensitive(selected.get_active())
        try:
            profile = self.profile()
        except ValueError as error:
            self.map_status.set_text(str(error))
            return
        members = profile["members"]
        chosen = any(item["node_id"] == self.screen_choice.get_active_id() for item in members)
        for button in self.move_buttons:
            button.set_sensitive(chosen)
        if not members:
            self.map_status.set_text("Seleziona almeno un computer per comporre il gruppo.")
            return
        positions = {(item["x"], item["y"]) for item in members}
        left, top = min(x for x, _ in positions), min(y for _, y in positions)
        duplicate = len(positions) != len(members)
        distant = max(x for x, _ in positions) - left > 64 or max(y for _, y in positions) - top > 64
        reached, pending = set(), [next(iter(positions))]
        while pending:
            point = pending.pop()
            if point not in reached:
                reached.add(point)
                pending.extend(neighbor for neighbor in ((point[0] - 1, point[1]), (point[0] + 1, point[1]),
                                                        (point[0], point[1] - 1), (point[0], point[1] + 1))
                               if neighbor in positions)
        for index, item in enumerate(members):
            panel = card(self.names[item["node_id"]])
            panel.set_size_request(175, 90)
            title = panel.get_children()[0]
            title.set_max_width_chars(23)
            title.set_ellipsize(Pango.EllipsizeMode.END)
            title.set_tooltip_text(self.names[item["node_id"]])
            if item["node_id"] == primary:
                panel.get_style_context().add_class("screen-primary")
            add(panel, label("PC principale" if item["node_id"] == primary else "Schermo secondario", "hero-meta"))
            add(panel, label(f'X {item["x"]} · Y {item["y"]}', "muted"))
            column, row = (0, index) if duplicate or distant else (item["x"] - left, item["y"] - top)
            self.map_grid.attach(panel, column, row, 1, 1)
        if duplicate:
            note = "Due schermi occupano la stessa cella. Correggi la posizione prima di salvare."
        elif distant or len(reached) != len(positions):
            note = "Il gruppo ha un vuoto: avvicina gli schermi lungo un lato prima di salvare."
        else:
            note = "Anteprima della disposizione. Le frecce spostano il PC selezionato o scambiano una cella occupata."
        self.map_status.set_text(note)
        self.map_grid.show_all()

    def profile(self):
        members = []
        for node_id, selected, x, y in self.members:
            if selected.get_active():
                try:
                    members.append({"node_id": node_id, "x": int(x.get_text()), "y": int(y.get_text())})
                except ValueError:
                    raise ValueError("Le coordinate X e Y devono essere numeri interi.") from None
        return {"primary": self.primary.get_active_id(), "members": members, "clipboard": self.clipboard.get_active()}

    def finished(self, reply=None, error=None):
        self.saving = False
        self.form.set_sensitive(True)
        for button in self.buttons:
            button.set_sensitive(True)
        if error:
            self.message.set_text(error)
        elif reply and "desktop_preview" in reply:
            result = reply["desktop_preview"]
            lines = [result["preflight"]["summary"], ""]
            nodes = {node["id"]: node["label"] for node in reply["registry"]["nodes"]}
            for check in result["preflight"]["checks"]:
                lines.append(f'[{check["status"]}] {nodes.get(check["node_id"], "Vincula")}: {check["message"]}')
            lines.extend(("", "LAYOUT DESKFLOW", result["layout"], "OPZIONI PREVISTE (non avviabili)",
                          json.dumps(result["server_options"], ensure_ascii=False, indent=2)))
            self.preview.get_buffer().set_text("\n".join(lines))
            self.message.set_text("Layout valido. Condivisione multinodo non attiva: consulta i prerequisiti sopra.")
        else:
            self.destroy()

    def submit(self, action, clear=False):
        if self.saving or self.owner.nodes_busy:
            return
        try:
            profile = None if clear else self.profile()
        except ValueError as error:
            self.message.set_text(str(error))
            return
        self.saving = True
        self.form.set_sensitive(False)
        for button in self.buttons:
            button.set_sensitive(False)
        self.owner.catalog_request({"action": action, "desktop": profile, "expected_revision": self.revision},
                                   success=lambda reply: self.finished(reply=reply), failure=lambda error: self.finished(error=error))


class DockWindow(Gtk.ApplicationWindow):
    def __init__(self, app):
        super().__init__(application=app, title="Windows Dock")
        self.get_style_context().add_class("dock")
        self.set_default_size(860, 730)
        self.set_size_request(660, 510)
        self.connect("delete-event", self.on_close)
        self.busy = False
        self.close_pending = False
        self.remote_stop = None
        self.remote_mode = None
        self.group_session = None
        self.group_uncertain = False
        self.nodes_busy = False
        self.nodes_loaded = False
        self.nodes_snapshot = None
        self.node_access_target = None
        self.node_access_result = None
        self.node_access_loaded = False
        self.node_access_running = False
        self.node_editor = None
        self.desktop_editor = None
        self.invitation_editor = None
        self.node_check_editor = None
        try:
            self.set_icon_from_file(str(Path(__file__).with_name("windows-dock-icon.png")))
        except GLib.Error:
            self.set_icon_name("computer")
        self.profile = PureWindowsPath(r"C:\Users\Admin")
        self.suggested_remote = ""

        root = vertical(0)
        self.add(root)
        add(root, self.build_header())

        self.content = Gtk.Stack(transition_type=Gtk.StackTransitionType.CROSSFADE)
        tabs = Gtk.StackSwitcher(stack=self.content, halign=Gtk.Align.START)
        tabs.get_style_context().add_class("navigation")
        tabs.set_margin_start(24)
        tabs.set_margin_end(24)
        tabs.set_margin_top(14)
        add(root, tabs)

        self.content.add_titled(self.status_page(), "status", "Stato")
        self.content.add_titled(self.transfer_page(), "files", "Trasferimenti")
        self.content.add_titled(self.script_page(), "scripts", "PowerShell")
        self.content.add_titled(self.input_page(), "input", "Mouse e tastiera")
        self.content.add_titled(self.nodes_page(), "nodes", "Nodi")
        self.content.connect("notify::visible-child-name", self.catalog_tab_changed)
        add(root, self.content, True)

        self.footer = label("Pronto", "footer")
        self.footer.set_selectable(True)
        self.footer.set_line_wrap(True)
        add(root, self.footer)

    def nodes_page(self):
        page = self.page("Catalogo dei computer")
        self.nodes_status = label("Aggiorna il catalogo per leggere i computer registrati.", "muted")
        self.nodes_status.set_line_wrap(True)
        add(page, self.nodes_status)
        self.node_store = Gtk.ListStore(str, str, str, str, object)
        self.node_list = Gtk.TreeView(model=self.node_store)
        self.node_list.set_headers_visible(True)
        self.node_list.set_tooltip_column(2)
        for index, title in enumerate(("Computer", "Sistema", "UUID", "Collegamento")):
            renderer = Gtk.CellRendererText(ellipsize=Pango.EllipsizeMode.END)
            column = Gtk.TreeViewColumn(title, renderer, text=index)
            column.set_resizable(True)
            column.set_sizing(Gtk.TreeViewColumnSizing.FIXED)
            column.set_fixed_width((170, 80, 180, 145)[index])
            column.set_min_width((100, 70, 120, 135)[index])
            column.set_expand(index in (0, 2))
            self.node_list.append_column(column)
        self.node_list.get_selection().connect("changed", lambda *_args: self.catalog_buttons())
        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        scroll.set_min_content_height(170)
        scroll.add(self.node_list)
        add(page, scroll, True)
        self.node_access_status = label("Accesso agente · Seleziona un nodo", "muted")
        self.node_access_status.set_line_wrap(True)
        add(page, self.node_access_status)
        self.node_access_controls = Gtk.Box(spacing=8, no_show_all=True)
        self.node_access_mode = Gtk.ComboBoxText()
        self.node_access_mode.append("ask", "Ask · Richiedi approvazione")
        self.node_access_mode.append("full", "Full · Accesso completo")
        self.node_access_mode.set_tooltip_text(
            "Full consente agli agenti autorizzati di operare senza conferme, entro i permessi configurati.")
        self.node_access_mode.get_accessible().set_name("Modalità di accesso agente")
        self.node_access_mode.connect("changed", lambda *_: self.sync_access_controls())
        self.node_access_apply = action_button("Applica", self.apply_node_access, True)
        add(self.node_access_controls, self.node_access_mode)
        add(self.node_access_controls, self.node_access_apply)
        self.node_access_mode.show()
        self.node_access_apply.show()
        add(page, self.node_access_controls)
        actions = Gtk.Box(spacing=8)
        self.add_device = action_button("Aggiungi dispositivo", self.open_device_window, True)
        self.node_reconnect = action_button("Rileva e riconnetti nodi",
                                            lambda *_args: self.catalog_request({"action": "reconnect"}))
        self.node_edit = action_button("Modifica", lambda *_args: self.edit_node(self.selected_node()))
        self.node_remove = action_button("Rimuovi", self.remove_node)
        self.node_refresh = action_button("Aggiorna", lambda *_args: self.catalog_request({"action": "list"}))
        for button in (self.add_device, self.node_reconnect, self.node_edit, self.node_remove, self.node_refresh):
            add(actions, button)
        add(page, actions)
        invitations = Gtk.Box(spacing=8)
        self.node_import = action_button("Importa invito", self.import_invitation)
        self.node_export = action_button("Esporta invito", lambda *_: self.edit_invitation())
        self.node_check = action_button(NODE_CHECK_LABEL, lambda *_: self.edit_node_check())
        add(invitations, self.node_import)
        add(invitations, self.node_export)
        add(invitations, self.node_check)
        add(page, invitations)
        self.node_desktop = action_button("Layout desktop e prerequisiti", self.edit_selected_desktop)
        add(page, self.node_desktop)
        guide = label("Per condividere mouse, tastiera e appunti usa «Avvia gruppo».", "muted")
        guide.set_line_wrap(True)
        add(page, guide)
        self.catalog_buttons()
        return page

    def catalog_tab_changed(self, *_args):
        if self.content.get_visible_child_name() == "nodes" and not self.nodes_loaded and not self.nodes_busy:
            self.catalog_request({"action": "list"})

    def selected_node(self):
        model, iterator = self.node_list.get_selection().get_selected()
        return model[iterator][4] if iterator is not None else None

    def catalog_buttons(self):
        selected = self.selected_node()
        available = self.nodes_snapshot is not None and not self.nodes_busy
        self.node_edit.set_sensitive(available and selected is not None)
        registry = self.nodes_snapshot["registry"] if self.nodes_snapshot else None
        self.node_remove.set_sensitive(available and selected is not None and registry is not None
                                       and selected["id"] != registry["local"])
        self.node_refresh.set_sensitive(not self.nodes_busy)
        self.node_reconnect.set_sensitive(not self.nodes_busy and self.group_session is None)
        self.node_list.set_sensitive(not self.nodes_busy)
        self.node_desktop.set_sensitive(available and registry is not None and self.group_session is None
                                        and not self.group_uncertain)
        self.node_desktop.set_label("Configura gruppo con questo nodo" if selected else "Layout desktop e prerequisiti")
        self.node_import.set_sensitive(available and registry is not None)
        self.node_export.set_sensitive(available and registry is not None)
        self.node_check.set_sensitive(available and registry is not None and selected is not None)
        self.input_group_button.set_sensitive(not self.nodes_busy and self.group_session is None
                                              and not self.group_uncertain)

        self.refresh_node_access()

    def refresh_node_access(self):
        selected = self.selected_node()
        target = (selected["id"], self.nodes_snapshot["revision"]) if selected and not self.nodes_busy else None
        if target != self.node_access_target:
            self.node_access_target = target
            self.node_access_result = None
            self.node_access_loaded = False
            text = "Lettura della modalità…" if target else "Seleziona un nodo"
            self.node_access_status.set_text("Accesso agente · " + text)
        self.sync_access_controls()
        if target and not self.node_access_loaded and not self.node_access_running and not self.close_pending:
            self.request_node_access({"action": "access_get", "node_id": target[0], "expected_revision": target[1]})

    def sync_access_controls(self):
        access = self.node_access_result
        local = bool(access and access["state_id"])
        self.node_access_controls.set_visible(local)
        self.node_access_mode.set_sensitive(not self.node_access_running)
        self.node_access_apply.set_sensitive(local and not self.node_access_running
                                            and self.node_access_mode.get_active_id() != access["mode"])

    def apply_node_access(self, *_args):
        access = self.node_access_result
        mode = self.node_access_mode.get_active_id()
        if (self.node_access_running or not access or not access["state_id"]
                or mode not in ("ask", "full") or mode == access["mode"]):
            return
        self.request_node_access({"action": "access_set", "node_id": access["node_id"],
                                  "expected_revision": access["revision"], "expected_mode": access["mode"],
                                  "expected_state_id": access["state_id"], "mode": mode})

    def request_node_access(self, payload):
        self.node_access_running = True
        self.sync_access_controls()
        target = self.node_access_target

        def work():
            try:
                access, error = node_catalog.request(payload)["access"], None
            except Exception as problem:
                access, error = None, str(problem)
            GLib.idle_add(self.finish_node_access, target, access, error)

        Thread(target=work, daemon=True).start()

    def finish_node_access(self, target, access, error):
        self.node_access_running = False
        if target == self.node_access_target:
            self.node_access_loaded = True
            self.node_access_result = access
            mode = access["mode"] if access else None
            if mode is None:
                self.node_access_mode.set_active(-1)
            else:
                self.node_access_mode.set_active_id(mode)
            self.node_access_status.set_text("Accesso agente · " + (error or {
                "ask": "Ask · Richiedi approvazione", "full": "Full · Accesso completo",
                None: "Modalità non disponibile",
            }[mode]))
        self.refresh_node_access()
        self.finish_close()
        return False

    def show_catalog(self, reply):
        previous = self.selected_node()
        self.nodes_snapshot = reply
        self.nodes_loaded = True
        self.node_store.clear()
        registry = reply["registry"]
        if registry is None:
            self.nodes_status.set_text("Profilo a due PC. Registra questo computer per creare il catalogo.")
            return
        reconnect = {row["id"]: row["state"] for row in reply.get("reconnect", ())}
        results = {"reachable": "Raggiungibile", "reconnected": "Riconnesso",
                   "unreachable": "Non raggiungibile", "manual": "Profilo SSH esistente"}
        local_iterator = None
        for node in registry["nodes"]:
            local = node["id"] == registry["local"]
            network = "Questo dispositivo" if local else node.get("ssh", {}).get("network", "")
            if not network:
                network = "Profilo SSH esistente" if node.get("legacy_route") else "SSH" if node.get("ssh") else "Da configurare"
            network = results.get(reconnect.get(node["id"]), network)
            alternate = node.get("ssh", {}).get("alternate")
            if not local and alternate:
                network += f" · alternativa {alternate['network']}"
            iterator = self.node_store.append([node["label"],
                                               "Windows" if node["family"] == "windows" else "Linux",
                                               node["id"], network, node])
            if local:
                local_iterator = iterator
            if previous and previous["id"] == node["id"]:
                self.node_list.get_selection().select_iter(iterator)
        if self.selected_node() is None and local_iterator is not None:
            self.node_list.get_selection().select_iter(local_iterator)
        self.nodes_status.set_text(reply.get("reconnect_message", f"{len(registry['nodes'])} computer nel catalogo."))

    def catalog_request(self, payload, success=None, failure=None):
        if self.nodes_busy:
            return
        self.nodes_busy = True
        self.nodes_status.set_text("Rilevamento dei nodi del catalogo…" if payload["action"] == "reconnect"
                                   else "Aggiornamento del catalogo…")
        self.catalog_buttons()

        def work():
            reply, error = None, None
            try:
                reply = node_catalog.request(payload)
            except Exception as problem:
                error = str(problem)
            GLib.idle_add(self.catalog_finished, reply, error, success, failure)

        Thread(target=work).start()

    def catalog_finished(self, reply, error, success, failure):
        self.nodes_busy = False
        if error:
            self.nodes_status.set_text(error)
            if failure:
                failure(error)
        else:
            if "registry" in reply:
                self.show_catalog(reply)
            else:
                self.nodes_status.set_text("Invito pubblico validato.")
            if success:
                success(reply)
        self.catalog_buttons()
        self.finish_close()
        return False

    def edit_node(self, node=None, join=False):
        if self.nodes_snapshot is None or self.nodes_busy:
            return
        if self.node_editor is not None:
            self.node_editor.present()
            return
        self.node_editor = NodeEditor(self, node)
        self.node_editor.show_all()
        if join:
            self.node_editor.join_professional()

    def open_device_window(self, *_):
        self.add_device.set_sensitive(False)

        def finish(reply, error):
            self.add_device.set_sensitive(True)
            if error:
                self.nodes_status.set_text(error)
            elif reply["selection"] == "manual":
                self.edit_node()
            elif reply["selection"] in {"pc", "join"} and not node_catalog.CORE_LAUNCHER.is_file():
                self.nodes_status.set_text("Installa il pacchetto Core locale per associare un PC con un ticket.")
            elif reply["selection"] == "join":
                self.edit_node(join=True)
            elif reply["selection"] == "pc":
                editor = ProfessionalPairEditor(self, reply.get("bind"))

                def paired(*_args):
                    if editor.active_node and editor.layout_requested:
                        self.configure_desktop_group(node_id=editor.active_node)
                    elif editor.active_node:
                        self.catalog_request({"action": "list"})

                editor.connect("destroy", paired)
                editor.show_all()
            return False

        def run():
            try:
                reply = node_catalog.device_window()
            except (OSError, node_catalog.CatalogError) as problem:
                GLib.idle_add(finish, None, str(problem))
            else:
                GLib.idle_add(finish, reply, None)

        Thread(target=run, daemon=True).start()

    def import_invitation(self, *_):
        if self.nodes_busy or not self.nodes_snapshot or not self.nodes_snapshot["registry"]:
            return
        if self.invitation_editor:
            self.invitation_editor.present()
            return
        dialog = Gtk.FileChooserNative.new("Apri invito pubblico Vincula", self, Gtk.FileChooserAction.OPEN, "Apri", "Annulla")
        file_filter = Gtk.FileFilter()
        file_filter.set_name("Inviti JSON (*.json)")
        file_filter.add_pattern("*.json")
        dialog.add_filter(file_filter)
        path = dialog.get_filename() if dialog.run() == Gtk.ResponseType.ACCEPT else None
        dialog.destroy()
        if path:
            try:
                raw = node_catalog.read_public_text(path, 32768)
            except (OSError, node_catalog.CatalogError) as error:
                self.nodes_status.set_text(str(error))
                return
            self.catalog_request({"action": "enrollment_preview", "invitation_text": raw},
                                 lambda reply: self.edit_invitation(reply["invitation"]))

    def edit_invitation(self, invitation=None):
        if self.nodes_busy or not self.nodes_snapshot or not self.nodes_snapshot["registry"]:
            return
        if self.invitation_editor:
            self.invitation_editor.present()
            return
        self.invitation_editor = InvitationEditor(self, invitation)
        self.invitation_editor.show_all()

    def edit_node_check(self, node_id=None):
        if self.nodes_busy or not self.nodes_snapshot or not self.nodes_snapshot["registry"]:
            return
        registry = self.nodes_snapshot["registry"]
        node = next((item for item in registry["nodes"] if item["id"] == node_id), None) if node_id else self.selected_node()
        if node is None:
            self.nodes_status.set_text("Seleziona un computer con UUID persistente nel catalogo.")
            return
        if self.node_check_editor:
            if self.node_check_editor.node_id == node["id"]:
                self.node_check_editor.present()
                self.node_check_editor.submit()
                return
            self.node_check_editor.destroy()
        self.node_check_editor = NodeCheckEditor(self, node)
        self.node_check_editor.show_all()
        self.node_check_editor.submit()

    def edit_selected_desktop(self, *_args):
        selected = self.selected_node()
        self.configure_desktop_group(node_id=selected["id"] if selected is not None else None)

    def edit_desktop(self, node_id=None):
        if self.close_pending:
            return
        if self.group_session is not None or self.group_uncertain:
            self.set_group_message(GROUP_LAYOUT_BUSY, "stopping")
            self.nodes_status.set_text(GROUP_LAYOUT_BUSY)
            return
        if self.nodes_busy or self.nodes_snapshot is None or self.nodes_snapshot["registry"] is None:
            return
        if node_id is not None and not any(node["id"] == node_id for node in self.nodes_snapshot["registry"]["nodes"]):
            self.nodes_status.set_text("Il nodo non è più nel catalogo.")
            return
        draft = None
        editor = self.desktop_editor
        if editor is not None:
            editor.present()
            if editor.revision == self.nodes_snapshot["revision"]:
                if node_id is not None:
                    editor.include_node(node_id)
                return
            registry = self.nodes_snapshot["registry"]
            if editor.saving:
                return
            if editor.saved_profile != registry.get("desktop"):
                editor.message.set_text("Il layout è cambiato. Riaprilo per caricare la disposizione salvata.")
                return
            try:
                draft = editor.profile()
            except ValueError as error:
                editor.message.set_text(str(error))
                return
            available = {node["id"] for node in registry["nodes"]}
            if draft["primary"] not in available or any(member["node_id"] not in available for member in draft["members"]):
                editor.message.set_text("Un membro della bozza è stato rimosso. Riapri il layout con il catalogo aggiornato.")
                return
            editor.destroy()
        self.desktop_editor = DesktopEditor(self, node_id, draft)
        self.desktop_editor.show_all()

    def configure_desktop_group(self, *_args, node_id=None):
        if self.group_session is not None or self.group_uncertain:
            self.set_group_message(GROUP_LAYOUT_BUSY, "stopping")
            self.nodes_status.set_text(GROUP_LAYOUT_BUSY)
            return
        if self.nodes_busy:
            return
        def loaded(reply):
            if self.close_pending:
                return
            if reply["registry"] is None:
                self.content.set_visible_child_name("nodes")
                self.nodes_status.set_text("Registra questo PC nel catalogo prima di configurare il gruppo di schermi.")
            else:
                self.edit_desktop(node_id)

        self.catalog_request({"action": "list"}, success=loaded)

    def set_group_message(self, message, state):
        self.group_status.set_text(message)
        style = self.group_status.get_style_context()
        for name in ("session-online", "session-waiting", "session-failed"):
            style.remove_class(name)
        if state == "ready":
            style.add_class("session-online")
        elif state == "failed":
            style.add_class("session-failed")
        elif state != "stopped":
            style.add_class("session-waiting")

    def group_controls(self):
        active = self.group_session is not None
        blocked = active or self.group_uncertain
        self.group_button.set_label("Ferma gruppo" if active else "Arresto non confermato" if blocked else "Avvia gruppo")
        self.group_button.set_sensitive(not self.group_uncertain)
        style = self.group_button.get_style_context()
        if blocked:
            style.add_class("stop-action")
        else:
            style.remove_class("stop-action")
        self.group_header_button.set_visible(blocked)
        self.group_header_button.set_sensitive(active)
        self.group_header_button.set_label("Ferma gruppo" if active else "Arresto non confermato")
        self.input_group_button.set_sensitive(not blocked and not self.nodes_busy)
        if blocked:
            self.input_button.set_sensitive(False)
            self.input_edge.set_sensitive(False)
            self.desktop_button.set_sensitive(False)
        elif self.remote_stop is None:
            self.input_button.set_sensitive(True)
            self.input_edge.set_sensitive(True)
            self.desktop_button.set_sensitive(True)
        self.catalog_buttons()

    def toggle_group(self, *_args):
        if self.group_session is not None:
            self.stop_group()
            return
        if self.group_uncertain:
            self.set_group_message("Arresto del gruppo non confermato. Verifica i nodi prima di avviare altre condivisioni.", "failed")
            return
        if self.remote_stop is not None:
            self.set_group_message("Ferma prima il collegamento attuale a due PC o il desktop remoto, usando il suo pulsante.", "failed")
            return
        if self.desktop_editor is not None:
            self.set_group_message("Salva e chiudi la configurazione prima di avviare il gruppo.", "waiting_ready")
            return
        session = {"process": None, "stop": Event(), "close_input": Event(), "gate": Lock(),
                   "writer": False, "stop_sent": False, "cleanup": False,
                   "last_state": "starting", "last_message": "Avvio del gruppo…", "terminal": False,
                   "protocol_fault": False}
        self.group_session = session
        self.set_group_message("Avvio del gruppo…", "starting")
        self.group_controls()
        Thread(target=self.run_group, args=(session,), daemon=True).start()

    def request_group_stop(self, session, close_input=False):
        session["stop"].set()
        if close_input:
            session["close_input"].set()
        with session["gate"]:
            process = session["process"]
            if process is None or session["writer"]:
                return
            session["writer"] = True

        def write():
            try:
                if not session["stop_sent"]:
                    process.stdin.write(b'{"action":"stop"}\n')
                    process.stdin.flush()
                    session["stop_sent"] = True
                if session["close_input"].is_set():
                    process.stdin.close()
            except (OSError, ValueError):
                pass  # Exit and the last cleanup receipt decide the final state.
            finally:
                with session["gate"]:
                    session["writer"] = False
                # Closing can race a previous stop write, but never waits for it on GTK.
                if session["close_input"].is_set() and process.stdin is not None and not process.stdin.closed:
                    try:
                        process.stdin.close()
                    except OSError:
                        pass

        Thread(target=write, daemon=True).start()

    def stop_group(self, *_args):
        session = self.group_session
        if session is None:
            return
        self.set_group_message("Arresto del gruppo in corso…", "stopping")
        self.request_group_stop(session, close_input=self.close_pending)

    def run_group(self, session):
        process = None
        try:
            script = node_catalog.runtime_script().with_name("desktop_app.py")
            if not script.is_file():
                raise OSError("Aggiorna il runtime Vincula: manca il controller del gruppo desktop.")
            interpreter = os.environ.get("VINCULA_PYTHON") or sys.executable
            process = subprocess.Popen([interpreter, "-IB", str(script), "run"], stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True)
            with session["gate"]:
                session["process"] = process
            if session["stop"].is_set():
                self.request_group_stop(session)

            def drain():
                try:
                    while process.stderr.read(4096):
                        pass
                except (OSError, ValueError):
                    pass

            Thread(target=drain, daemon=True).start()
            while True:
                line = process.stdout.readline(16385)
                if not line:
                    break
                try:
                    if len(line) > 16384 or not line.endswith(b"\n"):
                        raise ValueError("Invalid desktop status frame")
                    event = json.loads(line.decode("utf-8"))
                    state, message, cleanup = event.get("state"), event.get("message"), event.get("cleanup_complete")
                    if (event.get("type") != "status" or state not in
                            {"starting", "waiting_ready", "ready", "stopping", "stopped", "failed"}
                            or not isinstance(message, str) or type(cleanup) is not bool):
                        raise ValueError("Invalid desktop status fields")
                    if (session["terminal"] or session["stop"].is_set()) and state in {"starting", "waiting_ready", "ready"}:
                        continue
                    session["terminal"] |= state in {"stopped", "failed"}
                    session["last_state"] = "failed" if session["protocol_fault"] else state
                    if not session["protocol_fault"]:
                        session["last_message"] = message[:2000]
                    session["cleanup"] = cleanup and state in {"stopped", "failed"}
                    GLib.idle_add(self.group_event, session, session["last_state"], session["last_message"], cleanup)
                except (ValueError, UnicodeError, AttributeError):
                    session["terminal"] = True
                    session["protocol_fault"] = True
                    session["last_state"], session["last_message"] = "failed", "Risposta del controller non valida. Arresto richiesto."
                    self.request_group_stop(session)
                    GLib.idle_add(self.group_event, session, "failed", session["last_message"], False)
                    while line and not line.endswith(b"\n"):
                        line = process.stdout.readline(16385)
            process.wait()  # Owned handle; never terminate a process selected by PID.
        except Exception as error:
            session["last_state"] = "failed"
            session["last_message"] = str(error) if process is None else "Il controller del gruppo si è interrotto senza confermare l’arresto."
            if process is None:
                session["cleanup"] = True  # No process or engine was started.
            else:
                self.request_group_stop(session, close_input=True)
                process.wait()
        finally:
            if process is not None:
                for stream in (process.stdin, process.stdout, process.stderr):
                    try:
                        stream.close()
                    except (OSError, ValueError):
                        pass
            GLib.idle_add(self.group_finished, session)

    def group_event(self, session, state, message, cleanup):
        if self.group_session is not session:
            return False
        if session["stop"].is_set() and state in {"starting", "waiting_ready", "ready"}:
            return False
        self.set_group_message(message, state)
        if state == "failed" and not cleanup:
            with session["gate"]:
                session["stop_sent"] = False
        return False

    def group_finished(self, session):
        if self.group_session is not session:
            return False
        self.group_session = None
        self.group_uncertain = not session["cleanup"]
        if self.group_uncertain:
            self.set_group_message("Arresto del gruppo non confermato. Verifica i nodi prima di avviare altre condivisioni.", "failed")
        else:
            self.set_group_message(session["last_message"], session["last_state"])
        self.group_controls()
        self.finish_close()
        return False

    def remove_node(self, *_args):
        node = self.selected_node()
        if node is not None and self.nodes_snapshot is not None:
            self.catalog_request({"action": "remove", "node_id": node["id"],
                                  "expected_revision": self.nodes_snapshot["revision"]})


    def build_header(self):
        header = Gtk.Box(spacing=14)
        header.get_style_context().add_class("hero")
        try:
            path = Path(__file__).with_name("windows-dock-icon.png")
            logo = Gtk.Image.new_from_pixbuf(GdkPixbuf.Pixbuf.new_from_file_at_scale(str(path), 48, 48, True))
        except GLib.Error:
            logo = Gtk.Image.new_from_icon_name("computer", Gtk.IconSize.DIALOG)
        logo.set_valign(Gtk.Align.CENTER)
        add(header, logo)
        titles = vertical(3)
        add(titles, label("Vincula", "hero-title"))
        self.host_line = label(f"Windows Dock  ·  {windows.HOST}", "hero-meta")
        self.host_line.set_ellipsize(Pango.EllipsizeMode.END)
        add(titles, self.host_line)
        add(header, titles, True)
        self.connection = label("SSH da verificare", "connection")
        self.connection.set_valign(Gtk.Align.CENTER)
        add(header, self.connection)
        self.desktop_button = action_button("Desktop remoto", self.toggle_desktop)
        self.desktop_button.set_valign(Gtk.Align.CENTER)
        add(header, self.desktop_button)
        self.group_header_button = action_button("Ferma gruppo", self.stop_group)
        self.group_header_button.get_style_context().add_class("stop-action")
        self.group_header_button.set_no_show_all(True)
        self.group_header_button.hide()
        add(header, self.group_header_button)
        return header

    def page(self, title, button=None):
        outer = vertical(14)
        outer.set_border_width(24)
        heading = Gtk.Box(spacing=10)
        add(heading, label(title, "section-title"), True)
        if button is not None:
            add(heading, button)
        add(outer, heading)
        return outer

    def status_page(self):
        refresh = action_button("Aggiorna", lambda _button: self.refresh(), True)
        page = self.page("Stato di Windows", refresh)
        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        self.status_body = vertical(12)
        scroll.add(self.status_body)
        add(page, scroll, True)
        add(self.status_body, label("In attesa dei dati del PC Windows.", "muted"))
        return page

    def refresh(self):
        self.start("Lettura dello stato di Windows…", windows.status, self.show_status,
                   failure=self.show_status_failure)

    def show_status_failure(self):
        self.connection.set_label("SSH non verificato")
        self.connection.get_style_context().remove_class("online")

    def show_status(self, report):
        self.profile = PureWindowsPath(report["profile"])
        self.host_line.set_text(f"Windows Dock  ·  {windows.HOST}")
        self.host_line.set_tooltip_text(f"{report['host'].lower()} · {report['user']}")
        self.connection.set_label("SSH attivo")
        self.connection.get_style_context().add_class("online")
        for child in self.status_body.get_children():
            child.destroy()

        overview = card("Sistema")
        add(overview, label(report["os"], "metric"))
        add(overview, label(f"Build {report['build']}  ·  Acceso da {uptime(report['uptime'])}", "muted"))
        add(self.status_body, overview)

        row = Gtk.Box(spacing=12, homogeneous=True)
        cpu = card("Processore")
        add(cpu, label(f"{report['cpu']:.0f} %" if report["cpu"] is not None else "—", "metric"))
        add(row, cpu, True)

        memory = card("Memoria")
        used = report["ram_total"] - report["ram_free"]
        add(memory, label(f"{gib(used)} / {gib(report['ram_total'])}", "metric"))
        add(memory, self.meter(used, report["ram_total"]))
        add(row, memory, True)
        add(self.status_body, row)

        disks = card("Unità Windows")
        for disk in report["disks"]:
            total, free = disk["total"], disk["free"]
            if not total or free is None:
                add(disks, label(f"{disk['drive']}  ·  Spazio non disponibile", "muted"))
                continue
            add(disks, label(f"{disk['drive']}  ·  {gib(free)} liberi di {gib(total)}", "muted"))
            add(disks, self.meter(total - free, total))
        if not report["disks"]:
            add(disks, label("Nessuna unità locale rilevata.", "muted"))
        add(self.status_body, disks)
        self.status_body.show_all()
        return f"Aggiornato alle {datetime.now():%H:%M:%S}"

    @staticmethod
    def meter(used, total):
        meter = Gtk.ProgressBar()
        meter.set_fraction(min(1, max(0, used / total)) if total else 0)
        return meter

    def field(self, panel, title, placeholder, browse=None):
        caption = label(title)
        add(panel, caption)
        row = Gtk.Box(spacing=8)
        entry = Gtk.Entry(placeholder_text=placeholder)
        caption.set_mnemonic_widget(entry)
        add(row, entry, True)
        if browse:
            add(row, action_button("Sfoglia…", lambda _button: browse(entry)))
        add(panel, row)
        return entry

    def transfer_page(self):
        page = self.page("Trasferisci file")
        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        body = Gtk.Box(spacing=14, homogeneous=True, valign=Gtk.Align.START)
        scroll.add(body)
        add(page, scroll, True)

        send = card("Linux → Windows")
        self.upload_local = self.field(send, "File su Linux", "/home/utente/documento.txt",
                                       self.choose_upload)
        self.upload_remote = self.field(send, "Destinazione su Windows", r"C:\Users\Admin\documento.txt")
        send_action = action_button("Invia file", lambda _button: self.transfer(True), True)
        send_action.set_halign(Gtk.Align.END)
        add(send, send_action)
        add(body, send, True)

        receive = card("Windows → Linux")
        self.download_remote = self.field(receive, "File su Windows", r"C:\Users\Admin\documento.txt")
        self.download_local = self.field(receive, "Destinazione su Linux", "/home/utente/documento.txt",
                                         self.choose_download)
        receive_action = action_button("Scarica file", lambda _button: self.transfer(False), True)
        receive_action.set_halign(Gtk.Align.END)
        add(receive, receive_action)
        add(body, receive, True)
        return page

    def choose_file(self, entry, *, save=False, name="", powershell=False):
        mode = Gtk.FileChooserAction.SAVE if save else Gtk.FileChooserAction.OPEN
        title = "Salva su Linux" if save else "Seleziona un file su Linux"
        dialog = Gtk.FileChooserNative.new(title, self, mode, "Seleziona", "Annulla")
        if name and save:
            dialog.set_current_name(name)
        if powershell:
            file_filter = Gtk.FileFilter()
            file_filter.set_name("Script PowerShell (.ps1)")
            file_filter.add_pattern("*.[pP][sS]1")
            dialog.add_filter(file_filter)
        path = dialog.get_filename() if dialog.run() == Gtk.ResponseType.ACCEPT else None
        dialog.destroy()
        if path:
            entry.set_text(path)
        return path

    def choose_upload(self, entry):
        path = self.choose_file(entry)
        current = self.upload_remote.get_text()
        if path and (not current or current == self.suggested_remote):
            self.suggested_remote = str(self.profile / Path(path).name)
            self.upload_remote.set_text(self.suggested_remote)

    def choose_download(self, entry):
        filename = PureWindowsPath(self.download_remote.get_text()).name
        self.choose_file(entry, save=True, name=filename)

    def transfer(self, upload):
        if upload:
            local = self.upload_local.get_text()
            remote = self.upload_remote.get_text()
            job, description = windows.upload, "Invio verso Windows…"
            args, direction = (local, remote), "Inviato su Windows"
            destination = remote
        else:
            local = self.download_local.get_text()
            remote = self.download_remote.get_text()
            job, description = windows.download, "Download verso Linux…"
            args, direction = (remote, local), "Salvato su Linux"
            destination = local
        if not local.strip() or not remote.strip():
            self.message("Indica il file e il percorso di destinazione.", failed=True)
            return
        self.start(description, lambda: job(*args), lambda _: f"{direction} · {destination}")

    def script_page(self):
        page = self.page("Esegui script PowerShell")
        panel = card(f"Account di esecuzione su Windows · {windows.USER}")
        self.script_file = self.field(panel, "Script .ps1 su Linux", "/home/utente/script.ps1",
                                      lambda entry: self.choose_file(entry, powershell=True))
        execute = action_button("Esegui su Windows", lambda _button: self.execute(), True)
        execute.set_halign(Gtk.Align.END)
        add(panel, execute)
        add(page, panel)

        heading = Gtk.Box(spacing=8)
        add(heading, label("Risultato", "card-title"), True)
        add(heading, action_button("Copia output", self.copy_output))
        add(page, heading)
        self.output = Gtk.TextView(editable=False, monospace=True,
                                   wrap_mode=Gtk.WrapMode.WORD_CHAR)
        self.output.set_left_margin(12)
        self.output.set_right_margin(12)
        self.output.set_top_margin(10)
        self.output.get_style_context().add_class("console")
        scroll = Gtk.ScrolledWindow()
        scroll.add(self.output)
        add(page, scroll, True)
        return page

    def copy_output(self, _button):
        buffer = self.output.get_buffer()
        text = buffer.get_text(buffer.get_start_iter(), buffer.get_end_iter(), True)
        if text:
            Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).set_text(text, -1)

    def execute(self):
        path = self.script_file.get_text()
        if not path.strip():
            self.message("Seleziona uno script .ps1.", failed=True)
            return
        self.output.get_buffer().set_text("")
        self.start("Script in esecuzione su Windows…", lambda: windows.run_script(path),
                   self.show_script)

    def show_script(self, result):
        code, stdout, stderr = result
        parts = [f"Codice di uscita: {code}"]
        if stdout:
            parts.append(stdout)
        if stderr:
            parts.append(f"Errori e diagnostica\n{stderr}")
        self.output.get_buffer().set_text("\n\n".join(parts))
        return f"Script terminato · codice {code}"

    def message(self, text, failed=False):
        self.footer.set_text(text)
        style = self.footer.get_style_context()
        if failed:
            style.add_class("failed")
        else:
            style.remove_class("failed")

    def start(self, description, job, success, failure=None):
        if self.busy:
            return
        self.busy = True
        self.set_job_pages_sensitive(False)
        self.message(description)

        def worker():
            try:
                value = job()
            except (OSError, windows.LinkError) as error:
                GLib.idle_add(self.finish, success, None, str(error), failure)
            else:
                GLib.idle_add(self.finish, success, value, None, failure)

        Thread(target=worker, daemon=True).start()

    def finish(self, success, value, error, failure):
        self.busy = False
        self.set_job_pages_sensitive(True)
        if error:
            if failure:
                failure()
            self.message(error, failed=True)
        else:
            self.message(success(value))
        self.finish_close()
        return False

    def set_job_pages_sensitive(self, sensitive):
        for name in ("status", "files", "scripts"):
            self.content.get_child_by_name(name).set_sensitive(sensitive)

    def input_page(self):
        page = self.page("Condividi mouse e tastiera")
        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        content = vertical(14)
        scroll.add(content)
        add(page, scroll, True)
        group = card("Più PC · un gruppo di schermi")
        note = label("Scegli il PC principale, disponi gli schermi e prepara gli appunti condivisi. "
                     "Salva layout conserva la disposizione; Avvia gruppo controlla i prerequisiti e richiede i consensi necessari.", "muted")
        note.set_line_wrap(True)
        add(group, note)
        actions = Gtk.FlowBox(selection_mode=Gtk.SelectionMode.NONE, homogeneous=False,
                              min_children_per_line=1, max_children_per_line=2)
        actions.set_column_spacing(6)
        actions.set_row_spacing(6)
        self.input_group_button = action_button("Configura gruppo di schermi", self.configure_desktop_group)
        self.input_group_button.set_halign(Gtk.Align.START)
        actions.add(self.input_group_button)
        self.group_button = action_button("Avvia gruppo", self.toggle_group, True)
        actions.add(self.group_button)
        add(group, actions)
        self.group_status = label("Gruppo non attivo. Il motore e i consensi desktop devono essere disponibili sui membri.", "muted")
        self.group_status.set_line_wrap(True)
        add(group, self.group_status)
        add(content, group)
        panel = card("Collegamento attuale a due PC · schermo Windows")
        self.input_edge = Gtk.ComboBoxText()
        for direction, title in (("east", "A destra di Linux"), ("west", "A sinistra di Linux"),
                                 ("north", "Sopra Linux"), ("south", "Sotto Linux")):
            self.input_edge.append(direction, title)
        self.input_edge.set_active_id("east")
        self.input_edge.set_tooltip_text("Scegli il bordo da cui passare allo schermo Windows.")
        add(panel, self.input_edge)

        guide = label("Porta il puntatore oltre il bordo scelto. Premi Ctrl+F12 per cambiare PC.", "muted")
        guide.set_line_wrap(True)
        add(panel, guide)

        row = Gtk.Box(spacing=10)
        self.input_status = label("Disattivata", "muted")
        self.input_status.set_line_wrap(True)
        add(row, self.input_status, True)
        self.input_button = action_button("Attiva condivisione", self.toggle_input, True)
        add(row, self.input_button)
        add(panel, row)
        add(content, panel)
        return page

    def toggle_desktop(self, _button):
        if self.group_session is not None or self.group_uncertain:
            self.set_group_message("Ferma il gruppo prima di usare il collegamento desktop remoto.", "stopping")
            return
        if self.remote_stop is not None:
            self.stop_remote()
        else:
            self.toggle_remote("desktop", show_windows)

    def toggle_input(self, _button):
        if self.group_session is not None or self.group_uncertain:
            self.set_group_message("Ferma il gruppo prima di usare il collegamento attuale a due PC.", "stopping")
            return
        edge = self.input_edge.get_active_id()

        def run(stop):
            share_input(stop, edge, lambda: GLib.idle_add(self.input_connected))

        self.toggle_remote("input", run)

    def input_connected(self):
        if self.remote_mode == "input" and not self.remote_stop.is_set():
            self.input_status.set_label("Condivisione attiva")
            style = self.input_status.get_style_context()
            style.remove_class("session-waiting")
            style.add_class("session-online")
        return False

    def toggle_remote(self, mode, job):
        if self.remote_stop is not None:
            if mode == self.remote_mode:
                self.stop_remote()
            return

        stop = Event()
        self.remote_stop = stop
        self.remote_mode = mode
        self.input_button.set_sensitive(mode == "input")
        self.input_edge.set_sensitive(False)
        self.desktop_button.get_style_context().add_class("stop-action")
        if mode == "desktop":
            self.desktop_button.set_label("Chiudi desktop remoto")
            self.input_status.set_label("Chiudi il desktop remoto per usare questa modalità.")
        else:
            self.input_status.set_label("Connessione via Ethernet…")
            self.input_status.get_style_context().add_class("session-waiting")
            self.input_button.get_style_context().add_class("stop-action")
            self.input_button.set_label("Disattiva condivisione")
            self.desktop_button.set_label("Disattiva condivisione")

        def worker():
            error_text = ""
            try:
                job(stop)
            except (OSError, windows.LinkError) as error:
                error_text = str(error)
            GLib.idle_add(self.finish_remote, mode, error_text)

        Thread(target=worker).start()

    def stop_remote(self):
        self.remote_stop.set()
        self.desktop_button.set_sensitive(False)
        self.input_button.set_sensitive(False)
        if self.remote_mode == "input":
            self.input_status.set_label("Chiusura…")
            style = self.input_status.get_style_context()
            style.remove_class("session-online")
            style.add_class("session-waiting")

    def finish_remote(self, mode, error):
        self.remote_stop = None
        self.remote_mode = None
        self.desktop_button.set_label("Desktop remoto")
        self.desktop_button.get_style_context().remove_class("stop-action")
        self.desktop_button.set_sensitive(True)
        self.input_button.set_label("Attiva condivisione")
        self.input_button.get_style_context().remove_class("stop-action")
        self.input_button.set_sensitive(True)
        self.input_edge.set_sensitive(True)
        self.input_status.set_label("Disattivata")
        style = self.input_status.get_style_context()
        style.remove_class("session-online")
        style.remove_class("session-waiting")
        if error and not self.close_pending:
            title = "Condivisione di mouse e tastiera" if mode == "input" else "Collegamento desktop remoto"
            dialog = Gtk.MessageDialog(transient_for=self, modal=True,
                                       message_type=Gtk.MessageType.ERROR,
                                       buttons=Gtk.ButtonsType.CLOSE,
                                       text=title)
            dialog.format_secondary_text(error)
            dialog.run()
            dialog.destroy()
        self.group_controls()
        self.finish_close()
        return False

    def on_close(self, *_args):
        if self.group_session is not None:
            self.close_pending = True
            self.request_group_stop(self.group_session, close_input=True)
            self.set_group_message("Arresto del gruppo prima della chiusura…", "stopping")
        if self.remote_stop is not None:
            self.stop_remote()
        if (self.busy or self.nodes_busy or self.node_access_running
                or self.remote_stop is not None or self.group_session is not None):
            self.close_pending = True
        if self.busy:
            self.message("Attendi il termine dell’operazione prima di chiudere.")
        return self.close_pending

    def finish_close(self):
        if (self.close_pending and not self.busy and not self.nodes_busy and not self.node_access_running
                and self.remote_stop is None
                and self.group_session is None):
            self.close_pending = False
            self.close()

class Application(Gtk.Application):
    def __init__(self):
        super().__init__(application_id="local.windowsdock.Console",
                         flags=Gio.ApplicationFlags.FLAGS_NONE)

    def do_activate(self):
        window = self.get_active_window()
        if window is None:
            css = Gtk.CssProvider()
            css.load_from_data(STYLE)
            Gtk.StyleContext.add_provider_for_screen(
                Gdk.Screen.get_default(), css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
            )
            window = DockWindow(self)
            window.show_all()
            window.refresh()
        window.deiconify()
        surface = window.get_window()
        if isinstance(surface, GdkX11.X11Window):
            surface.set_events(surface.get_events() | Gdk.EventMask.PROPERTY_CHANGE_MASK)
            window.present_with_time(GdkX11.x11_get_server_time(surface))
        else:
            window.present()


if __name__ == "__main__":
    sys.exit(Application().run(sys.argv))
