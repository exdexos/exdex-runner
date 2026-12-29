"""Single-instance IPC guard for ExdexOS GUI windows using Qt local sockets."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from PySide6.QtCore import QObject, Qt, Signal
from PySide6.QtNetwork import QLocalServer, QLocalSocket
from PySide6.QtWidgets import QWidget

_MAX_PAYLOAD_BYTES = 4096


def make_instance_server_name(app_key: str, scope_dir: Path) -> str:
    """Build a short, per-user, per-scope QLocalServer name safe for AF_UNIX ``sun_path``."""
    uid = os.getuid() if hasattr(os, "getuid") else 0
    try:
        resolved = str(scope_dir.expanduser().resolve())
    except OSError:
        resolved = str(scope_dir)
    digest = hashlib.sha256(resolved.encode("utf-8", errors="replace")).hexdigest()[:16]
    return f"{app_key}-{uid}-{digest}"


def focus_window(window: QWidget, activation_token: str = "") -> None:
    """Restore, raise, and focus *window*, forwarding Wayland activation tokens when available."""
    token = activation_token.strip()
    if token:
        os.environ["XDG_ACTIVATION_TOKEN"] = token
    if window.isMinimized():
        window.setWindowState(
            (window.windowState() & ~Qt.WindowState.WindowMinimized)
            | Qt.WindowState.WindowActive
        )
    window.show()
    window.raise_()
    window.activateWindow()
    handle = window.windowHandle()
    if handle is not None:
        handle.requestActivate()


class SingleInstanceGuard(QObject):
    """Ensure only one instance of a GUI entrypoint runs per user/config scope."""

    activated = Signal(str)  # emits Wayland XDG_ACTIVATION_TOKEN (or "")

    def __init__(self, server_name: str, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._server_name = server_name
        self._server: QLocalServer | None = None

    @property
    def server_name(self) -> str:
        return self._server_name

    def _notify_existing(self, token: str, timeout_ms: int) -> bool:
        socket = QLocalSocket(self)
        socket.connectToServer(self._server_name)
        if not socket.waitForConnected(timeout_ms):
            socket.abort()
            return False
        payload = (json.dumps({"cmd": "activate", "token": token}) + "\n").encode("utf-8")
        socket.write(payload)
        socket.flush()
        socket.waitForBytesWritten(timeout_ms)
        socket.disconnectFromServer()
        return True

    def try_acquire(
        self,
        activation_token: str | None = None,
        timeout_ms: int = 500,
    ) -> bool:
        """Acquire the single-instance lock.

        Returns ``True`` if this process is now the primary listening instance, or
        ``False`` if an existing instance was already running and has been notified.
        """
        token = os.environ.get("XDG_ACTIVATION_TOKEN", "") if activation_token is None else activation_token
        if self._notify_existing(token, timeout_ms):
            return False

        server = QLocalServer(self)
        server.setSocketOptions(QLocalServer.SocketOption.UserAccessOption)
        if not server.listen(self._server_name):
            # Handle simultaneous startup race before assuming a stale crashed socket
            if self._notify_existing(token, timeout_ms):
                server.deleteLater()
                return False
            QLocalServer.removeServer(self._server_name)
            if not server.listen(self._server_name):
                server.deleteLater()
                return True

        server.newConnection.connect(self._on_new_connection)
        self._server = server
        return True

    def _on_new_connection(self) -> None:
        if self._server is None:
            return
        while self._server.hasPendingConnections():
            conn = self._server.nextPendingConnection()
            if conn is None:
                continue
            if conn.bytesAvailable() == 0:
                conn.waitForReadyRead(250)
            raw = bytes(conn.read(_MAX_PAYLOAD_BYTES))
            conn.close()
            conn.deleteLater()

            token = ""
            if raw:
                try:
                    data = json.loads(raw.decode("utf-8", errors="ignore").strip())
                    if isinstance(data, dict):
                        token = str(data.get("token") or "")
                except json.JSONDecodeError:
                    pass
            self.activated.emit(token)

    def release(self) -> None:
        """Close the local server and clean up its socket."""
        if self._server is not None:
            self._server.close()
            self._server.deleteLater()
            self._server = None
        QLocalServer.removeServer(self._server_name)
