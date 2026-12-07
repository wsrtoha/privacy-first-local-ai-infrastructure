"""Process-level guard used by tests and demonstrations: any socket or subprocess creation is counted and refused.

This is a Python-level tripwire inside one process, not an operating-system network or sandbox control.
"""
import socket
import subprocess


class GuardViolation(RuntimeError):
    pass


class NoNetworkNoSubprocess:
    def __init__(self):
        self.socket_attempts = 0
        self.subprocess_attempts = 0

    def __enter__(self):
        self._socket, self._create, self._popen = socket.socket, socket.create_connection, subprocess.Popen
        guard = self

        class _Socket(socket.socket):
            def __init__(self, *a, **k):
                guard.socket_attempts += 1
                raise GuardViolation("socket refused")

        def _create(*a, **k):
            guard.socket_attempts += 1
            raise GuardViolation("socket refused")

        class _Popen:
            def __init__(self, *a, **k):
                guard.subprocess_attempts += 1
                raise GuardViolation("subprocess refused")

        socket.socket, socket.create_connection, subprocess.Popen = _Socket, _create, _Popen
        return self

    def __exit__(self, *exc):
        socket.socket, socket.create_connection, subprocess.Popen = self._socket, self._create, self._popen
        return False
