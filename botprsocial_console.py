"""Konsol perintah rekonstruksi (prompt_toolkit bila tersedia).

Perintah: help, status, run, quit. History tersimpan antar-sesi dan
auto-suggest dari history, meniru kelas konsol original (baris
2329-2507) tanpa lisensi dan tanpa string terenkripsi original.
"""
import os

COMMANDS = ["help", "status", "run", "quit"]
HISTORY_FILE = "botprsocial_history.txt"


class Console:
    def __init__(self, on_run=None, status_fn=None, history_file=HISTORY_FILE):
        self.on_run = on_run
        self.status_fn = status_fn or (lambda: "siap")
        self.history_file = history_file

    def handle(self, line):
        """Proses satu perintah. Return False bila konsol harus berhenti."""
        cmd = (line or "").strip().lower()
        if not cmd:
            return True
        if cmd in ("quit", "exit", "q"):
            return False
        if cmd == "help":
            print("perintah: " + ", ".join(COMMANDS))
        elif cmd == "status":
            print(self.status_fn())
        elif cmd == "run":
            if self.on_run:
                self.on_run()
            else:
                print("belum ada sesi yang dikonfigurasi")
        else:
            print(f"perintah tidak dikenal: {cmd} (ketik help)")
        return True

    def _session(self):
        try:
            from prompt_toolkit import PromptSession
            from prompt_toolkit.auto_suggest import AutoSuggestFromHistory
            from prompt_toolkit.completion import WordCompleter
            from prompt_toolkit.history import FileHistory
        except ImportError:
            return None
        return PromptSession(
            history=FileHistory(self.history_file),
            auto_suggest=AutoSuggestFromHistory(),
            completer=WordCompleter(COMMANDS, ignore_case=True),
        )

    def loop(self, input_fn=None):
        session = None if input_fn else self._session()
        while True:
            try:
                if input_fn:
                    line = input_fn("botprsocial> ")
                elif session is not None:
                    line = session.prompt("botprsocial> ")
                else:  # fallback tanpa prompt_toolkit
                    line = input("botprsocial> ")
            except (EOFError, KeyboardInterrupt):
                print()
                return
            if not self.handle(line):
                return
