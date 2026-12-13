"""One live status line for concurrent scanner stages: done/total and how many are running.

It is drawn only when stdout is a terminal, so piped runs and CI logs stay line-clean.
"""
import sys

_quiet = False  # a confirmation prompt owns the terminal; stage output waits
_pending: list[tuple["Progress", str]] = []


def quiet(on: bool) -> None:
    """Hold every stage line while a confirmation prompt is open, then print the held ones."""
    global _quiet
    _quiet = on
    if not on:
        while _pending:
            progress, text = _pending.pop(0)
            progress._emit(text)


class Progress:
    def __init__(self, label: str, total: int):
        self.label, self.total = label, total
        self.running = self.done = 0
        self.tty = sys.stdout.isatty()
        self.drawn = False

    def _draw(self) -> None:
        if not self.tty or _quiet:
            return
        sys.stdout.write(f"\r\033[2m{self.label}: {self.done}/{self.total} done · {self.running} running\033[0m\033[K")
        sys.stdout.flush()
        self.drawn = True

    def start(self) -> None:
        self.running += 1
        self._draw()

    def finish(self) -> None:
        self.running -= 1
        self.done += 1
        self._draw()

    def line(self, text: str = "") -> None:
        """A normal line, printed under the status line without leaving a smear."""
        if _quiet:
            _pending.append((self, text))
            return
        self._emit(text)

    def _emit(self, text: str) -> None:
        if self.drawn:
            sys.stdout.write("\r\033[K")
            self.drawn = False
        print(text)
        self._draw()

    def close(self) -> None:
        if self.drawn:
            sys.stdout.write("\r\033[K")
            sys.stdout.flush()
            self.drawn = False
