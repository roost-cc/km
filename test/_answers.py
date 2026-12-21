"""A stand-in for ``input`` that the rotate and producer tests share."""

from __future__ import annotations


class Answers:
    """An ``input`` that returns ``answers`` in turn, then raises EOFError as
    a closed stdin does. ``prompts`` gets each prompt it was called with."""

    def __init__(self, answers: list[str]) -> None:
        self._answers = iter(answers)
        self.prompts: list[str] = []

    def __call__(self, prompt: str = "") -> str:
        self.prompts.append(prompt)
        try:
            return next(self._answers)
        except StopIteration:
            raise EOFError from None
