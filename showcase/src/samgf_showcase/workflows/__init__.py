"""Workflow definitions used only by the showcase scenario."""
import json
from importlib import resources


def load_showcase_workflow(name: str) -> dict:
    return json.loads(resources.files(__name__).joinpath(f"{name}.json").read_text(encoding="utf-8"))
