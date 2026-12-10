#!/usr/bin/env python3
"""
PEKOM CTF DevHub — Web Lab 03: Template Engine & MRO Hierarchy Auditor
======================================================================
Explains how Python's Method Resolution Order (MRO) works in template engines
like Jinja2, why rendering untrusted user input as a template string exposes
server globals, and how SandboxedEnvironment + static escaping remediates it.
"""

import sys as _sys
try:  # keep output readable on Windows consoles (e.g. GBK/cp1252)
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass
import html
from typing import List


def inspect_python_mro() -> List[str]:
    """
    In Python, every object traces back to `object` via `__mro__`.
    CTFs test whether defenders understand why `render_template_string(user_input)`
    is dangerous: template expressions can walk `__class__.__mro__` to reach
    subclasses loaded in the Python interpreter.
    """
    mro_chain = "".__class__.__mro__
    base_object = mro_chain[-1]
    subclasses = [cls.__name__ for cls in base_object.__subclasses__()]
    return subclasses


def safe_render_greeting(user_input: str) -> str:
    """
    SECURE PATTERN:
    Never pass untrusted input as the template source itself. Treat it as data
    and HTML-escape output before rendering into a static template.
    """
    return f"Welcome to UM Summit, {html.escape(user_input, quote=True)}!"


def main() -> int:
    probe_samples = ["{{7*7}}", "{{7*'7'}}", "${7*7}"]
    print("[*] Common CTF template-engine fingerprint probes:")
    print("    - Jinja2 evaluates {{7*'7'}} -> '7777777'")
    print("    - Twig   evaluates {{7*'7'}} -> 49")
    print("    - Safe escaped render:", safe_render_greeting(probe_samples[1]))

    subclasses = inspect_python_mro()
    print(f"[+] Current Python runtime exposes {len(subclasses)} subclasses on `object`.")
    print("    Sample first 8:", ", ".join(subclasses[:8]))
    # TODO (Year 1 Exercise): Filter `subclasses` for classes such as Popen or _wrap_close
    # to understand why template sandboxes restrict dunder attribute access.
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
