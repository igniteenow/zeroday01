"""Sandboxed subprocess execution for shell / tool-creation tools.

Phase 13 hardening. Every model-issued command (``run_command``) and every
model-written script (``create_tool``) runs through here instead of a bare
``subprocess.run`` inheriting the operator's full environment:

* **Timeout, clamped.** Caller/model timeouts are clamped to
  ``[1, MAX_TIMEOUT_S]`` — a model cannot ask for a 10-hour command.
  On timeout the whole process group is killed (POSIX ``killpg``;
  Windows ``taskkill /T`` best-effort), so children do not linger.
* **Environment scrub.** The child sees an allow-list only (PATH, HOME,
  locale, temp dirs, proxy vars the recording proxy needs). LLM API keys,
  identity credentials (``ZERODAY_ID_*``), and every other secret-shaped
  variable are *never* inherited — the classic ARTEX honeypot failure was
  agent-run commands reading the operator's keys from the environment.
  Extra variables must be passed explicitly by code, and secret-shaped
  names are refused even then.
* **cwd jail.** The working directory must resolve inside a jail root
  (the engagement output dir). A requested cwd outside the jail is
  refused, not silently honored. ``HOME``/``TMPDIR`` point inside the
  jail so tools that write dotfiles stay contained.
* **Approval hook.** When an ``approve`` callback is configured it is
  consulted with a description of the exact command before anything
  spawns; a refusal (or an exception in the callback) blocks execution.
  The chat layer already gates these tools with operator yes/no; this
  hook gives the autonomous ReAct loop the same seam.
* **Output caps.** stdout/stderr are truncated to bounded tails so a
  noisy tool cannot blow up the transcript or the model's context.

Honest limits — this is *process hygiene*, not OS isolation:

* Same UID as the operator. A command can still read any file the
  operator can read (absolute paths are not blocked by the cwd jail;
  the jail only pins the starting directory and HOME/TMPDIR).
* No network namespace: egress is governed by the scope gate on the
  command string, not by the kernel. A command that hides its
  destination (DNS, encoded IPs) is a scope-gate problem, not solved
  here — decode/download-and-execute idioms are refused upstream.
* No CPU/memory rlimits beyond the wall-clock timeout (POSIX
  ``RLIMIT_CPU``/``RLIMIT_FSIZE`` are set best-effort where available;
  memory limits are deliberately not set because legitimate tools
  like nuclei/sqlmap have wildly varying footprints).
* For real isolation run zeroday itself in a container/VM with only
  the engagement directory mounted and no operator credentials inside.
"""
from __future__ import annotations

import os
import re
import signal
import subprocess
import sys

MAX_TIMEOUT_S = 600
DEFAULT_TIMEOUT_S = 120
STDOUT_CAP = 8000
STDERR_CAP = 2000

# Variables a child tool legitimately needs. Everything else is dropped.
_ENV_ALLOW = (
    "PATH", "PATHEXT", "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "SYSTEMROOT", "WINDIR", "COMSPEC",
    "LANG", "LC_ALL", "LC_CTYPE", "TERM", "TZ",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
    "http_proxy", "https_proxy", "all_proxy", "no_proxy",
    "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
    "GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS",
    "PYTHONIOENCODING", "PYTHONUTF8",
)
_SECRET_NAME_RE = re.compile(
    r"(?i)(key|token|secret|password|passwd|credential|auth|cookie|"
    r"session|private|bearer)")


def scrub_env(extra: dict | None = None, *, jail: str | None = None) -> dict:
    """Allow-listed child environment; secret-shaped names never pass."""
    env = {k: os.environ[k] for k in _ENV_ALLOW if k in os.environ}
    if jail:
        env["HOME"] = jail
        env["TMPDIR"] = jail
        env["TEMP"] = jail
        env["TMP"] = jail
        env["ZERODAY_SANDBOX_JAIL"] = jail
    for k, v in (extra or {}).items():
        if _SECRET_NAME_RE.search(str(k)):
            continue  # explicit extras still cannot smuggle secrets in
        env[str(k)] = str(v)
    return env


def clamp_timeout(timeout, default: int = DEFAULT_TIMEOUT_S) -> int:
    try:
        t = int(timeout)
    except (TypeError, ValueError):
        t = default
    return max(1, min(t, MAX_TIMEOUT_S))


def _resolve_jail(jail_root: str, cwd: str | None) -> tuple[str | None, str | None]:
    """(cwd, error): cwd must resolve inside jail_root (created if needed)."""
    root = os.path.realpath(jail_root)
    os.makedirs(root, exist_ok=True)
    if not cwd:
        return root, None
    candidate = (os.path.realpath(cwd) if os.path.isabs(cwd)
                 else os.path.realpath(os.path.join(root, cwd)))
    try:
        if os.path.commonpath([root, candidate]) != root:
            return None, (f"cwd {cwd!r} escapes the sandbox jail {root}")
    except ValueError:
        return None, f"cwd {cwd!r} escapes the sandbox jail {root}"
    os.makedirs(candidate, exist_ok=True)
    return candidate, None


def _kill_tree(proc: subprocess.Popen) -> None:
    try:
        if os.name == "posix":
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        elif sys.platform.startswith("win"):
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                           capture_output=True, timeout=10)
        else:
            proc.kill()
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _preexec(timeout: int):
    """POSIX: new session (own process group) + best-effort rlimits."""
    def _setup():  # pragma: no cover - runs in the child
        os.setsid()
        try:
            import resource
            resource.setrlimit(resource.RLIMIT_CPU,
                               (timeout + 5, timeout + 10))
            resource.setrlimit(resource.RLIMIT_FSIZE,
                               (256 * 1024 * 1024, 256 * 1024 * 1024))
        except Exception:
            pass
    return _setup


def run_sandboxed(command, *, jail_root: str, cwd: str | None = None,
                  timeout=None, approve=None, description: str = "",
                  env_extra: dict | None = None) -> dict:
    """Run ``command`` (str = shell, list = argv, no shell) in the jail.

    Returns ``{exit, stdout, stderr, timeout_s, cwd, sandboxed: True}``
    or ``{blocked: True, error}`` when approval/jail checks refuse.
    Never raises for ordinary command failure.
    """
    timeout_s = clamp_timeout(timeout)
    workdir, err = _resolve_jail(jail_root, cwd)
    if err or workdir is None:
        return {"blocked": True, "error": f"sandbox jail: {err}",
                "exit": -1, "sandboxed": True}
    if approve is not None:
        try:
            ok = bool(approve({
                "command": command if isinstance(command, str)
                else " ".join(str(a) for a in command),
                "cwd": workdir, "timeout_s": timeout_s,
                "description": description or "sandboxed command"}))
        except Exception:
            ok = False  # a broken approval hook fails closed
        if not ok:
            return {"blocked": True,
                    "error": "sandbox approval refused — command not run",
                    "exit": -1, "sandboxed": True}
    kwargs: dict = {
        "stdout": subprocess.PIPE, "stderr": subprocess.PIPE, "text": True, "cwd": workdir,
        "env": scrub_env(env_extra, jail=workdir),
        "stdin": subprocess.DEVNULL,
    }
    if os.name == "posix":
        kwargs["preexec_fn"] = _preexec(timeout_s)
    elif sys.platform.startswith("win"):
        kwargs["creationflags"] = getattr(
            subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    try:
        proc = subprocess.Popen(
            command, shell=isinstance(command, str), **kwargs)
    except Exception as e:
        return {"exit": -1, "error": f"{type(e).__name__}: {e}",
                "sandboxed": True}
    try:
        stdout, stderr = proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        _kill_tree(proc)
        try:
            stdout, stderr = proc.communicate(timeout=5)
        except Exception:
            stdout, stderr = "", ""
        return {"exit": -1, "error": f"timed out after {timeout_s}s",
                "stdout": (stdout or "")[-STDOUT_CAP:],
                "stderr": (stderr or "")[-STDERR_CAP:],
                "timeout_s": timeout_s, "cwd": workdir,
                "sandboxed": True}
    return {"exit": proc.returncode,
            "stdout": (stdout or "")[-STDOUT_CAP:],
            "stderr": (stderr or "")[-STDERR_CAP:],
            "timeout_s": timeout_s, "cwd": workdir, "sandboxed": True}
