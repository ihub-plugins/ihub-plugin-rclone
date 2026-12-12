"""Rclone mount adapter (third-party plugin): mount remotes as local directories.

Endpoints:
  - GET  /api/rclone          overview: rclone binary, remotes, mounts, untracked mounts
  - POST /api/rclone/mount    mount a remote (plaintext password via process env, never stored)
  - POST /api/rclone/umount   unmount
  - POST /api/rclone/probe    read the mount point once (root entries + capacity)
"""

from __future__ import annotations

import argparse
import importlib.util
import logging
import pathlib
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable

from ihub.plugin_api import ToolError, ok, translator

_HERE = pathlib.Path(__file__).resolve().parent


def _load_impl(name: str):
    """Execute ``<name>.py`` from this plugin directory — always the file that is on disk now."""
    spec = importlib.util.spec_from_file_location(f"ihub_plugin_{name}", _HERE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


rc = _load_impl("rclone_impl")
t = translator("rclone")

LOG = logging.getLogger("ihub.rclone.mounts")


def _Args(**kwargs) -> Any:
    return argparse.Namespace(**kwargs)


def _call(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    try:
        return fn(*args, **kwargs)
    except rc.RcloneError as exc:
        raise ToolError(exc.message, hint=exc.hint) from exc


def status() -> dict[str, Any]:
    rc.ensure_started()
    return _call(rc.status)


def mount(payload) -> dict[str, Any]:
    extra_str = payload.get("extra", "") if isinstance(payload, dict) else getattr(payload, "extra", "")
    name = payload.get("name", "") if isinstance(payload, dict) else getattr(payload, "name", "")
    mountpoint = payload.get("mountpoint", "") if isinstance(payload, dict) else getattr(payload, "mountpoint", "")
    password = payload.get("password", "") if isinstance(payload, dict) else getattr(payload, "password", "")
    read_only = bool(payload.get("read_only", False) if isinstance(payload, dict) else getattr(payload, "read_only", False))
    allow_non_empty = bool(payload.get("allow_non_empty", False) if isinstance(payload, dict) else getattr(payload, "allow_non_empty", False))

    extra_args = _call(rc.split_extra_args, extra_str)
    record = _call(
        rc.mount,
        name.strip(),
        mountpoint=(mountpoint or "").strip() or None,
        password=password or None,
        read_only=read_only,
        allow_non_empty=allow_non_empty,
        extra_args=extra_args,
    )
    return {"ok": True, "mounted": record, "status": status()}


def umount(name: str) -> dict[str, Any]:
    result = _call(rc.umount, name.strip())
    return {"ok": True, **result, "status": status()}


def probe(name: str) -> dict[str, Any]:
    result = _call(rc.probe, name.strip())
    return {"ok": True, "probe": result, "status": status()}


def _route_status() -> dict[str, Any]:
    return {"ok": True, **status()}


def _route_mount(payload) -> dict[str, Any]:
    return mount(payload)


def _route_umount(payload) -> dict[str, Any]:
    name = payload.get("name", "") if isinstance(payload, dict) else getattr(payload, "name", "")
    return umount(name)


def _route_probe(payload) -> dict[str, Any]:
    name = payload.get("name", "") if isinstance(payload, dict) else getattr(payload, "name", "")
    return probe(name)


def _cli_status(json_out: bool = False):
    if json_out:
        return {"ok": True, **status()}
    return rc.run("status", _Args(json=json_out))


def _cli_list(json_out: bool = False) -> int:
    return rc.run("list", _Args(json=json_out))


def _cli_mount(name: str, dir: str = None, read_only: bool = False,
               allow_non_empty: bool = False, password_stdin: bool = False,
               extra: str = None) -> int:
    return rc.run("mount", _Args(name=name, dir=dir, read_only=read_only,
                                 allow_non_empty=allow_non_empty,
                                 password_stdin=password_stdin, extra=extra))


def _cli_umount(name: str, json_out: bool = False) -> int:
    return rc.run("umount", _Args(name=name, json=json_out))


def _cli_probe(name: str, json_out: bool = False) -> int:
    return rc.run("probe", _Args(name=name, json=json_out))


def _fetch_rclone(specs: list[dict]) -> dict:
    try:
        rc.ensure_started()
    except Exception as exc:  # noqa: BLE001
        LOG.warning("rclone watcher failed to start: %s", exc)

    def one(spec: dict) -> dict:
        view = _call(rc.cell)
        detail: list[dict] = []
        if view.get("detail"):
            detail.append({"text": str(view["detail"])})
        return ok(view["summary"], status=view["status"], detail=detail, updated_at=time.time())

    with ThreadPoolExecutor(max_workers=1) as pool:
        results = list(pool.map(one, specs))
    return {spec["id"]: outcome for spec, outcome in zip(specs, results)}


def _tiles() -> list[dict]:
    return [
        {
            "id": "rclone.mounts",
            "zone": "status",
            "order": 52,
            "title": t("tile.mounts.title"),
            "source": "rclone:watch",
            "stale_after": 1800,
            "refresh": 60,
            "href": "/?tool=rclone",
            "group": "rclone",
            "critical": False,
            "enabled": True,
            "params": {},
            "fetch": _fetch_rclone,
            "span": "md",
            "page": 1,
        }
    ]


def _status_text() -> str:
    if rc.rclone_bin() is None:
        return t("rclone.status.not_installed")
    mounts = status()["mounts"]
    if mounts:
        count = len([row for row in mounts if row["mounted"]])
        return t("rclone.status.mounted", count=count)
    return t("rclone.status.none")


TOOL_META = {
    "ready": lambda: rc.rclone_bin() is not None,
    "status": _status_text,
    "tiles": _tiles,
}
