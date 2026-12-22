"""Rclone mount adapter (third-party plugin): mount remotes as local directories.

Endpoints:
  - GET  /api/rclone          overview: rclone binary, remotes, mounts, untracked mounts
  - POST /api/rclone/mount    mount a remote (plaintext password via process env, never stored)
  - POST /api/rclone/umount   unmount
  - POST /api/rclone/probe    read the mount point once (root entries + capacity)
  - POST /api/rclone/open-config  open rclone.conf in the system's default editor
"""

from __future__ import annotations

import argparse
import importlib.util
import logging
import os
import pathlib
import subprocess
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
    password2 = payload.get("password2", "") if isinstance(payload, dict) else getattr(payload, "password2", "")
    read_only = bool(payload.get("read_only", False) if isinstance(payload, dict) else getattr(payload, "read_only", False))
    allow_non_empty = bool(payload.get("allow_non_empty", False) if isinstance(payload, dict) else getattr(payload, "allow_non_empty", False))

    extra_args = _call(rc.split_extra_args, extra_str)
    record = _call(
        rc.mount,
        name.strip(),
        mountpoint=(mountpoint or "").strip() or None,
        password=password or None,
        password2=password2 or None,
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


def _open_path(path: pathlib.Path, *, text: bool = False) -> None:
    if sys.platform == "darwin":
        args = ["open"] + (["-t"] if text else []) + [str(path)]
        subprocess.Popen(args)
    elif sys.platform.startswith("win"):
        os.startfile(str(path))  # noqa: S606 — local path, no shell
    else:
        subprocess.Popen(["xdg-open", str(path)])


def open_config() -> dict[str, Any]:
    path = rc.config_path()
    if not path.is_file():
        raise ToolError(
            t("cli.rclone.open_config_missing", path=path),
            hint=t("cli.rclone.open_config_missing_hint"),
        )
    try:
        _open_path(path, text=True)
    except OSError as exc:
        raise ToolError(
            t("cli.rclone.open_config_failed", error=exc),
            hint=t("cli.rclone.open_config_failed_hint", path=path),
        ) from exc
    return {"ok": True, "path": str(path)}


def _route_open_config() -> dict[str, Any]:
    return open_config()


def open_mountpoint(name: str) -> dict[str, Any]:
    name = name.strip()
    record = _call(rc.tracked, name)
    point = pathlib.Path(record["mountpoint"])
    if not _call(rc.is_mounted, rc._record_point(record)):
        raise ToolError(
            t("cli.rclone.mount_not_open", name=name),
            hint=t("cli.rclone.mount_not_open_hint", name=name),
        )
    if not point.is_dir():
        raise ToolError(
            t("cli.rclone.mount_point_missing", path=point),
            hint=t("cli.rclone.mount_not_open_hint", name=name),
        )
    try:
        _open_path(point)
    except OSError as exc:
        raise ToolError(
            t("cli.rclone.open_mount_failed", error=exc),
            hint=t("cli.rclone.open_mount_failed_hint", path=point),
        ) from exc
    return {"ok": True, "name": name, "mountpoint": str(point)}


def _route_open_mountpoint(payload) -> dict[str, Any]:
    name = payload.get("name", "") if isinstance(payload, dict) else getattr(payload, "name", "")
    return open_mountpoint(name)


def _cli_status(json_out: bool = False):
    if json_out:
        return {"ok": True, **status()}
    return rc.run("status", _Args(json=json_out))


def _cli_list(json_out: bool = False) -> int:
    return rc.run("list", _Args(json=json_out))


def _cli_mount(name: str, dir: str = None, read_only: bool = False,
               allow_non_empty: bool = False, password_stdin: bool = False,
               password2_stdin: bool = False, extra: str = None) -> int:
    return rc.run("mount", _Args(name=name, dir=dir, read_only=read_only,
                                 allow_non_empty=allow_non_empty,
                                 password_stdin=password_stdin,
                                 password2_stdin=password2_stdin, extra=extra))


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
