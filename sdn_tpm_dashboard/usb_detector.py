"""USB detection service using pyudev."""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Callable, Optional

import pyudev

MountCallback = Callable[[str], None]


def _resolve_mount_point(devnode: str, timeout: float = 8.0) -> Optional[str]:
    """Resolve mount point for a block device node by checking /proc/mounts."""
    deadline = time.time() + timeout

    while time.time() < deadline:
        with open("/proc/mounts", "r", encoding="utf-8") as mounts:
            for line in mounts:
                parts = line.split()
                if len(parts) < 2:
                    continue
                source, mount_point = parts[0], parts[1]
                if source == devnode or source.startswith(devnode):
                    return mount_point
        time.sleep(0.5)

    return None


def monitor_usb_insertion(on_device_ready: MountCallback) -> None:
    """Listen for USB storage insertion events and pass mount path to callback."""
    context = pyudev.Context()
    monitor = pyudev.Monitor.from_netlink(context)
    monitor.filter_by(subsystem="block")

    for device in iter(monitor.poll, None):
        if device.action != "add":
            continue

        if device.get("DEVTYPE") != "partition":
            continue

        if device.get("ID_BUS") != "usb":
            continue

        devnode = device.device_node
        if not devnode:
            continue

        mount_path = _resolve_mount_point(devnode)
        if mount_path:
            print(f"[USB DETECTED] {devnode} -> {mount_path}")
            on_device_ready(mount_path)


def start_usb_monitor_thread(on_device_ready: MountCallback) -> threading.Thread:
    """Run USB monitoring in a daemon thread."""
    worker = threading.Thread(
        target=monitor_usb_insertion,
        args=(on_device_ready,),
        daemon=True,
        name="usb-monitor-thread",
    )
    worker.start()
    return worker


def scan_path(path: str | Path, on_device_ready: MountCallback) -> None:
    """Manual helper for UI-triggered scan."""
    location = str(Path(path).resolve())
    print(f"[USB DETECTED] manual scan -> {location}")
    on_device_ready(location)
