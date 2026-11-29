#!/usr/bin/env python3
"""
Home Server Monitor
===================

A small, dependency-free web dashboard for a Linux home server.

It shows:
- CPU usage (total and per core), load average, CPU temperature
- The programs using the most CPU
- RAM and swap
- GPU usage (Intel, NVIDIA, AMD) with per-engine load
- The programs using the GPU (Intel and NVIDIA)
- Disk usage and disk temperatures

Everything is collected in background threads, so HTTP requests are instant
and never block on a slow command.

Python 3.8+, standard library only. See README.md for setup.
"""

from __future__ import annotations

import base64
import collections
import glob
import hmac
import http.server
import json
import logging
import os
import pwd
import re
import shutil
import signal
import subprocess
import sys
import threading
import time

__version__ = "1.0.0"

# --------------------------------------------------------------------------
# Configuration (environment variables)
# --------------------------------------------------------------------------

HOST = os.environ.get("MONITOR_HOST", "0.0.0.0")
PORT = int(os.environ.get("MONITOR_PORT", "8088"))
INTERVAL = max(1.0, float(os.environ.get("MONITOR_INTERVAL", "2")))
TOP_N = max(1, int(os.environ.get("MONITOR_TOP_N", "8")))
AUTH_USER = os.environ.get("MONITOR_USER", "admin")
AUTH_PASSWORD = os.environ.get("MONITOR_PASSWORD", "")
SHOW_CMDLINE = os.environ.get("MONITOR_SHOW_CMDLINE", "0") == "1"
DISK_TEMP_TTL = 30.0  # seconds between disk temperature reads
HISTORY_POINTS = 120

log = logging.getLogger("server-monitor")
STOP = threading.Event()


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------

def read_text(path: str):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read().strip()
    except OSError:
        return None


def read_int(path: str):
    text = read_text(path)
    if text is None:
        return None
    try:
        return int(text)
    except ValueError:
        return None


def run(cmd, timeout: float = 3.0):
    """Run a command and return CompletedProcess, or None if it failed to run."""
    try:
        return subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def to_float(value, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


_user_cache: dict = {}


def username(uid: int) -> str:
    if uid not in _user_cache:
        try:
            _user_cache[uid] = pwd.getpwuid(uid).pw_name
        except KeyError:
            _user_cache[uid] = str(uid)
    return _user_cache[uid]


def process_details(pid: int) -> dict:
    """Owner (and optionally the command line) of a process, best effort."""
    try:
        user = username(os.stat(f"/proc/{pid}").st_uid)
    except OSError:
        user = "?"
    cmd = ""
    if SHOW_CMDLINE:  # command lines can contain secrets, so this is opt-in
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as fh:
                cmd = fh.read(512).replace(b"\0", b" ").decode("utf-8", "replace").strip()
        except OSError:
            pass
    return {"user": user, "cmd": cmd[:160]}


# --------------------------------------------------------------------------
# CPU and processes
# --------------------------------------------------------------------------

class CpuSampler:
    """Computes CPU usage and per-process CPU from /proc deltas."""

    def __init__(self) -> None:
        self.ncpu = os.cpu_count() or 1
        self.page_size = os.sysconf("SC_PAGE_SIZE")
        self.prev = (None, None, {})

    @staticmethod
    def _read_stat():
        total, cores = None, []
        with open("/proc/stat", "r") as fh:
            for line in fh:
                if not line.startswith("cpu"):
                    break
                parts = line.split()
                vals = [int(x) for x in parts[1:9]]
                entry = (sum(vals), vals[3] + vals[4])  # (total, idle+iowait)
                if parts[0] == "cpu":
                    total = entry
                else:
                    cores.append(entry)
        return total, cores

    def _read_processes(self) -> dict:
        procs = {}
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            try:
                with open(f"/proc/{entry}/stat", "rb") as fh:
                    raw = fh.read().decode("utf-8", "replace")
                lpar, rpar = raw.find("("), raw.rfind(")")
                comm = raw[lpar + 1:rpar]
                rest = raw[rpar + 2:].split()
                ticks = int(rest[11]) + int(rest[12])  # utime + stime
                rss = int(rest[21]) * self.page_size
                procs[int(entry)] = (comm, ticks, rss)
            except (OSError, IndexError, ValueError):
                continue
        return procs

    @staticmethod
    def _percent(prev, cur) -> float:
        dt = cur[0] - prev[0]
        if dt <= 0:
            return 0.0
        return round(100.0 * (dt - (cur[1] - prev[1])) / dt, 1)

    def sample(self):
        total, cores = self._read_stat()
        procs = self._read_processes()
        prev_total, prev_cores, prev_procs = self.prev
        self.prev = (total, cores, procs)
        if prev_total is None or total is None:
            return None
        dtotal = total[0] - prev_total[0]
        if dtotal <= 0:
            return None

        rows = []
        for pid, (comm, ticks, rss) in procs.items():
            before = prev_procs.get(pid)
            if before is None or before[0] != comm or ticks < before[1]:
                continue
            # 100% means one full core, like `top`.
            cpu = (ticks - before[1]) / dtotal * self.ncpu * 100.0
            rows.append({"pid": pid, "name": comm, "cpu": round(cpu, 1), "rss": rss})
        rows.sort(key=lambda r: (r["cpu"], r["rss"]), reverse=True)
        top = rows[:TOP_N]
        for row in top:
            row.update(process_details(row["pid"]))

        return {
            "percent": self._percent(prev_total, total),
            "cores": [self._percent(a, b) for a, b in zip(prev_cores, cores)],
            "count": self.ncpu,
            "processes": top,
        }


def cpu_temperature():
    """Best CPU package temperature in Celsius, or None."""
    candidates = []
    for hwmon in glob.glob("/sys/class/hwmon/hwmon*"):
        name = (read_text(os.path.join(hwmon, "name")) or "").lower()
        if name not in ("coretemp", "k10temp", "zenpower", "cpu_thermal"):
            continue
        package = None
        values = []
        for tfile in glob.glob(os.path.join(hwmon, "temp*_input")):
            value = read_int(tfile)
            if value is None or not 0 < value < 125000:
                continue
            label = (read_text(tfile.replace("_input", "_label")) or "").lower()
            if label in ("package id 0", "tctl", "tdie"):
                package = value
            values.append(value)
        if package is not None:
            return round(package / 1000.0, 1)
        if values:
            candidates.append(max(values))
    for zone in glob.glob("/sys/class/thermal/thermal_zone*"):
        ztype = (read_text(os.path.join(zone, "type")) or "").lower()
        value = read_int(os.path.join(zone, "temp"))
        if value is not None and 0 < value < 125000 and ztype in ("x86_pkg_temp", "cpu-thermal"):
            candidates.append(value)
    return round(max(candidates) / 1000.0, 1) if candidates else None


# --------------------------------------------------------------------------
# Memory
# --------------------------------------------------------------------------

def memory_info() -> dict:
    mem = {}
    with open("/proc/meminfo", "r") as fh:
        for line in fh:
            key, _, val = line.partition(":")
            mem[key.strip()] = int(val.split()[0]) * 1024
    total = mem.get("MemTotal", 0)
    used = max(0, total - mem.get("MemAvailable", 0))
    swap_total = mem.get("SwapTotal", 0)
    swap_used = max(0, swap_total - mem.get("SwapFree", 0))
    gib = 1024 ** 3
    return {
        "total_gb": round(total / gib, 2),
        "used_gb": round(used / gib, 2),
        "percent": round(used / total * 100, 1) if total else 0.0,
        "swap_total_gb": round(swap_total / gib, 2),
        "swap_used_gb": round(swap_used / gib, 2),
        "swap_percent": round(swap_used / swap_total * 100, 1) if swap_total else 0.0,
    }


# --------------------------------------------------------------------------
# Disks
# --------------------------------------------------------------------------

def _unescape_mount(value: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), value)


def iter_mounts():
    """Yield (device, mountpoint, fstype) for real block-device mounts."""
    seen = set()
    with open("/proc/mounts", "r") as fh:
        for line in fh:
            parts = line.split()
            if len(parts) < 3:
                continue
            dev, mount, fstype = parts[0], _unescape_mount(parts[1]), parts[2]
            if not dev.startswith("/dev/") or dev.startswith("/dev/loop"):
                continue
            if fstype in ("squashfs", "iso9660", "udf"):
                continue
            if mount.startswith(("/snap", "/var/snap", "/var/lib/docker")):
                continue
            if dev in seen:
                continue
            seen.add(dev)
            yield dev, mount, fstype


def base_block_devices(name: str, depth: int = 0) -> list:
    """Map a block device name (sda1, dm-0, md0, nvme0n1p2) to physical disks."""
    if depth > 6:
        return []
    path = f"/sys/class/block/{name}"
    if not os.path.exists(path):
        return []
    if os.path.exists(os.path.join(path, "partition")):
        parent = os.path.basename(os.path.dirname(os.path.realpath(path)))
        return base_block_devices(parent, depth + 1)
    slaves_dir = os.path.join(path, "slaves")
    if os.path.isdir(slaves_dir):
        found = []
        for slave in os.listdir(slaves_dir):
            found.extend(base_block_devices(slave, depth + 1))
        if found:
            return found
    return [name]


def disk_temperature(base: str):
    """Temperature of a physical disk: kernel hwmon first, smartctl as fallback."""
    patterns = (
        f"/sys/block/{base}/device/hwmon/hwmon*/temp1_input",  # SATA via drivetemp
        f"/sys/block/{base}/device/hwmon/hwmon*/temp1_input",        # NVMe
    )
    for pattern in patterns:
        for path in glob.glob(pattern):
            value = read_int(path)
            if value is not None and 0 < value < 120000:
                return round(value / 1000.0)
    exe = shutil.which("smartctl")
    if exe:
        result = run([exe, "-j", "-A", f"/dev/{base}"], timeout=5)
        if result and result.stdout:
            try:
                current = json.loads(result.stdout).get("temperature", {}).get("current")
            except ValueError:
                current = None
            if isinstance(current, (int, float)) and 0 < current < 120:
                return int(current)
    return None


class DiskSampler:
    def __init__(self) -> None:
        self._temps: dict = {}

    def _temp(self, base: str):
        cached = self._temps.get(base)
        if cached and time.time() - cached[0] < DISK_TEMP_TTL:
            return cached[1]
        value = disk_temperature(base)
        self._temps[base] = (time.time(), value)
        return value

    def sample(self) -> list:
        disks = []
        gib = 1024 ** 3
        for dev, mount, fstype in iter_mounts():
            try:
                st = os.statvfs(mount)
            except OSError:
                continue
            total = st.f_blocks * st.f_frsize
            used = (st.f_blocks - st.f_bfree) * st.f_frsize
            avail = st.f_bavail * st.f_frsize
            if total == 0:
                continue
            temps = [
                t for t in (
                    self._temp(b) for b in base_block_devices(os.path.basename(os.path.realpath(dev)))
                ) if t is not None
            ]
            disks.append({
                "mount": mount,
                "device": dev,
                "fstype": fstype,
                "total_gb": round(total / gib, 1),
                "used_gb": round(used / gib, 1),
                "free_gb": round(avail / gib, 1),
                "percent": round(used / (used + avail) * 100, 1) if (used + avail) else 0.0,
                "temp_c": max(temps) if temps else None,
            })
        return disks


# --------------------------------------------------------------------------
# GPU backends
# --------------------------------------------------------------------------

def gpu_marketing_name(vendor_hint: str, default: str) -> str:
    """Readable GPU name from lspci, if installed."""
    result = run(["lspci"], timeout=3)
    if result and result.stdout:
        for line in result.stdout.splitlines():
            if re.search(r"VGA|Display|3D", line) and vendor_hint.lower() in line.lower():
                name = line.split(": ", 1)[-1]
                name = re.sub(r"\s*\[[0-9a-f]{4}:[0-9a-f]{4}\]", "", name)
                name = re.sub(r"\s*\(rev [0-9a-f]+\)", "", name)
                return name.strip()
    return default


class GpuBackend(threading.Thread):
    """Base class: a thread that keeps the latest GPU state."""

    vendor = "GPU"

    def __init__(self, display_name: str) -> None:
        super().__init__(daemon=True, name=f"gpu-{self.vendor.lower()}")
        self.display_name = display_name
        self.lock = threading.Lock()
        self.state = {
            "ts": 0.0, "error": None, "util": 0.0, "engines": {},
            "freq_mhz": None, "power_w": None, "temp_c": None, "memory": None,
            "processes": [],
        }

    def publish(self, **fields) -> None:
        with self.lock:
            self.state.update(fields)
            self.state["ts"] = time.time()

    def poll(self) -> None:  # overridden by polling backends
        raise NotImplementedError

    def run(self) -> None:
        while not STOP.is_set():
            try:
                self.poll()
            except Exception as exc:  # keep the thread alive no matter what
                log.debug("%s poll failed: %s", self.vendor, exc)
                self.publish(error=f"{self.vendor} GPU query failed: {exc}")
            STOP.wait(INTERVAL)

    def snapshot(self) -> dict:
        with self.lock:
            st = dict(self.state)
        stale = time.time() - st["ts"] > max(6.0, INTERVAL * 3)
        available = st["ts"] > 0 and not stale and not st["error"]
        error = st["error"] or ("Waiting for the first GPU sample..." if st["ts"] == 0 else None)
        if stale and st["ts"] > 0 and not st["error"]:
            error = "GPU data is out of date."
        engines = st["engines"] if available else {}
        return {
            "vendor": self.vendor,
            "name": self.display_name,
            "available": available,
            "error": error,
            "util": round(max(engines.values(), default=0.0), 1) if available else 0.0,
            "engines": engines,
            "freq_mhz": st["freq_mhz"] if available else None,
            "power_w": st["power_w"] if available else None,
            "temp_c": st["temp_c"] if available else None,
            "memory": st["memory"] if available else None,
            "processes": [dict(p) for p in st["processes"]] if available else [],
        }


class IntelGpu(GpuBackend):
    """Intel iGPU/dGPU through a long-running `intel_gpu_top -J` process."""

    vendor = "Intel"

    def run(self) -> None:
        while not STOP.is_set():
            try:
                error = self._stream()
            except FileNotFoundError:
                error = "intel_gpu_top is not installed (sudo apt install intel-gpu-tools)."
            except Exception as exc:
                error = f"intel_gpu_top failed: {exc}"
            self.publish(error=error, engines={}, processes=[])
            STOP.wait(5.0)

    def _stream(self) -> str:
        exe = shutil.which("intel_gpu_top")
        if not exe:
            raise FileNotFoundError
        proc = subprocess.Popen(
            [exe, "-J", "-s", str(int(INTERVAL * 1000))],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        decoder = json.JSONDecoder()
        buf = ""
        try:
            fd = proc.stdout.fileno()
            while not STOP.is_set():
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                buf += chunk.decode("utf-8", "replace")
                while True:
                    buf = buf.lstrip(" \t\r\n[],")
                    if not buf:
                        break
                    try:
                        obj, end = decoder.raw_decode(buf)
                    except ValueError:
                        break  # incomplete object, wait for more data
                    buf = buf[end:]
                    if isinstance(obj, dict):
                        self._ingest(obj)
                if len(buf) > 1_000_000:
                    buf = ""
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
        stderr = (proc.stderr.read() or b"").decode("utf-8", "replace").strip()
        if "Permission denied" in stderr or "PMU" in stderr:
            return ("Permission denied reading GPU counters. Run the monitor as root "
                    "or give intel_gpu_top CAP_PERFMON (see README).")
        if stderr:
            return stderr.splitlines()[0][:200]
        return "intel_gpu_top stopped unexpectedly."

    def _ingest(self, obj: dict) -> None:
        engines: dict = {}
        for name, value in (obj.get("engines") or {}).items():
            cls = re.sub(r"/\d+$", "", name)
            busy = to_float(value.get("busy") if isinstance(value, dict) else value)
            engines[cls] = round(max(engines.get(cls, 0.0), busy), 1)

        clients: dict = {}
        for client in (obj.get("clients") or {}).values():
            try:
                pid = int(client.get("pid"))
            except (TypeError, ValueError):
                continue
            entry = clients.setdefault(
                pid, {"pid": pid, "name": client.get("name") or "?", "engines": {}}
            )
            for cls, value in (client.get("engine-classes") or {}).items():
                busy = to_float(value.get("busy") if isinstance(value, dict) else value)
                entry["engines"][cls] = round(min(100.0, entry["engines"].get(cls, 0.0) + busy), 1)
        processes = []
        for entry in clients.values():
            entry["util"] = max(entry["engines"].values(), default=0.0)
            if entry["util"] >= 0.05:
                processes.append(entry)
        processes.sort(key=lambda p: p["util"], reverse=True)

        freq = (obj.get("frequency") or {}).get("actual")
        power = obj.get("power") or {}
        watts = power.get("GPU", power.get("Package"))
        self.publish(
            error=None,
            engines=engines,
            processes=processes[:TOP_N],
            freq_mhz=round(to_float(freq)) if freq is not None else None,
            power_w=round(to_float(watts), 1) if watts is not None else None,
        )


def parse_nvidia_pmon(text: str) -> list:
    header, processes = None, []
    for line in text.splitlines():
        if line.startswith("#"):
            tokens = line.lstrip("# ").split()
            if "pid" in tokens:
                header = tokens
            continue
        if not header:
            continue
        parts = line.split(None, len(header) - 1)
        if len(parts) < len(header):
            continue
        rec = dict(zip(header, parts))
        try:
            pid = int(rec["pid"])
        except (KeyError, ValueError):
            continue
        engines = {}
        for key, label in (("sm", "Compute"), ("enc", "Encode"), ("dec", "Decode")):
            value = to_float(rec.get(key, "0").replace("-", "0"))
            if value > 0:
                engines[label] = value
        util = max(engines.values(), default=0.0)
        processes.append({
            "pid": pid, "name": rec.get("command", "?"), "engines": engines, "util": util,
        })
    processes.sort(key=lambda p: p["util"], reverse=True)
    return processes


class NvidiaGpu(GpuBackend):
    vendor = "NVIDIA"

    def poll(self) -> None:
        query = "name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw,clocks.sm"
        result = run(["nvidia-smi", f"--query-gpu={query}", "--format=csv,noheader,nounits"], 4)
        if not result or result.returncode != 0 or not result.stdout.strip():
            self.publish(error="nvidia-smi did not return data.", engines={}, processes=[])
            return
        name, util, mem_used, mem_total, temp, power, clock = [
            x.strip() for x in result.stdout.strip().splitlines()[0].split(",")
        ]
        self.display_name = name
        pmon = run(["nvidia-smi", "pmon", "-c", "1", "-s", "um"], 4)
        processes = parse_nvidia_pmon(pmon.stdout) if pmon and pmon.stdout else []
        self.publish(
            error=None,
            engines={"GPU": to_float(util)},
            freq_mhz=round(to_float(clock)) if clock.replace(".", "").isdigit() else None,
            power_w=to_float(power) if power not in ("", "[N/A]") else None,
            temp_c=to_float(temp),
            memory={"used_mb": to_float(mem_used), "total_mb": to_float(mem_total)},
            processes=[p for p in processes if p["util"] > 0][:TOP_N],
        )


class AmdGpu(GpuBackend):
    """AMD through sysfs. Overall load only; per-program data is not exposed."""

    vendor = "AMD"

    def poll(self) -> None:
        busy_files = glob.glob("/sys/class/drm/card*/device/gpu_busy_percent")
        if not busy_files:
            self.publish(error="gpu_busy_percent is not exposed by this driver.", engines={})
            return
        device = os.path.dirname(busy_files[0])
        used = read_int(os.path.join(device, "mem_info_vram_used"))
        total = read_int(os.path.join(device, "mem_info_vram_total"))
        temps = glob.glob(os.path.join(device, "hwmon", "hwmon*", "temp1_input"))
        temp = read_int(temps[0]) if temps else None
        self.publish(
            error=None,
            engines={"GPU": float(read_int(busy_files[0]) or 0)},
            temp_c=round(temp / 1000.0, 1) if temp else None,
            memory={"used_mb": used / 1048576, "total_mb": total / 1048576} if used and total else None,
        )


def detect_gpus() -> list:
    vendors = set()
    for path in glob.glob("/sys/class/drm/card[0-9]*/device/vendor"):
        text = read_text(path)
        if text:
            vendors.add(text.lower())
    gpus = []
    if "0x8086" in vendors:
        gpus.append(IntelGpu(gpu_marketing_name("Intel", "Intel graphics")))
    if "0x10de" in vendors or shutil.which("nvidia-smi"):
        gpus.append(NvidiaGpu(gpu_marketing_name("NVIDIA", "NVIDIA GPU")))
    if "0x1002" in vendors:
        gpus.append(AmdGpu(gpu_marketing_name("AMD", "AMD GPU")))
    return gpus


# --------------------------------------------------------------------------
# Collector: builds the snapshot served by the API
# --------------------------------------------------------------------------

def format_uptime(seconds: int) -> str:
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes = rem // 60
    return f"{days}d {hours}h {minutes}m" if days else f"{hours}h {minutes}m"


class Collector(threading.Thread):
    def __init__(self, gpus: list) -> None:
        super().__init__(daemon=True, name="collector")
        self.gpus = gpus
        self.cpu = CpuSampler()
        self.disks = DiskSampler()
        self.lock = threading.Lock()
        self.snapshot = {"ready": False}
        self.history = {k: collections.deque(maxlen=HISTORY_POINTS) for k in ("cpu", "gpu", "mem")}
        self.uname = os.uname()

    def collect(self):
        cpu = self.cpu.sample()
        if cpu is None:
            return None
        memory = memory_info()
        gpus = [g.snapshot() for g in self.gpus]
        for gpu in gpus:
            for proc in gpu["processes"]:
                proc.update(process_details(proc["pid"]))
        disks = self.disks.sample()
        with open("/proc/uptime", "r") as fh:
            uptime = int(float(fh.read().split()[0]))

        self.history["cpu"].append(cpu["percent"])
        self.history["mem"].append(memory["percent"])
        self.history["gpu"].append(max((g["util"] for g in gpus), default=0.0))

        cpu["temp_c"] = cpu_temperature()
        return {
            "ready": True,
            "time": time.time(),
            "interval": INTERVAL,
            "hostname": self.uname.nodename,
            "kernel": self.uname.release,
            "uptime": format_uptime(uptime),
            "load": [round(x, 2) for x in os.getloadavg()],
            "cpu": cpu,
            "memory": memory,
            "gpus": gpus,
            "disks": disks,
            "history": {k: list(v) for k, v in self.history.items()},
        }

    def run(self) -> None:
        self.cpu.sample()  # prime the counters
        STOP.wait(0.5)
        while not STOP.is_set():
            try:
                data = self.collect()
                if data:
                    with self.lock:
                        self.snapshot = data
            except Exception:
                log.exception("collection failed")
            STOP.wait(INTERVAL)

    def get(self) -> dict:
        with self.lock:
            return self.snapshot


# --------------------------------------------------------------------------
# Web interface
# --------------------------------------------------------------------------

HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Server monitor</title>
<style>
  :root {
    color-scheme: light dark;
    --bg: #f4f6f8;
    --surface: #ffffff;
    --surface-soft: #f8fafc;
    --ink: #0f172a;
    --muted: #64748b;
    --rule: #e2e8f0;
    --wash: #eef2f6;
    --shadow: 0 1px 2px rgba(15, 23, 42, 0.04), 0 8px 24px -12px rgba(15, 23, 42, 0.08);
    --cpu: #2563eb;
    --gpu: #d97706;
    --mem: #059669;
    --temp: #7c3aed;
    --ok: #059669;
    --warm: #d97706;
    --hot: #dc2626;
    --radius: 14px;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #090f16;
      --surface: #0f1722;
      --surface-soft: #131d2b;
      --ink: #f1f5f9;
      --muted: #94a3b8;
      --rule: #1e293b;
      --wash: #1a2536;
      --shadow: 0 1px 2px rgba(0, 0, 0, 0.25), 0 12px 28px -14px rgba(0, 0, 0, 0.55);
      --cpu: #60a5fa;
      --gpu: #fbbf24;
      --mem: #34d399;
      --temp: #a78bfa;
      --ok: #34d399;
      --warm: #fbbf24;
      --hot: #f87171;
    }
  }
  *, *::before, *::after { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 28px clamp(16px, 4vw, 48px) 44px;
    background: var(--bg);
    color: var(--ink);
    font: 14.5px/1.5 ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    -webkit-font-smoothing: antialiased;
  }
  .wrap { max-width: 1200px; margin: 0 auto; }

  header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px 24px;
    margin-bottom: 24px;
    padding-bottom: 16px;
    border-bottom: 1px solid var(--rule);
  }
  .brand { display: flex; flex-wrap: wrap; align-items: baseline; gap: 8px 18px; }
  h1 {
    margin: 0;
    font-size: 1.55rem;
    font-weight: 700;
    letter-spacing: -0.02em;
  }
  .meta {
    color: var(--muted);
    display: flex;
    flex-wrap: wrap;
    gap: 6px 10px;
    font-size: 0.86rem;
  }
  .meta span + span::before { content: "•"; margin-right: 10px; opacity: 0.55; }

  .status {
    background: var(--surface);
    border: 1px solid var(--rule);
    border-radius: 999px;
    padding: 6px 13px;
    color: var(--muted);
    font-size: 0.82rem;
    font-weight: 500;
    display: inline-flex;
    align-items: center;
    gap: 8px;
    box-shadow: var(--shadow);
  }
  .dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: var(--ok);
    box-shadow: 0 0 0 3px color-mix(in srgb, var(--ok) 22%, transparent);
    transition: background-color 0.2s ease;
  }
  .dot.off {
    background: var(--hot);
    box-shadow: 0 0 0 3px color-mix(in srgb, var(--hot) 22%, transparent);
  }

  .band {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
    gap: 16px;
  }
  .gauge {
    position: relative;
    overflow: hidden;
    background: var(--surface);
    border: 1px solid var(--rule);
    border-radius: var(--radius);
    padding: 18px 20px 18px;
    box-shadow: var(--shadow);
    min-width: 0;
    display: flex;
    flex-direction: column;
  }
  .gauge::before {
    content: "";
    position: absolute;
    top: 0; left: 0; right: 0;
    height: 3px;
    background: var(--accent, var(--cpu));
    opacity: 0.9;
  }
  .g-cpu { --accent: var(--cpu); }
  .g-gpu { --accent: var(--gpu); }
  .g-mem { --accent: var(--mem); }
  .g-temp { --accent: var(--temp); }

  .label {
    color: var(--muted);
    font-size: 0.78rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .num {
    margin-top: 6px;
    font-size: 2.75rem;
    line-height: 1.08;
    font-weight: 600;
    font-variant-numeric: tabular-nums;
    letter-spacing: -0.03em;
  }
  .num small {
    font-size: 1.05rem;
    font-weight: 500;
    color: var(--muted);
    margin-left: 4px;
    letter-spacing: 0;
  }
  .detail {
    color: var(--muted);
    font-size: 0.83rem;
    min-height: 1.3em;
    margin-top: 4px;
    overflow-wrap: anywhere;
  }
  .detail.error { color: var(--warm); font-weight: 500; }

  svg.spark {
    display: block;
    width: 100%;
    height: 36px;
    margin-top: auto;
    padding-top: 10px;
  }
  svg.spark polyline {
    fill: none;
    stroke-width: 2;
    stroke-linecap: round;
    stroke-linejoin: round;
    vector-effect: non-scaling-stroke;
  }
  .g-cpu .num { color: var(--cpu); }
  .g-cpu polyline { stroke: var(--cpu); }
  .g-gpu .num { color: var(--gpu); }
  .g-gpu polyline { stroke: var(--gpu); }
  .g-mem .num { color: var(--mem); }

  .cores {
    display: flex;
    gap: 3px;
    align-items: flex-end;
    height: 28px;
    margin-top: 12px;
  }
  .core {
    flex: 1;
    max-width: 18px;
    height: 100%;
    background: var(--wash);
    border-radius: 3px;
    position: relative;
    overflow: hidden;
  }
  .core i {
    position: absolute;
    left: 0; right: 0; bottom: 0;
    background: var(--cpu);
    border-radius: 2px 2px 0 0;
    transition: height 0.25s ease;
  }

  .bar {
    height: 7px;
    background: var(--wash);
    border-radius: 999px;
    overflow: hidden;
    margin-top: 12px;
  }
  .fill {
    height: 100%;
    background: var(--ok);
    border-radius: 999px;
    transition: width 0.25s ease, background-color 0.2s ease;
  }
  .fill.warm { background: var(--warm); }
  .fill.hot { background: var(--hot); }

  .temp-ok { color: var(--ok); }
  .temp-warm { color: var(--warm); }
  .temp-hot { color: var(--hot); }

  .columns {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(430px, 1fr));
    gap: 20px;
    margin-top: 24px;
  }
  @media (max-width: 520px) { .columns { grid-template-columns: 1fr; } }

  section.block {
    margin-top: 20px;
    background: var(--surface);
    border: 1px solid var(--rule);
    border-radius: var(--radius);
    padding: 18px 20px;
    box-shadow: var(--shadow);
  }
  .columns section.block { margin-top: 0; }

  h2 {
    font-size: 0.98rem;
    font-weight: 650;
    letter-spacing: -0.01em;
    margin: 0 0 12px;
  }

  table {
    width: 100%;
    border-collapse: collapse;
    font-variant-numeric: tabular-nums;
  }
  th {
    text-align: left;
    font-weight: 600;
    color: var(--muted);
    font-size: 0.76rem;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    padding: 0 10px 10px 0;
    border-bottom: 1px solid var(--rule);
  }
  td {
    padding: 9px 10px 9px 0;
    border-bottom: 1px solid var(--rule);
    vertical-align: middle;
  }
  tbody tr:last-child td { border-bottom: none; }
  tbody tr:hover { background: var(--surface-soft); }

  th.r, td.r { text-align: right; padding-right: 0; }
  td .name { font-weight: 600; color: var(--ink); }
  td .sub {
    display: inline-block;
    color: var(--muted);
    font-size: 0.78rem;
    margin-top: 1px;
  }
  .badge {
    display: inline-block;
    margin-left: 6px;
    padding: 1px 6px;
    border-radius: 999px;
    background: var(--wash);
    color: var(--muted);
    font-size: 0.7rem;
    font-weight: 600;
    vertical-align: middle;
  }
  td.empty {
    color: var(--muted);
    padding: 18px 4px;
    text-align: center;
    font-size: 0.86rem;
  }
  td.empty.error { color: var(--warm); font-weight: 500; }
  .tablewrap { overflow-x: auto; }
  td.barcell { width: 26%; min-width: 96px; padding-right: 0; }
  td.barcell .bar { margin-top: 0; }

  footer {
    margin-top: 22px;
    padding: 0 4px;
    color: var(--muted);
    font-size: 0.8rem;
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    gap: 8px;
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <h1 id="host">Server monitor</h1>
      <div class="meta"><span id="kernel"></span><span id="uptime"></span></div>
    </div>
    <div class="status"><span class="dot off" id="dot"></span><span id="status">Connecting</span></div>
  </header>

  <div class="band">
    <div class="gauge g-cpu">
      <div class="label">CPU</div>
      <div class="num"><span id="cpu-num">--</span><small>%</small></div>
      <div class="detail" id="cpu-detail">&nbsp;</div>
      <div class="cores" id="cores" aria-label="Load per CPU thread"></div>
      <svg class="spark" id="cpu-spark" viewBox="0 0 120 30" preserveAspectRatio="none" aria-hidden="true"><polyline points=""/></svg>
    </div>
    <div class="gauge g-gpu">
      <div class="label" id="gpu-label">GPU</div>
      <div class="num"><span id="gpu-num">--</span><small>%</small></div>
      <div class="detail" id="gpu-detail">&nbsp;</div>
      <svg class="spark" id="gpu-spark" viewBox="0 0 120 30" preserveAspectRatio="none" aria-hidden="true"><polyline points=""/></svg>
    </div>
    <div class="gauge g-mem">
      <div class="label">Memory</div>
      <div class="num"><span id="mem-num">--</span><small>%</small></div>
      <div class="detail" id="mem-detail">&nbsp;</div>
      <div class="bar"><div class="fill" id="mem-fill" style="width:0"></div></div>
      <div class="detail" id="swap-detail">&nbsp;</div>
    </div>
    <div class="gauge g-temp">
      <div class="label">CPU temperature</div>
      <div class="num" id="temp-wrap"><span id="temp-num">--</span><small>&deg;C</small></div>
      <div class="detail" id="temp-detail">&nbsp;</div>
    </div>
  </div>

  <div class="columns">
    <section class="block">
      <h2>Programs using the CPU</h2>
      <div class="tablewrap"><table>
        <thead><tr><th>Program</th><th class="r">PID</th><th class="r">CPU</th><th class="r">Memory</th></tr></thead>
        <tbody id="cpu-rows"></tbody>
      </table></div>
    </section>
    <section class="block">
      <h2>Programs using the GPU</h2>
      <div class="tablewrap"><table>
        <thead><tr><th>Program</th><th class="r">PID</th><th>Engines</th><th class="r">Load</th></tr></thead>
        <tbody id="gpu-rows"></tbody>
      </table></div>
    </section>
  </div>

  <section class="block">
    <h2>Storage</h2>
    <div class="tablewrap"><table>
      <thead><tr><th>Mount</th><th>Device</th><th class="r">Temp</th><th class="r">Used</th><th></th></tr></thead>
      <tbody id="disk-rows"></tbody>
    </table></div>
  </section>

  <footer>
    <span>100% on a program means one full CPU thread, like in top.</span>
    <span>Refreshes every <strong id="every">2</strong> s.</span>
  </footer>
</div>

<script>
(() => {
  const REFRESH = __REFRESH_MS__;
  const $ = (id) => document.getElementById(id);

  // All text goes through textContent, so process names can never inject HTML.
  const el = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  };
  const cell = (content, cls) => {
    const td = el("td", cls);
    if (content instanceof Node) td.append(content); else td.textContent = content;
    return td;
  };
  const level = (p) => (p >= 85 ? "hot" : p >= 70 ? "warm" : "");
  const tempLevel = (t) => (t >= 80 ? "hot" : t >= 65 ? "warm" : "ok");
  const bytes = (b) => (b >= 1073741824 ? (b / 1073741824).toFixed(1) + " GB" : Math.round(b / 1048576) + " MB");
  const size = (gb) => (gb >= 1000 ? (gb / 1024).toFixed(1) + " TB" : gb.toFixed(0) + " GB");

  function bar(percent) {
    const wrap = el("div", "bar");
    const fill = el("div", "fill " + level(percent));
    fill.style.width = Math.min(100, percent) + "%";
    wrap.append(fill);
    return wrap;
  }

  function spark(id, values) {
    const line = $(id).querySelector("polyline");
    const n = values.length;
    line.setAttribute("points", values.map((v, i) => {
      const x = n > 1 ? (i / (n - 1)) * 120 : 120;
      const y = 29 - (Math.min(100, v) / 100) * 27;
      return x.toFixed(1) + "," + y.toFixed(1);
    }).join(" "));
  }

  function program(name, user, cmd, badge) {
    const box = el("span");
    const title = el("span", "name", name);
    box.append(title);
    if (badge) box.append(el("span", "badge", badge));
    box.append(el("span", "sub", " · " + user));
    if (cmd) box.title = cmd;
    return box;
  }

  function emptyRow(cols, text, isError) {
    const tr = el("tr");
    const td = cell(text, "empty" + (isError ? " error" : ""));
    td.colSpan = cols;
    tr.append(td);
    return tr;
  }

  function render(d) {
    $("host").textContent = d.hostname;
    $("kernel").textContent = "Linux " + d.kernel;
    $("uptime").textContent = "Up " + d.uptime;
    $("every").textContent = d.interval;

    // CPU
    $("cpu-num").textContent = Math.round(d.cpu.percent);
    $("cpu-detail").textContent = "Load " + d.load.join(", ") + " on " + d.cpu.count + " threads";
    const cores = $("cores");
    cores.replaceChildren(...d.cpu.cores.map((p) => {
      const box = el("div", "core"); const f = el("i");
      f.style.height = Math.max(2, p) + "%"; box.title = p + "%"; box.append(f); return box;
    }));
    spark("cpu-spark", d.history.cpu);

    // GPU (first GPU drives the headline number)
    const g = d.gpus[0];
    if (g) {
      $("gpu-label").textContent = "GPU, " + g.name;
      $("gpu-num").textContent = Math.round(g.util);
      const detail = $("gpu-detail");
      detail.classList.toggle("error", !g.available);
      if (g.available) {
        const parts = Object.entries(g.engines).map(([k, v]) => k + " " + Math.round(v) + "%");
        if (g.freq_mhz) parts.push(g.freq_mhz + " MHz");
        if (g.power_w) parts.push(g.power_w + " W");
        detail.textContent = parts.join(", ") || "Idle";
      } else {
        detail.textContent = g.error || "No data";
      }
    } else {
      $("gpu-label").textContent = "GPU";
      $("gpu-num").textContent = "--";
      $("gpu-detail").textContent = "No GPU found";
    }
    spark("gpu-spark", d.history.gpu);

    // Memory
    $("mem-num").textContent = Math.round(d.memory.percent);
    $("mem-detail").textContent = d.memory.used_gb + " of " + d.memory.total_gb + " GB in use";
    const mf = $("mem-fill"); mf.style.width = d.memory.percent + "%"; mf.className = "fill " + level(d.memory.percent);
    $("swap-detail").textContent = d.memory.swap_total_gb
      ? "Swap " + d.memory.swap_used_gb + " of " + d.memory.swap_total_gb + " GB" : "No swap";

    // Temperature
    const hottest = d.disks.reduce((m, x) => (x.temp_c != null && x.temp_c > m ? x.temp_c : m), 0);
    $("temp-num").textContent = d.cpu.temp_c != null ? Math.round(d.cpu.temp_c) : "--";
    $("temp-wrap").className = "num " + (d.cpu.temp_c != null ? "temp-" + tempLevel(d.cpu.temp_c) : "");
    $("temp-detail").textContent = hottest ? "Hottest disk " + hottest + "\u00B0C" : "No disk temperature available";

    // CPU programs
    $("cpu-rows").replaceChildren(...(d.cpu.processes.length ? d.cpu.processes.map((p) => {
      const tr = el("tr");
      tr.append(cell(program(p.name, p.user, p.cmd)), cell(String(p.pid), "r"),
                cell(p.cpu.toFixed(1) + "%", "r"), cell(bytes(p.rss), "r"));
      return tr;
    }) : [emptyRow(4, "Collecting the first samples...")]));

    // GPU programs
    const gpuProcs = d.gpus.flatMap((x) => x.processes.map((p) => ({ ...p, gpu: x.vendor })));
    gpuProcs.sort((a, b) => b.util - a.util);
    let rows;
    if (gpuProcs.length) {
      rows = gpuProcs.map((p) => {
        const tr = el("tr");
        const engines = Object.entries(p.engines).filter(([, v]) => v > 0)
          .map(([k, v]) => k + " " + Math.round(v) + "%").join(", ");
        tr.append(cell(program(p.name, p.user || "", p.cmd, p.gpu)), cell(String(p.pid), "r"),
                  cell(engines || "-"), cell(p.util.toFixed(0) + "%", "r"));
        return tr;
      });
    } else if (g && g.error) {
      rows = [emptyRow(4, g.error, true)];
    } else if (g && !g.processes.length && g.vendor === "AMD") {
      rows = [emptyRow(4, "AMD drivers do not report load per program.")];
    } else {
      rows = [emptyRow(4, g ? "No program is using the GPU right now." : "No GPU found.")];
    }
    $("gpu-rows").replaceChildren(...rows);

    // Storage
    $("disk-rows").replaceChildren(...d.disks.map((x) => {
      const tr = el("tr");
      const temp = x.temp_c != null ? el("span", "temp-" + tempLevel(x.temp_c), x.temp_c + "\u00B0C") : "n/a";
      const used = el("span", null, x.used_gb.toFixed(0) + " of " + size(x.total_gb));
      used.append(el("span", "sub", " · " + x.percent + "% full"));
      tr.append(cell(x.mount), cell(x.device), cell(temp, "r"), cell(used, "r"), cell(bar(x.percent), "barcell"));
      return tr;
    }));
  }

  function setStatus(ok, text) {
    $("dot").className = "dot" + (ok ? "" : " off");
    $("status").textContent = text;
  }

  async function tick() {
    try {
      const res = await fetch("api/metrics", { cache: "no-store" });
      if (!res.ok) throw new Error("HTTP " + res.status);
      const d = await res.json();
      if (d.ready) { render(d); setStatus(true, "Updated " + new Date().toLocaleTimeString()); }
      else setStatus(false, "Starting");
    } catch (e) {
      setStatus(false, "Server not reachable");
    } finally {
      setTimeout(tick, REFRESH);
    }
  }
  tick();
})();
</script>
</body>
</html>
"""


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = f"ServerMonitor/{__version__}"
    collector: Collector  # set in main()

    def _authorized(self) -> bool:
        if not AUTH_PASSWORD:
            return True
        header = self.headers.get("Authorization", "")
        if header.startswith("Basic "):
            try:
                user, _, password = base64.b64decode(header[6:]).decode("utf-8").partition(":")
            except Exception:
                return False
            ok_user = hmac.compare_digest(user.encode(), AUTH_USER.encode())
            ok_pass = hmac.compare_digest(password.encode(), AUTH_PASSWORD.encode())
            return ok_user and ok_pass
        return False

    def _send(self, code: int, body: bytes, content_type: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 (http.server naming)
        path = self.path.split("?", 1)[0]
        if path == "/healthz":
            return self._send(200, b"ok\n", "text/plain; charset=utf-8")
        if not self._authorized():
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="Server monitor"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path in ("/", "/index.html"):
            page = HTML_PAGE.replace("__REFRESH_MS__", str(int(INTERVAL * 1000)))
            return self._send(200, page.encode("utf-8"), "text/html; charset=utf-8")
        if path == "/api/metrics":
            payload = json.dumps(self.collector.get()).encode("utf-8")
            return self._send(200, payload, "application/json")
        self._send(404, b"Not found\n", "text/plain; charset=utf-8")

    def log_message(self, fmt, *args) -> None:  # silence per-request logging
        pass


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("MONITOR_LOG", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(message)s",
    )
    gpus = detect_gpus()
    for gpu in gpus:
        gpu.start()
    collector = Collector(gpus)
    collector.start()
    Handler.collector = collector

    server = http.server.ThreadingHTTPServer((HOST, PORT), Handler)
    server.daemon_threads = True

    def shutdown(signum, _frame) -> None:
        log.info("Received signal %s, shutting down", signum)
        STOP.set()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)

    if os.geteuid() != 0:
        log.warning("Not running as root: GPU counters, per-program GPU data and "
                    "SMART disk temperatures may be unavailable (see README).")
    if not AUTH_PASSWORD and HOST not in ("127.0.0.1", "localhost", "::1"):
        log.warning("Listening on %s without a password. Set MONITOR_PASSWORD or "
                    "bind to 127.0.0.1.", HOST)
    log.info("Server Monitor %s listening on http://%s:%d (GPUs: %s)", __version__, HOST, PORT,
             ", ".join(g.vendor for g in gpus) or "none")
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
