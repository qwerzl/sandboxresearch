#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Repair an existing iOS guest's widget jobs on Apple Silicon. Restart iDroid to apply."""

import os
from pathlib import Path
import plistlib
import stat
import tempfile


# Match fwprep's widget dependencies without replacing the rest of a working
# guest's launchd cache. Control actions need both linkd and siriactionsd.
# Wallet and Screen Time extensions otherwise hit the widget watchdog.
ON_DEMAND = ("linkd", "siriactionsd", "financed", "ScreenTimeAgent", "dmd")


def repair(jobs, firmware):
    for name in ("chronod", "weatherd", *ON_DEMAND):
        label = "com.apple." + name
        key = f"/System/Library/LaunchDaemons/{label}.plist"
        source = firmware.get(key, {})
        job = dict(jobs.get(key, source))
        if source.get("Label") != label or job.get("Label") != label:
            raise ValueError(f"missing or mismatched iOS job {label}")
        if name == "chronod":
            job["RunAtLoad"] = True
        elif key not in jobs:
            for trigger in ("RunAtLoad", "KeepAlive", "LaunchEvents"):
                job.pop(trigger, None)
        if name == "weatherd" and "LaunchEvents" in source:
            job["LaunchEvents"] = {**source["LaunchEvents"], **job.get("LaunchEvents", {})}

        # Even a directory hint loads MallocStackLogging during libSystem
        # initialization. On the Mac backend chronod and siriactionsd trap there.
        if name in ("chronod", "siriactionsd") and "EnvironmentVariables" in job:
            env = dict(job["EnvironmentVariables"])
            env.pop("MallocStackLoggingDirectory", None)
            job["EnvironmentVariables"] = env
        jobs[key] = job


def main():
    default = Path(__file__).resolve().parents[1] / "work" / "root"
    root = Path(os.environ.get("IDROID_ROOT") or default).resolve()
    cache = root / "System/Library/xpc/launchd.plist"
    original = cache.with_suffix(".plist.orig")
    if root == Path("/") or any(root not in p.resolve().parents for p in (cache, original)):
        raise SystemExit("Expected an iDroid guest root")
    if not (cache.parent / ".launchd.pruned").is_file():
        raise SystemExit("Expected a prepared iDroid launchd cache")
    before = cache.read_bytes()
    doc = plistlib.loads(before)
    jobs = doc["LaunchDaemons"]
    old_jobs = jobs.copy()
    repair(jobs, plistlib.loads(original.read_bytes())["LaunchDaemons"])
    if jobs == old_jobs:
        print("Widget jobs already configured")
        return

    data = plistlib.dumps(doc, fmt=plistlib.FMT_BINARY, sort_keys=False)
    with tempfile.NamedTemporaryFile(dir=root.parent, prefix="launchd-before-widgets-",
                                     suffix=".plist", delete=False) as backup:
        backup.write(before)
    print(f"Backup saved to {backup.name}")
    with tempfile.TemporaryDirectory(dir=cache.parent) as stage:
        tmp = Path(stage) / cache.name
        tmp.write_bytes(data)
        tmp.chmod(stat.S_IMODE(cache.stat().st_mode))
        if cache.read_bytes() != before:
            raise SystemExit("Guest launchd cache changed during repair. Please retry.")
        os.replace(tmp, cache)
    print("Widget jobs configured. Restart iDroid to apply.")


if __name__ == "__main__":
    main()
