"""Passive Windows autorun change detector for the process monitor.

Compare value fingerprints locally. Never send the registry contents or
pretend that a snapshot difference was a Sysmon event.
"""
import hashlib
import os
import uuid
from datetime import datetime, timezone


def snapshot():
    if os.name != "nt":
        return {}
    import winreg
    result = {}
    for hive, root in (("HKLM",winreg.HKEY_LOCAL_MACHINE), ("HKCU",winreg.HKEY_CURRENT_USER)):
        for leaf in ("Run","RunOnce"):
            path = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\" + leaf
            try:
                with winreg.OpenKey(root, path, 0, winreg.KEY_READ) as key:
                    for i in range(winreg.QueryInfoKey(key)[1]):
                        name, data, kind = winreg.EnumValue(key, i)
                        identity = hive + "\\" + path + "\\" + name
                        result[identity] = hashlib.sha256(repr((kind,data)).encode("utf-8","surrogatepass")).digest()
            except FileNotFoundError:
                continue
    return result


def changes(previous, current, host):
    if previous is None:
        return []
    stamp = datetime.now(timezone.utc).isoformat()
    rows = []
    for path, fingerprint in current.items():
        if previous.get(path) == fingerprint:
            continue
        capture = str(uuid.uuid4())
        rows.append(dict(event_type="registry",event_action="run_key_set",source_type="process_monitor",
                         channel="Windows registry snapshot",capture_id=capture,source_event_id="snapshot:"+capture,
                         original_timestamp=stamp,host_name=host,file_name=path[-256:]))
    return rows
