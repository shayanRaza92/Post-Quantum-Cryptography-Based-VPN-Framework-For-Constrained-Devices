#!/usr/bin/env python3
"""./run.sh --reset-password: forgets the admin password and logs out every session. The next visit to
the dashboard asks for a new password. Nothing else (events, audit log, settings) is changed."""
import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vpn.api.auth import Auth            # noqa: E402
from vpn.core.config import data_dir     # noqa: E402
from vpn.core.db import Database         # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", type=Path, default=None)
    a = ap.parse_args()
    path = (a.data_dir or data_dir()) / "dashboard.db"
    if not path.exists():
        print("No dashboard database yet: nothing to reset.")
        return
    db = Database(path)
    Auth(db).reset()
    db.execute("INSERT INTO audit (ts, actor, action, device, ok, message, details) VALUES (?,?,?,?,?,?,?)",
               (time.time(), "local terminal", "admin_password_reset", None, 1,
                "Admin password reset with ./run.sh --reset-password", "{}"))
    db.close()
    print("Admin password removed. Start the dashboard and open it to create a new one.")


if __name__ == "__main__":
    main()
