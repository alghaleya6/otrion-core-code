import sqlite3
from datetime import datetime
from pathlib import Path


# Copies one SQLite database into another safely, even while the tool has it open
def copy_database(source, target):
    src = sqlite3.connect(source)
    dst = sqlite3.connect(target)
    src.backup(dst)
    dst.close()
    src.close()


KEEP_UNDO = 10   # automatic undo copies kept (student's choice, 3 Dec 2026); backups made on purpose are never deleted


# Makes a timestamped copy, e.g. data/backups/inventory_2026-10-19T14-30-00.db, then applies the retention policy
def backup(db_path, folder, label=""):
    Path(folder).mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y-%m-%dT%H-%M-%S")   # '-' not ':' (Windows file names)
    target = Path(folder) / f"inventory_{stamp}{label}.db"
    copy_database(db_path, target)
    prune_undo(folder)
    return target


# Retention: deletes the oldest automatic undo copies (made before a restore or an import), keeping the newest few
def prune_undo(folder, keep=KEEP_UNDO):
    undo = [path for path in list_backups(folder) if path.stem.endswith(("_pre-restore", "_pre-import"))]
    for path in undo[:-keep]:
        path.unlink()


# The backups in a folder, oldest first (the timestamp in the name sorts by time)
def list_backups(folder):
    return sorted(Path(folder).glob("inventory_*.db"))

# Puts a backup back. The current database is backed up first, so a restore can be undone
def restore(backup_path, db_path, folder):
    if not Path(backup_path).is_file():
        raise FileNotFoundError(f"no backup at {backup_path}")
    check = sqlite3.connect(backup_path)
    tables = [row[0] for row in check.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
    check.close()
    if "assets" not in tables:
        raise ValueError(f"{backup_path} is not an inventory backup")
    undo = backup(db_path, folder, label="_pre-restore")
    copy_database(backup_path, db_path)
    return undo
