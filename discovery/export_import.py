import csv
import json
from pathlib import Path

TABLES = ("assets", "communications")


# A table's columns, read from the database itself: (name, type, required)
def columns(db, table):
    return [(c[1], c[2], bool(c[3] or c[5])) for c in db.execute(f"PRAGMA table_info({table})")]


# The whole inventory as plain Python: {"assets": [{column: value}, ...], "communications": [...]}
def read_tables(db):
    data = {}
    for table in TABLES:
        names = [name for name, _, _ in columns(db, table)]
        data[table] = [dict(zip(names, row)) for row in db.execute(f"SELECT * FROM {table}")]
    return data


# One JSON file holding both tables
def export_json(db, path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(read_tables(db), indent=2), encoding="utf-8")


# One CSV file per table (assets.csv, communications.csv), easy to open in Excel
def export_csv(db, folder):
    Path(folder).mkdir(parents=True, exist_ok=True)
    for table, rows in read_tables(db).items():
        names = [name for name, _, _ in columns(db, table)]
        with open(Path(folder) / f"{table}.csv", "w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=names)
            writer.writeheader()
            writer.writerows(rows)


TYPES = {"TEXT": str, "INTEGER": int, "REAL": (int, float)}

# Checks imported data against the database's own schema. Raises ValueError if anything is wrong
def check(db, data):
    problems = []
    for table in TABLES:
        rows = data.get(table) if isinstance(data, dict) else None
        if not isinstance(rows, list):
            problems.append(f"'{table}' is missing or not a list")
            continue
        cols = columns(db, table)
        names = {name for name, _, _ in cols}
        for i, row in enumerate(rows):
            if not isinstance(row, dict) or set(row) != names:
                problems.append(f"{table} row {i}: wrong columns")
                continue
            for name, kind, required in cols:
                value = row[name]
                if value is None:
                    if required:
                        problems.append(f"{table} row {i}: {name} is empty")
                elif isinstance(value, bool) or not isinstance(value, TYPES[kind]):
                    problems.append(f"{table} row {i}: {name} should be {kind}, got {value!r}")
    if problems:
        raise ValueError("import rejected: " + "; ".join(problems))

# CSV stores everything as text: turn it back into the column's type ('' means empty)
def from_text(value, kind):
    if value == "":
        return None
    try:
        return {"INTEGER": int, "REAL": float}.get(kind, str)(value)
    except ValueError:
        return value          # left as text, so check() reports it


# Replaces the inventory with the imported data: checked first, then all rows or none
def write_tables(db, data):
    check(db, data)
    with db:
        for table in TABLES:
            names = [name for name, _, _ in columns(db, table)]
            db.execute(f"DELETE FROM {table}")
            db.executemany(f"INSERT INTO {table} VALUES ({', '.join('?' * len(names))})",
                           [[row[name] for name in names] for row in data[table]])


# Import from the JSON file made by export_json
def import_json(db, path):
    write_tables(db, json.loads(Path(path).read_text(encoding="utf-8")))


# The two CSV files made by export_csv, each value turned back into its column's type
def read_csv(db, folder):
    data = {}
    for table in TABLES:
        kinds = {name: kind for name, kind, _ in columns(db, table)}
        with open(Path(folder) / f"{table}.csv", newline="", encoding="utf-8") as file:
            data[table] = [{name: from_text(value, kinds.get(name, "TEXT")) for name, value in row.items()}
                           for row in csv.DictReader(file)]
    return data


# Import from the two CSV files made by export_csv
def import_csv(db, folder):
    write_tables(db, read_csv(db, folder))

