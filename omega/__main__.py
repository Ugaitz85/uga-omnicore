import argparse
import ast
import hashlib
import json
import os
import sqlite3
import time
from pathlib import Path
from .integrity import inspect_integrity

KINDS = ('inventory', 'python-check', 'integrity')
SKIP = {'.git', '.venv', 'venv', 'node_modules', '__pycache__', 'dist', 'build', '.gradle', '.idea', '.cache', '.omega', 'secrets', '.ssh', '.aws'}
MAX_FILES = 4000
MAX_DIRS = 1000
MAX_BYTES = 512 * 1024


def connect(path):
    p = Path(path).expanduser().resolve()
    p.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(p, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA foreign_keys=ON')
    db.execute('PRAGMA journal_mode=WAL')
    db.executescript('''
    CREATE TABLE IF NOT EXISTS project(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, root TEXT UNIQUE NOT NULL);
    CREATE TABLE IF NOT EXISTS job(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL REFERENCES project(id), kind TEXT NOT NULL, priority INTEGER NOT NULL, state TEXT NOT NULL DEFAULT 'queued', created REAL NOT NULL, started REAL, ended REAL, result TEXT);
    CREATE UNIQUE INDEX IF NOT EXISTS unique_active ON job(project_id,kind) WHERE state IN ('queued','running');
    ''')
    return db


def register(db, name, root):
    root = Path(root).expanduser().resolve(strict=True)
    if not root.is_dir() or root == Path(root.anchor) or root == Path.home().resolve():
        raise ValueError('Selecciona una carpeta de proyecto, no la raiz del disco o el perfil completo')
    if not name.strip() or len(name) > 80:
        raise ValueError('Nombre de proyecto invalido')
    with db:
        db.execute('INSERT INTO project(name,root) VALUES (?,?)', (name, str(root)))


def enqueue(db, name, kind, priority=5):
    if kind not in KINDS or not 1 <= priority <= 10:
        raise ValueError('Tipo o prioridad invalida')
    with db:
        row = db.execute('SELECT id FROM project WHERE name=?', (name,)).fetchone()
        if not row:
            raise ValueError('Proyecto no registrado')
        cur = db.execute('INSERT OR IGNORE INTO job(project_id,kind,priority,created) VALUES (?,?,?,?)', (row['id'], kind, priority, time.time()))
        return cur.rowcount == 1


def claim(db):
    # Adaptacion acotada: prioriza clases con fallos recientes y aplica envejecimiento.
    # Nunca cambia permisos, codigo ni objetivos.
    db.execute('BEGIN IMMEDIATE')
    try:
        row = db.execute('''SELECT j.*, p.root, p.name FROM job j JOIN project p ON p.id=j.project_id
        WHERE j.state='queued' ORDER BY
        (j.priority + MIN(10, MAX(0,(?-j.created)/3600)) +
        2*COALESCE((SELECT AVG(CASE WHEN h.state='failed' THEN 1.0 ELSE 0.0 END)
        FROM (SELECT state FROM job WHERE project_id=j.project_id AND kind=j.kind AND state IN ('done','failed') ORDER BY id DESC LIMIT 10) h),0)) DESC, j.id ASC LIMIT 1''', (time.time(),)).fetchone()
        if row:
            db.execute("UPDATE job SET state='running', started=? WHERE id=?", (time.time(), row['id']))
        db.commit()
        return row
    except BaseException:
        db.rollback()
        raise


def inspect(root, kind):
    base = Path(root).resolve(strict=True)
    if not base.is_dir() or base != Path(root):
        raise ValueError('La ruta registrada ha cambiado')
    if kind == 'integrity':
        return inspect_integrity(base)
    files = 0
    checked = 0
    directories = 0
    incomplete_python = 0
    skipped = 0
    truncated = False
    errors = []
    manifest = set()
    digest = hashlib.sha256()
    known = {'package.json', 'pyproject.toml', 'requirements.txt', 'gradlew', 'gradlew.bat', 'settings.gradle', 'settings.gradle.kts', 'Cargo.toml', 'manifest.json', 'Dockerfile', 'compose.yaml', 'docker-compose.yml'}
    def walk_error(exc):
        errors.append({'path': '(directorio)', 'error': type(exc).__name__})
    for folder, dirs, names in os.walk(base, followlinks=False, onerror=walk_error):
        directories += 1
        if directories > MAX_DIRS:
            truncated = True
            break
        dirs[:] = sorted(d for d in dirs if d.lower() not in SKIP and not d.startswith('.') and not Path(folder,d).is_symlink() and not getattr(Path(folder,d),'is_junction',lambda:False)())
        for name in sorted(names):
            if files >= MAX_FILES:
                truncated = True
                break
            path = Path(folder, name)
            if name.startswith('.') or path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(base):
                skipped += 1
                if kind == 'python-check' and path.suffix.lower() == '.py':
                    incomplete_python += 1
                continue
            files += 1
            rel = path.relative_to(base).as_posix()
            if name in known:
                manifest.add(name)
            if kind != 'python-check' or path.suffix.lower() != '.py':
                continue
            try:
                # No ejecuta codigo de repositorios ni lee archivos de credenciales.
                with path.open('rb') as f:
                    raw = f.read(MAX_BYTES + 1)
                if len(raw) > MAX_BYTES:
                    skipped += 1
                    incomplete_python += 1
                    continue
                checked += 1
                digest.update(rel.encode('utf-8', errors='surrogateescape') + b'\0' + hashlib.sha256(raw).digest())
                ast.parse(raw, filename=rel)
            except SyntaxError as exc:
                errors.append({'path': rel, 'line': exc.lineno, 'error': 'SyntaxError'})
            except (OSError, ValueError, RecursionError) as exc:
                errors.append({'path': rel, 'error': type(exc).__name__})
        if truncated:
            break
    return {'kind': kind, 'files_seen': files, 'python_checked': checked, 'skipped': skipped, 'directories_seen': directories, 'incomplete_python': incomplete_python, 'truncated': truncated, 'manifests_detected': sorted(manifest), 'syntax_errors': errors[:100], 'error_count': len(errors), 'sha256_python_set': digest.hexdigest() if checked else None, 'coverage': 'partial' if truncated or skipped or errors else 'bounded', 'pass': not errors and not truncated and (kind!='python-check' or (checked>0 and incomplete_python==0))}


def run_one(db):
    row = claim(db)
    if row is None:
        return None
    try:
        result = inspect(row['root'], row['kind'])
    except (OSError, ValueError) as exc:
        result = {'pass': False, 'error': type(exc).__name__}
    state = 'done' if result['pass'] else 'failed'
    with db:
        db.execute('UPDATE job SET state=?,ended=?,result=? WHERE id=? AND state=\'running\'', (state, time.time(), json.dumps(result, ensure_ascii=True), row['id']))
    return {'id': row['id'], 'project': row['name'], 'state': state, 'result': result}


def status(db):
    return [dict(row) for row in db.execute('SELECT j.id,p.name,j.kind,j.state,j.priority,j.created,j.ended,j.result FROM job j JOIN project p ON p.id=j.project_id ORDER BY j.id DESC LIMIT 100')]


def main():
    parser = argparse.ArgumentParser(description='OmniCore Omega: auditor local, sin ejecucion arbitraria')
    parser.add_argument('--db', default=str(Path.home()/'.omega'/'state.sqlite3'))
    sub = parser.add_subparsers(dest='action', required=True)
    add = sub.add_parser('register'); add.add_argument('name'); add.add_argument('root')
    q = sub.add_parser('enqueue'); q.add_argument('name'); q.add_argument('kind', choices=KINDS); q.add_argument('--priority', type=int, default=5)
    sub.add_parser('status')
    run = sub.add_parser('run'); run.add_argument('--limit',type=int,default=10)
    args = parser.parse_args()
    with connect(args.db) as db:
        if args.action == 'register':
            register(db,args.name,args.root); result={'registered':args.name}
        elif args.action == 'enqueue':
            result={'queued':enqueue(db,args.name,args.kind,args.priority)}
        elif args.action == 'status':
            result=status(db)
        else:
            if not 1 <= args.limit <= 100:
                parser.error('limit debe estar entre 1 y 100')
            result=[]
            for _ in range(args.limit):
                item=run_one(db)
                if item is None: break
                result.append(item)
        print(json.dumps(result,indent=2,ensure_ascii=True))
        return 1 if args.action=='run' and any(x['state']=='failed' for x in result) else 0


if __name__ == '__main__':
    raise SystemExit(main())
