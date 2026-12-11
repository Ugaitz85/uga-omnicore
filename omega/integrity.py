"""Gate de integridad; no ejecuta el proyecto ni acredita el resultado de otros gates."""

import hashlib
import json
import re
from pathlib import Path

SCHEMA = 'nuika-factory-control-v1'
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_ENTRIES = 4000
HEX64 = re.compile(r'^[0-9a-f]{64}$')


def _digest(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def _path(root, name):
    if not isinstance(name, str) or not name or '\\' in name:
        raise ValueError('Ruta relativa inválida')
    relative = Path(name)
    if relative.is_absolute() or not relative.parts or '..' in relative.parts:
        raise ValueError('Ruta fuera del proyecto')
    current = root
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError('Los enlaces simbólicos no son admisibles')
    path = current.resolve()
    if not path.is_relative_to(root):
        raise ValueError('Ruta fuera del proyecto')
    return path


def inspect_integrity(root):
    """Compara bytes con un manifest explícito; registra pruebas externas como pendientes."""
    base = Path(root).resolve(strict=True)
    report = {'kind': 'integrity', 'scope': 'byte-integrity-only', 'pass': False,
              'files': [], 'gates': []}
    try:
        manifest = _path(base, 'project.json')
        if not manifest.is_file():
            raise ValueError('Falta project.json')
        if manifest.stat().st_size > MAX_MANIFEST_BYTES:
            raise ValueError('Manifiesto demasiado grande')
        data = json.loads(manifest.read_text(encoding='utf-8'))
        if not isinstance(data, dict) or data.get('schema') != SCHEMA:
            raise ValueError('Esquema no compatible')
        if data.get('source_root', '.') != '.':
            raise ValueError('source_root debe ser la raíz registrada')
        files = data.get('files')
        gates = data.get('gates', [])
        if not isinstance(files, list) or not 1 <= len(files) <= MAX_ENTRIES:
            raise ValueError('Se requiere una lista acotada de archivos')
        if not isinstance(gates, list) or len(gates) > MAX_ENTRIES:
            raise ValueError('Lista de gates inválida')
        seen = set()
        for spec in files:
            if not isinstance(spec, dict):
                raise ValueError('Entrada de archivo inválida')
            name, expected = spec.get('path'), spec.get('sha256')
            if name in seen:
                raise ValueError('Archivo repetido')
            seen.add(name)
            if not isinstance(expected, str) or not HEX64.fullmatch(expected):
                raise ValueError('Se requiere SHA-256 esperado válido')
            target = _path(base, name)
            actual = _digest(target) if target.is_file() else None
            report['files'].append({'path': name, 'status': 'FALTA' if actual is None else
                                    'VERIFICADO' if actual == expected else 'ALTERADO',
                                    'sha256': actual, 'expected_sha256': expected})
        gate_names = set()
        for spec in gates:
            if not isinstance(spec, dict) or not isinstance(spec.get('name'), str) or not spec['name']:
                raise ValueError('Gate inválido')
            if spec['name'] in gate_names:
                raise ValueError('Gate repetido')
            gate_names.add(spec['name'])
            evidence = spec.get('evidence')
            if evidence is not None:
                target = _path(base, evidence)
                actual = _digest(target) if target.is_file() else None
                expected = spec.get('sha256')
                if expected is not None and (not isinstance(expected, str) or not HEX64.fullmatch(expected)):
                    raise ValueError('SHA-256 de evidencia inválido')
                integrity = 'FALTA' if actual is None else 'ALTERADA' if expected and actual != expected else 'PRESENTE'
            else:
                actual, integrity = None, 'SIN_EVIDENCIA'
            report['gates'].append({'name': spec['name'], 'integrity': integrity,
                                    'evidence': evidence, 'sha256': actual,
                                    'acceptance': 'PENDIENTE_VALIDACION'})
        payload = {'files': report['files'], 'gates': report['gates']}
        report['fingerprint'] = hashlib.sha256(json.dumps(payload, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
        report['pass'] = all(item['status'] == 'VERIFICADO' for item in report['files'])
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        report['error'] = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
    return report
