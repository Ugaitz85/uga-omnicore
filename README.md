# UGA OmniCore Ω — módulo de auditoría local 0.1.1

Código integrado en el repositorio existente `Ugaitz85/uga-omnicore`. La versión anterior `OmniCore_Omega_0.1.0.zip` se conserva como referencia. No se ha instalado en Windows y la copia del PC no se pudo consultar.

## Inicio (PowerShell, Python 3.12+)

Abre PowerShell en la carpeta del repositorio y ejecuta:

```powershell
powershell -NoProfile -File .\TEST_WINDOWS.ps1
python -m omega register ScanGuard 'C:\ruta\real\del\proyecto'
python -m omega enqueue ScanGuard inventory
python -m omega enqueue ScanGuard python-check
python -m omega enqueue ScanGuard integrity
python -m omega run --limit 10
python -m omega status
```

La ruta del ejemplo debe sustituirse por la carpeta de un proyecto autorizado. `integrity` exige un `project.json` en su raíz; falla si no existe, falta un archivo o no coincide su SHA-256. `python-check` solo comprueba sintaxis Python: no usar como gate Android/JS. `inventory` detecta manifiestos, no acredita builds. No se instala ningún paquete, no se abre ningún puerto y no se solicita ninguna clave. Estado predeterminado: `~/.omega/state.sqlite3`. Usa `--db RUTA` antes del subcomando para aislar entornos.

## Manifiesto de integridad

En la carpeta del proyecto crea `project.json` con los hashes obtenidos localmente. Ejemplo de formato, sustituyendo `64_hex_reales` por 64 caracteres hexadecimales del SHA-256 verdadero:

```json
{
  "schema": "nuika-factory-control-v1",
  "source_root": ".",
  "files": [{"path": "README.md", "sha256": "64_hex_reales"}],
  "gates": [{"name": "android_runtime", "evidence": "evidence/runtime.log"}]
}
```

En PowerShell: `(Get-FileHash .\\README.md -Algorithm SHA256).Hash.ToLowerInvariant()` obtiene el hash del ejemplo. Las rutas deben permanecer dentro del proyecto; se rechazan enlaces simbólicos, duplicados y manifiestos sin archivos. El resultado `VERIFICADO` indica **únicamente igualdad de bytes**. Aunque exista `runtime.log`, su aceptación seguirá `PENDIENTE_VALIDACION`: ninguna captura, log o hash convierte una instalación o build en prueba real. La cola SQLite conserva cada ejecución, huella y resultado; no se crea otra base de estado.

## Alcance y evolución

- Cola SQLite con deduplicación, prioridad, resultados y trazabilidad persistente. El planificador prioriza fallos recientes y aplica envejecimiento acotado. No es entrenamiento de un modelo ni modificación autónoma del código.
- Operaciones permitidas: inventario, análisis estático Python y cotejo SHA-256 de una lista explícita. No hay comandos arbitrarios, control remoto, publicación, autoarranque persistente ni escalada de permisos.
- Ejecuta únicamente trabajos encolados explícitamente; cada ciclo procesa como máximo 100 trabajos. Las revisiones repetidas requieren reencolar tareas (manual o mediante una futura integración autorizada). Los fallos no se reintentan indefinidamente.
- No sigue enlaces simbólicos en condiciones normales. Omite carpetas ocultas y dependencias conocidas, limita la exploración a 4000 archivos y 1000 directorios, y los Python a 512 KiB. No es un sandbox de SO: evita analizar carpetas no confiables o modificadas concurrentemente; en Windows requiere Python 3.12+ para detectar junctions. No guarda contenido de código, pero registra rutas relativas y hashes. Mantén privada la base de datos.
- Una interrupción abrupta puede dejar trabajos `running`: inspeccionar y recuperar manualmente la base de datos después de confirmar que no quedan trabajadores activos. No se intenta recuperar automáticamente ni duplicar ejecuciones.
- Integración pendiente: agentes con modelos locales, interfaces web/Android, builds, firma y publicación. La evolución futura debe comparar candidatos con una base reproducible, preservar rollback y solicitar autorización para cambios de permisos, gastos y publicaciones.
- El documento `NUIKA DEEP INTELLIGENCE Ω MAX` del 07/12 es una propuesta de arquitectura. Sus catálogos, precios y niveles no certifican acceso a proveedores, ejecución de modelos ni resultados de OmniCore.

## Rollback

El módulo no modifica los proyectos auditados. Detén su ejecución y conserva una copia de la base de datos si quieres guardar evidencia. Para volver a 0.1.0, utiliza el ZIP original. La rama de integración permanece separada de `main` hasta su revisión.
