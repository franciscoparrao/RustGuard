 RustGuard - Plan de Implementación

 Contexto

 Windows 10 dejará de recibir actualizaciones de seguridad. El usuario quiere un antivirus ligero y confiable en Rust que compense esta falta de protección. El proyecto se inicia desde cero.

 Decisiones del usuario: Detección full suite (firmas + YARA + heurísticas + PE), escaneo on-demand + real-time, UI system tray + CLI, nombre "RustGuard".

 ---
 Arquitectura: Cargo Workspace

 Antivirus/
 ├── Cargo.toml                    (workspace root)
 ├── .gitignore
 ├── config/
 │   └── rustguard.toml            (configuración por defecto)
 ├── data/
 │   ├── signatures/
 │   │   └── hashes.sig            (base de firmas binaria)
 │   └── quarantine/               (archivos en cuarentena)
 ├── crates/
 │   ├── rustguard-core/           (librería - motor de detección)
 │   │   └── src/
 │   │       ├── lib.rs
 │   │       ├── error.rs          (tipos de error con thiserror)
 │   │       ├── config.rs         (configuración TOML)
 │   │       ├── scanner/
 │   │       │   ├── mod.rs        (trait Detector + ScanOrchestrator)
 │   │       │   └── hash.rs       (detector SHA-256)
 │   │       ├── database/
 │   │       │   ├── mod.rs
 │   │       │   ├── sigdb.rs      (base de firmas mmap + binary search)
 │   │       │   └── models.rs     (ThreatInfo, ScanRecord)
 │   │       └── quarantine/
 │   │           ├── mod.rs
 │   │           └── vault.rs      (cifrado AES-256-GCM + manifest)
 │   └── rustguard-cli/            (binario CLI)
 │       └── src/
 │           ├── main.rs           (entry point + clap)
 │           └── commands/
 │               ├── mod.rs
 │               ├── scan.rs       (comando scan con progress bar)
 │               ├── quarantine.rs (list/restore/delete)
 │               ├── update.rs     (importar firmas)
 │               └── status.rs     (estado del sistema)

 Justificación del workspace: CLI y tray (futuro) tienen dependencias distintas. La librería core se mantiene ligera y testeable independientemente.

 ---
 Fases de Implementación

 Fase 1: MVP (implementar ahora)

 - Workspace scaffolding completo
 - Motor de firmas SHA-256 con base de datos mmap (binary search O(log n), zero-copy)
 - Escáner on-demand con walkdir + rayon (paralelismo acotado a 2 threads)
 - Sistema de cuarentena (AES-256-GCM + manifest JSON)
 - CLI: scan, quarantine list/restore/delete, update, status
 - Logging con tracing, config TOML
 - Test con archivo EICAR

 Fase 2: Detección avanzada (futuro)

 - YARA-X (crate yara-x) para reglas de patrones
 - Análisis PE con goblin (imports sospechosos, entropía de secciones, TLS callbacks)
 - Motor heurístico con scoring ponderado
 - Cadena de detectores via trait Detector

 Fase 3: Protección real-time (futuro)

 - notify crate (usa ReadDirectoryChangesW en Windows, interrupt-driven)
 - Debouncing de eventos, pool acotado, exclusiones
 - Monitoreo de Downloads, Temp, AppData

 Fase 4: System tray + polish (futuro)

 - tray-icon + winrt-notification para notificaciones toast
 - Menú contextual: Scan Now, Pause, Settings, Quit
 - Indicador de estado por color de icono

 ---
 Decisiones Arquitectónicas Clave

 Motor de detección extensible

 Trait Detector que cada técnica implementa. El ScanOrchestrator mantiene un Vec<Box<dyn Detector>> y ejecuta cada uno sobre un ScanContext compartido (path, data mmap, sha256 pre-calculado,
 file_size).

 Base de firmas: archivo binario mmap

 - Formato: header 32 bytes (magic "RGSIGDB\0" + version + count) + hashes SHA-256 ordenados (32 bytes cada uno)
 - Lookup: binary search sin alocaciones sobre la memoria mapeada
 - 1M firmas = ~32 MB mapeados, pero el OS solo carga las páginas accedidas (~20 pages para un lookup)

 Sin runtime async

 Threads de OS via rayon + I/O bloqueante. Evita ~2 MB de overhead de tokio. El escaneo de archivos es CPU/IO-bound, no connection-bound.

 Cuarentena cifrada

 AES-256-GCM (autenticado, previene tampering). Clave almacenada en .key con permisos restrictivos. Manifest JSON para metadatos.

 ---
 Dependencias (Fase 1)
 ┌──────────────────────────────┬─────────────┬─────────────────────────────────────────────────┐
 │            Crate             │   Versión   │                    Propósito                    │
 ├──────────────────────────────┼─────────────┼─────────────────────────────────────────────────┤
 │ sha2                         │ 0.10        │ Hashing SHA-256 (acelerado por hardware SHA-NI) │
 ├──────────────────────────────┼─────────────┼─────────────────────────────────────────────────┤
 │ memmap2                      │ 0.9         │ Memory-mapped files zero-copy                   │
 ├──────────────────────────────┼─────────────┼─────────────────────────────────────────────────┤
 │ rayon                        │ 1.11        │ Paralelismo work-stealing                       │
 ├──────────────────────────────┼─────────────┼─────────────────────────────────────────────────┤
 │ walkdir                      │ 2.5         │ Recorrido de directorios                        │
 ├──────────────────────────────┼─────────────┼─────────────────────────────────────────────────┤
 │ aes-gcm                      │ 0.10        │ Cifrado de cuarentena                           │
 ├──────────────────────────────┼─────────────┼─────────────────────────────────────────────────┤
 │ clap                         │ 4.5         │ CLI con derive                                  │
 ├──────────────────────────────┼─────────────┼─────────────────────────────────────────────────┤
 │ indicatif                    │ 0.17        │ Barras de progreso                              │
 ├──────────────────────────────┼─────────────┼─────────────────────────────────────────────────┤
 │ console                      │ 0.15        │ Output con colores                              │
 ├──────────────────────────────┼─────────────┼─────────────────────────────────────────────────┤
 │ serde + serde_json + toml    │ 1.0/1.0/0.8 │ Serialización                                   │
 ├──────────────────────────────┼─────────────┼─────────────────────────────────────────────────┤
 │ thiserror                    │ 2.0         │ Tipos de error ergonómicos                      │
 ├──────────────────────────────┼─────────────┼─────────────────────────────────────────────────┤
 │ tracing + tracing-subscriber │ 0.1/0.3     │ Logging estructurado                            │
 ├──────────────────────────────┼─────────────┼─────────────────────────────────────────────────┤
 │ chrono                       │ 0.4         │ Timestamps                                      │
 ├──────────────────────────────┼─────────────┼─────────────────────────────────────────────────┤
 │ uuid                         │ 1.0         │ IDs de cuarentena                               │
 ├──────────────────────────────┼─────────────┼─────────────────────────────────────────────────┤
 │ rand                         │ 0.8         │ Generación de claves/nonces                     │
 ├──────────────────────────────┼─────────────┼─────────────────────────────────────────────────┤
 │ hex                          │ 0.4         │ Conversión hex de hashes                        │
 └──────────────────────────────┴─────────────┴─────────────────────────────────────────────────┘
 Release profile optimizado

 [profile.release]
 opt-level = "z"       # Optimizar tamaño
 lto = true            # Link-time optimization
 codegen-units = 1     # Mejor optimización
 strip = true          # Sin símbolos debug
 panic = "abort"       # Sin unwinding

 ---
 Flujo de Detección (Fase 1)

 rustguard scan C:\path --auto-quarantine
   → clap parsea args → carga config TOML → abre SignatureDb (mmap)
   → crea ScanOrchestrator + registra HashDetector
   → walkdir enumera archivos → filtra (extensión, tamaño, exclusiones)
   → rayon::par_iter (2 threads):
       → mmap archivo → SHA-256 → ScanContext → HashDetector::scan()
       → binary search en SignatureDb → Detection si match
   → muestra resultados con colores
   → si --auto-quarantine: cifra + mueve a vault + actualiza manifest

 ---
 Huella de Recursos Esperada

 - Idle: ~5-15 MB RSS, <0.5% CPU
 - Escaneando: ~30-50 MB RSS, 2 cores activos
 - Binario: ~3-5 MB (release, stripped)

 ---
 Verificación

 1. cargo build --release compila sin errores
 2. cargo test pasa todos los tests
 3. Crear base de firmas con hash EICAR: rustguard update --source test_hashes.txt
 4. rustguard scan test_file detecta EICAR correctamente
 5. rustguard quarantine list muestra archivo en cuarentena
 6. rustguard quarantine restore <id> restaura el archivo
 7. rustguard status muestra info correcta
 8. Verificar uso de memoria con Task Manager durante escaneo

  RustGuard Fase 2: Detección Avanzada

 Contexto

 La Fase 1 solo detecta por hash SHA-256 exacto. La Fase 2 agrega 3 técnicas de detección que hacen de RustGuard un antivirus real: patrones YARA, análisis de ejecutables PE, y motor heurístico con scoring ponderado.   

 Nuevas dependencias (rustguard-core/Cargo.toml)

 yara-x = "1.13"    # Motor YARA puro Rust (VirusTotal)
 goblin = { version = "0.10", default-features = false, features = ["pe32", "pe64", "std"] }

 ---
 Archivos nuevos (4)

 1. crates/rustguard-core/src/scanner/yara.rs — YaraDetector

 - Carga .yar/.yara files de data/yara-rules/ (configurable)
 - Compila reglas una vez en new(), crea Scanner por archivo (ligero)
 - Cada match → Detection con nombre de regla y lista de todas las reglas que coincidieron en description
 - Degradación graceful: si no hay reglas o el directorio no existe, no falla

 2. crates/rustguard-core/src/scanner/pe_analysis.rs — Utilidad PE

 Función analyze(data) -> PeAnalysisResult con estos checks:
 ┌────────────────────────────────┬────────┬────────────────────────────────────────────────────────────┐
 │           Indicador            │ Score  │                        Descripción                         │
 ├────────────────────────────────┼────────┼────────────────────────────────────────────────────────────┤
 │ Import sospechoso              │ 15 c/u │ VirtualAlloc, WriteProcessMemory, CreateRemoteThread, etc. │
 ├────────────────────────────────┼────────┼────────────────────────────────────────────────────────────┤
 │ Sección alta entropía (>7.0)   │ 25 c/u │ Código empaquetado/cifrado (Shannon entropy)               │
 ├────────────────────────────────┼────────┼────────────────────────────────────────────────────────────┤
 │ TLS callbacks                  │ 20     │ Técnica anti-debug                                         │
 ├────────────────────────────────┼────────┼────────────────────────────────────────────────────────────┤
 │ Muy pocos imports (<5)         │ 20     │ Ejecutable empaquetado                                     │
 ├────────────────────────────────┼────────┼────────────────────────────────────────────────────────────┤
 │ Nombres de sección sospechosos │ 10 c/u │ UPX0/1, .themida, .aspack, etc.                            │
 ├────────────────────────────────┼────────┼────────────────────────────────────────────────────────────┤
 │ Sección W+X                    │ 30     │ Código auto-modificable                                    │
 └────────────────────────────────┴────────┴────────────────────────────────────────────────────────────┘
 Archivos no-PE retornan is_pe: false silenciosamente.

 3. crates/rustguard-core/src/scanner/heuristic.rs — PeHeuristicDetector

 - Implementa Detector trait, wraps pe_analysis::analyze()
 - Suma scores, compara contra threshold configurable (default 50)
 - Severidad: 50-79 → Medium, 80-119 → High, 120+ → Critical
 - Reporta qué heurísticas específicas se activaron

 4. data/yara-rules/*.yar — Reglas YARA de ejemplo

 - suspicious_strings.yar: detecta cmd.exe /c, powershell, WScript.Shell, registry run keys (condición: 2 de ellas)
 - test_rule.yar: regla simple para tests automatizados

 ---
 Archivos a modificar (6)
 ┌───────────────────────────┬───────────────────────────────────────────────────────────────────────────────────────────────────────────┐
 │          Archivo          │                                                  Cambio                                                   │
 ├───────────────────────────┼───────────────────────────────────────────────────────────────────────────────────────────────────────────┤
 │ rustguard-core/Cargo.toml │ Agregar yara-x y goblin                                                                                   │
 ├───────────────────────────┼───────────────────────────────────────────────────────────────────────────────────────────────────────────┤
 │ scanner/mod.rs            │ Agregar pub mod yara; pub mod pe_analysis; pub mod heuristic;                                             │
 ├───────────────────────────┼───────────────────────────────────────────────────────────────────────────────────────────────────────────┤
 │ config.rs                 │ Agregar YaraConfig { rules_dir, enabled } y HeuristicsConfig { enabled, threshold } con #[serde(default)] │
 ├───────────────────────────┼───────────────────────────────────────────────────────────────────────────────────────────────────────────┤
 │ lib.rs                    │ Re-exportar YaraDetector y PeHeuristicDetector                                                            │
 ├───────────────────────────┼───────────────────────────────────────────────────────────────────────────────────────────────────────────┤
 │ cli/commands/scan.rs      │ Registrar los 2 nuevos detectores (con fallback graceful)                                                 │
 ├───────────────────────────┼───────────────────────────────────────────────────────────────────────────────────────────────────────────┤
 │ config/rustguard.toml     │ Agregar secciones [yara] y [heuristics]                                                                   │
 └───────────────────────────┴───────────────────────────────────────────────────────────────────────────────────────────────────────────┘
 ---
 Orden de implementación

 1. Config + deps → agregar dependencias y config structs → cargo build
 2. pe_analysis.rs → módulo más complejo, sin deps internas nuevas
 3. heuristic.rs → depende de pe_analysis
 4. yara.rs → independiente de los otros
 5. CLI integration → registrar detectores en scan.rs
 6. Tests + YARA rules → unit tests en cada módulo + integration tests

 Verificación

 1. cargo build --release sin errores ni warnings
 2. cargo test — todos los tests Fase 1 (8) + nuevos tests Fase 2
 3. rustguard scan C:\Windows\System32\notepad.exe — analiza PE pero NO lo flagea
 4. rustguard scan en archivo con "cmd.exe /c" + "powershell" → trigger YARA
 5. Scan de directorio mixto: detecta solo amenazas reales

  RustGuard Fase 3A: Monitoreo en Tiempo Real (Filesystem Watcher)

 Contexto

 RustGuard tiene scan on-demand con 3 detectores (hash, YARA, heurístico PE). Para ser un antivirus real necesita protección en tiempo real: vigilar directorios y escanear automáticamente archivos nuevos/modificados.   

 Decisiones de diseño

 - notify v7 — watcher cross-platform, usa std::sync::mpsc (sin async)
 - ctrlc v3.4 — shutdown graceful con Ctrl+C via AtomicBool
 - Debounce manual — HashMap<PathBuf, Instant> en el event loop (30 líneas, control total, sin deps extra)
 - Single-threaded — recv_timeout(100ms) loop: recibe eventos, debounce, scan_file() bloqueante. Suficiente para monitoreo real-time (eventos esporádicos, no batch)
 - Split core/CLI — FileWatcher en core (testeable), UI en CLI (mismo patrón que scan.rs)

 Nuevas dependencias
 ┌───────────────┬────────────────┬──────────────────────────────────────────────────────┐
 │     Crate     │   Cargo.toml   │                        Razón                         │
 ├───────────────┼────────────────┼──────────────────────────────────────────────────────┤
 │ notify = "7"  │ rustguard-core │ Filesystem events (ReadDirectoryChangesW en Windows) │
 ├───────────────┼────────────────┼──────────────────────────────────────────────────────┤
 │ ctrlc = "3.4" │ rustguard-cli  │ Signal handler para Ctrl+C                           │
 └───────────────┴────────────────┴──────────────────────────────────────────────────────┘
 ---
 Archivos nuevos (2)

 1. crates/rustguard-core/src/watcher.rs

 - WatchStats — struct: files_scanned, threats_found, files_quarantined, started_at
 - WatchEvent — enum: FileClean, ThreatDetected, FileQuarantined, ScanError, WatchError
 - WatchCallback — type alias: Box<dyn Fn(WatchEvent, &WatchStats) + Send>
 - FileWatcher — struct con orchestrator, config, vault (opcional)
   - new(orchestrator, config, vault) — constructor
   - run(watch_path, shutdown: Arc<AtomicBool>, callback) — loop principal:
       i. Crea notify::recommended_watcher con canal mpsc
     ii. Loop con recv_timeout(100ms): recibe eventos → debounce map → scan cuando expira timer
     iii. Filtra: solo Create/Modify, respeta exclusions/extensions/max_size del config
     iv. Excluye quarantine vault dir (evita feedback loop)
     v. Sale cuando shutdown.load() == true, flush de pendientes
   - handle_event() — filtra y registra en HashMap de debounce
   - process_file() — scan_file() + callback + auto-quarantine si habilitado

 2. crates/rustguard-cli/src/commands/watch.rs

 - run(config_path, watch_path, auto_quarantine) — misma estructura que scan.rs:
   a. Carga config, abre SignatureDb, crea orchestrator con 3 detectores
   b. Abre QuarantineVault si auto_quarantine
   c. Imprime header con info de configuración
   d. Instala handler Ctrl+C con ctrlc::set_handler
   e. Crea callback con console styling (OK verde, THREAT rojo, etc.)
   f. Llama FileWatcher::run() (bloquea hasta shutdown)
   g. Imprime resumen final: uptime, files scanned, threats

 ---
 Archivos a modificar (7)
 ┌───────────────────────────────────┬────────────────────────────────────────────────────────────────────────────────────────────┐
 │              Archivo              │                                           Cambio                                           │
 ├───────────────────────────────────┼────────────────────────────────────────────────────────────────────────────────────────────┤
 │ rustguard-core/Cargo.toml         │ +notify = "7"                                                                              │
 ├───────────────────────────────────┼────────────────────────────────────────────────────────────────────────────────────────────┤
 │ rustguard-cli/Cargo.toml          │ +ctrlc = "3.4"                                                                             │
 ├───────────────────────────────────┼────────────────────────────────────────────────────────────────────────────────────────────┤
 │ rustguard-core/src/error.rs       │ +Watch(String) variant en RustGuardError                                                   │
 ├───────────────────────────────────┼────────────────────────────────────────────────────────────────────────────────────────────┤
 │ rustguard-core/src/config.rs      │ +WatchConfig { debounce_ms, recursive, ignore_hidden } con Default, +campo watch en Config │
 ├───────────────────────────────────┼────────────────────────────────────────────────────────────────────────────────────────────┤
 │ rustguard-core/src/lib.rs         │ +pub mod watcher; + re-exports                                                             │
 ├───────────────────────────────────┼────────────────────────────────────────────────────────────────────────────────────────────┤
 │ rustguard-cli/src/main.rs         │ +Watch { path, auto_quarantine } variant + dispatch                                        │
 ├───────────────────────────────────┼────────────────────────────────────────────────────────────────────────────────────────────┤
 │ rustguard-cli/src/commands/mod.rs │ +pub mod watch;                                                                            │
 ├───────────────────────────────────┼────────────────────────────────────────────────────────────────────────────────────────────┤
 │ config/rustguard.toml             │ +sección [watch]                                                                           │
 └───────────────────────────────────┴────────────────────────────────────────────────────────────────────────────────────────────┘
 ---
 Orden de implementación

 1. Deps + error variant + config struct → cargo build
 2. watcher.rs (core engine)
 3. watch.rs (CLI command) + main.rs + mod.rs
 4. Config TOML
 5. Build + test manual

 Edge cases cubiertos

 - Archivo borrado antes de scan → check path.exists(), skip silencioso
 - Permission denied → ScanError event, continúa watching
 - Quarantine dir dentro del watched path → excluido para evitar loops
 - Archivo grande → filtrado por max_file_size antes de debounce
 - Config sin [watch] → #[serde(default)] da valores sensatos

 Verificación

 1. cargo build sin errores
 2. cargo test — 16 tests existentes siguen pasando
 3. Terminal 1: rustguard watch C:\Users\test_dir
 4. Terminal 2: crear archivo → ver "OK" en terminal 1
 5. Terminal 2: crear archivo con contenido YARA-matcheable → ver "THREAT"
 6. Ctrl+C → resumen limpio con stats (uptime, scanned, threats)

  RustGuard: Actualización Remota de Firmas

 Contexto

 Actualmente rustguard update --source <archivo> solo importa desde un archivo local de texto con hashes hex SHA-256. Sin descarga remota, la base de firmas queda estática. Necesitamos que RustGuard pueda descargar     
 firmas desde una URL HTTP/HTTPS.

 Decisiones de diseño

 - ureq v3 — cliente HTTP blocking, puro Rust, ~5 deps nuevas. Perfecto para nuestra arquitectura sin async (vs reqwest que arrastra tokio/hyper)
 - Mismo formato — el servidor remoto sirve un archivo de texto con hashes hex (mismo formato que --source), una línea por hash, comentarios con #
 - Merge opcional — flag --merge para combinar firmas remotas con la DB existente (sin flag = reemplazo total)
 - Refactor SignatureDb::build — extraer parsing de hashes a parse_hashes(content: &str) reutilizable, y añadir read_existing_hashes() para merge
 - Config URL — nueva sección [update] con url configurable, override con --url en CLI

 Nueva dependencia
 ┌────────────┬────────────────┬───────────────────────────────────────────┐
 │   Crate    │   Cargo.toml   │                   Razón                   │
 ├────────────┼────────────────┼───────────────────────────────────────────┤
 │ ureq = "3" │ rustguard-core │ HTTP GET blocking para descarga de firmas │
 └────────────┴────────────────┴───────────────────────────────────────────┘
 ---
 Archivos a modificar (7)

 1. crates/rustguard-core/Cargo.toml

 - +ureq = "3"

 2. crates/rustguard-core/src/config.rs

 - +UpdateConfig { url: String } con Default (URL placeholder: https://signatures.rustguard.dev/hashes.txt)
 - +campo #[serde(default)] pub update: UpdateConfig en Config
 - +UpdateConfig en Default for Config

 3. crates/rustguard-core/src/database/sigdb.rs

 Refactorizar build() extrayendo lógica reutilizable:
 - +pub fn parse_hashes(content: &str) -> Result<Vec<[u8; 32]>> — extrae la lógica de parseo de build() (líneas 126-148) a función pública
 - +pub fn read_existing_hashes(path: &Path) -> Result<Vec<[u8; 32]>> — lee hashes del DB binario existente (abre, itera entradas, retorna Vec)
 - +pub fn build_from_hashes(hashes: &mut Vec<[u8; 32]>, output: &Path) -> Result<u32> — sort + dedup + escribe DB binaria (extrae líneas 150-179 de build())
 - Refactorizar build() para usar parse_hashes() + build_from_hashes() internamente (sin cambiar API pública)

 4. crates/rustguard-core/src/updater.rs (NUEVO)

 - pub fn download_signatures(url: &str) -> Result<String> — ureq::get(url) → response body como String, mapea errores a RustGuardError::Update
 - pub fn update_from_remote(url: &str, db_path: &Path, merge: bool) -> Result<UpdateResult> — orquesta: descarga → parse → (merge con existente si flag) → build DB
 - UpdateResult { new_count: u32, previous_count: u32, source_url: String } — struct para reportar al CLI

 5. crates/rustguard-core/src/error.rs

 - +Update(String) variant en RustGuardError

 6. crates/rustguard-core/src/lib.rs

 - +pub mod updater;
 - +re-exports relevantes

 7. crates/rustguard-cli/src/commands/update.rs

 Extender para soportar remoto:
 - --source pasa a ser Option<PathBuf> (ya no requerido)
 - +--url <url> — override de URL de config
 - +--merge flag — combinar con DB existente
 - Lógica: si hay --source → import local (como ahora); si no → descarga remota (usa --url o config URL)
 - Progress: mostrar "Downloading..." → "Parsing..." → "Building..." con indicatif spinner

 8. crates/rustguard-cli/src/main.rs

 - Actualizar Commands::Update con los nuevos args opcionales

 9. config/rustguard.toml

 - +sección [update] con URL

 ---
 Orden de implementación

 1. Dep ureq + Update error variant + UpdateConfig → compilar
 2. Refactorizar sigdb.rs — extraer parse_hashes, build_from_hashes, read_existing_hashes
 3. Crear updater.rs con lógica de descarga y orquestación
 4. Actualizar CLI update.rs + main.rs
 5. Config TOML
 6. Build + test

 Edge cases

 - URL inaccesible / timeout → Update(String) error claro con URL en mensaje
 - Respuesta no válida (HTML en vez de texto) → parse_hashes falla en primera línea inválida
 - DB existente no existe + --merge → funciona como si no hubiera merge (0 hashes previos)
 - Respuesta vacía → warning, DB vacía (0 firmas) — no es error
 - --source y --url juntos → error, mutuamente exclusivos (o --source tiene prioridad)

 Verificación

 1. cargo build sin errores
 2. cargo test — 16+ tests siguen pasando
 3. rustguard update --source hashes.txt — sigue funcionando igual
 4. rustguard update — intenta descargar de URL configurada
 5. rustguard update --url https://example.com/hashes.txt — descarga de URL custom
 6. rustguard update --url <url> --merge — combina con DB existente

  RustGuard: Firmas Firmadas con Ed25519

 Contexto

 La actualización remota de firmas (rustguard update) descarga hashes por HTTP sin verificar autenticidad. Un atacante MITM podría inyectar hashes falsos (o vaciar la DB). Necesitamos verificación criptográfica con     
 ed25519 para garantizar que las firmas provienen del servidor legítimo.

 Nuevas dependencias
 ┌─────────────────────────────────────────────────────────────┬────────────────┬───────────────────────────────────┐
 │                            Crate                            │   Cargo.toml   │               Razón               │
 ├─────────────────────────────────────────────────────────────┼────────────────┼───────────────────────────────────┤
 │ ed25519-dalek = { version = "2", features = ["rand_core"] } │ rustguard-core │ Firma/verificación ed25519        │
 ├─────────────────────────────────────────────────────────────┼────────────────┼───────────────────────────────────┤
 │ base64 = "0.22"                                             │ rustguard-core │ Codificar/decodificar firmas .sig │
 └─────────────────────────────────────────────────────────────┴────────────────┴───────────────────────────────────┘
 rand 0.8 ya está en el tree — ed25519-dalek v2 usa rand_core 0.6 compatible.

 Diseño

 Flujo de verificación (se inserta entre descarga y parseo):
 download hashes.txt
 download hashes.txt.sig (base64 de 64 bytes ed25519)
 verify(content, signature, public_key)  ← NUEVO
 parse_hashes(content)
 build DB

 Gestión de claves:
 - Clave pública embebida en el binario como constante hex (placeholder zeros inicialmente)
 - Override opcional via update.public_key en config TOML
 - Si la clave es all-zeros → warning + skip verificación (modo desarrollo)
 - Clave privada NUNCA en el proyecto — solo en el servidor de firmas

 Nuevos subcomandos CLI:
 - rustguard keygen — genera par ed25519, imprime ambas claves hex
 - rustguard sign <file> --key <hex> — firma archivo, genera <file>.sig

 Formato .sig: base64 de 64 bytes ed25519 + newline trailing

 Archivos a modificar (9) + 2 nuevos

 1. crates/rustguard-core/Cargo.toml

 - +ed25519-dalek = { version = "2", features = ["rand_core"] }
 - +base64 = "0.22"

 2. crates/rustguard-core/src/error.rs

 - +SignatureVerification(String) variant en RustGuardError

 3. crates/rustguard-core/src/config.rs

 - +public_key: Option<String> y signature_url: Option<String> en UpdateConfig
 - Actualizar Default for UpdateConfig (ambos None)

 4. crates/rustguard-core/src/updater.rs (cambios principales)

 - +DEFAULT_PUBLIC_KEY_HEX constante (placeholder zeros)
 - +resolve_public_key(config_override) -> Result<VerifyingKey>
 - +download_signature(sig_url) -> Result<Signature>
 - +verify_content(content, signature, public_key) -> Result<()>
 - +pub struct UpdateOptions { url, db_path, merge, skip_verify, public_key_override, signature_url_override }
 - Refactorizar update_from_remote para usar &UpdateOptions y verificar antes de parsear
 - +pub fn generate_keypair() -> (String, String)
 - +pub fn sign_content(content, private_key_hex) -> Result<String>
 - +6 tests unitarios (roundtrip, tampered, wrong key, key parsing, keygen validity, wrong length)

 5. crates/rustguard-core/src/lib.rs

 - Actualizar re-exports: +UpdateOptions, generate_keypair, sign_content

 6. crates/rustguard-cli/src/commands/keygen.rs (NUEVO)

 - Comando que llama generate_keypair() e imprime claves con instrucciones

 7. crates/rustguard-cli/src/commands/sign.rs (NUEVO)

 - Lee archivo, llama sign_content(), escribe <file>.sig
 - --key acepta hex directo o env RUSTGUARD_SIGNING_KEY

 8. crates/rustguard-cli/src/commands/mod.rs

 - +pub mod keygen; +pub mod sign;

 9. crates/rustguard-cli/src/commands/update.rs

 - Nuevo param skip_verify: bool
 - Construir UpdateOptions desde config + args CLI
 - Pasar a update_from_remote(&opts)

 10. crates/rustguard-cli/src/main.rs

 - +Keygen y Sign { file, key, output } en Commands
 - +--skip-verify flag en Update
 - Match arms para nuevos comandos

 11. config/rustguard.toml

 - +comentarios # public_key = "..." y # signature_url = "..." en [update]

 Orden de implementación

 1. Deps (Cargo.toml) + SignatureVerification error variant
 2. UpdateConfig con campos opcionales
 3. updater.rs — toda la lógica crypto + UpdateOptions + tests
 4. lib.rs — re-exports
 5. keygen.rs + sign.rs (nuevos comandos)
 6. mod.rs — registrar módulos
 7. update.rs CLI — adaptar a UpdateOptions + skip_verify
 8. main.rs — nuevos variants + routing
 9. rustguard.toml — comentarios
 10. Build + test

 Verificación

 1. cargo build sin errores
 2. cargo test — 16 tests existentes + 6 nuevos = 22+ tests pasando
 3. rustguard keygen — genera par de claves válido
 4. rustguard sign hashes.txt --key <private> — genera hashes.txt.sig
 5. rustguard update --source hashes.txt — sigue funcionando (sin verificación)
 6. rustguard update --skip-verify — descarga sin verificar (con warning)
 7. rustguard update — con key placeholder, warning + skip automático

 Edge cases

 - Key all-zeros → warning + skip (modo desarrollo)
 - .sig no encontrado → SignatureVerification error claro con URL
 - Firma inválida / contenido alterado → rechazo con mensaje "may have been tampered"
 - --source (local) → nunca verifica firma
 - public_key en config con hex inválido → error claro al inicio del update
 - --key en sign con longitud incorrecta → error antes de firmar

  RustGuard: Entrenamiento ML Real con Random Forest en Rust Puro

 Contexto

 El MlDetector (Fase 5) usa un modelo hand-tuned de 5 árboles con threshold 0.55. Funciona como baseline pero tiene precisión limitada (~70%). Para producción necesitamos entrenar un Random Forest real sobre datos      
 EMBER (1.1M muestras de malware/benign pre-extraídas). Todo en Rust puro, sin Python.

 Dependencia nueva
 ┌──────────────┬────────────────┬─────────────────────────────────┐
 │    Crate     │   Cargo.toml   │              Razón              │
 ├──────────────┼────────────────┼─────────────────────────────────┤
 │ flate2 = "1" │ rustguard-core │ Descomprimir .jsonl.gz de EMBER │
 └──────────────┴────────────────┴─────────────────────────────────┘
 rand = "0.8", rayon = "1", serde_json = "1" ya están en el proyecto.

 Diseño

 Pipeline completo

 1. rustguard extract-features C:\Windows\System32 --label 0 --output benign.csv
 2. (usuario descarga EMBER train_features_0.jsonl de GitHub)
 3. rustguard train --benign benign.csv --ember train_features_0.jsonl --output model.json
 4. (modelo listo: configurar model_path en rustguard.toml)

 Mapeo EMBER → nuestras 13 features
 ┌─────┬─────────────────────────────┬───────────────────────────────────────────────────────┐
 │  #  │           Feature           │                      Campo EMBER                      │
 ├─────┼─────────────────────────────┼───────────────────────────────────────────────────────┤
 │ 0   │ file_size_log               │ log2(general.size + 1)                                │
 ├─────┼─────────────────────────────┼───────────────────────────────────────────────────────┤
 │ 1   │ num_sections                │ len(section.sections)                                 │
 ├─────┼─────────────────────────────┼───────────────────────────────────────────────────────┤
 │ 2   │ num_imports_total           │ suma de todas las funciones en imports                │
 ├─────┼─────────────────────────────┼───────────────────────────────────────────────────────┤
 │ 3   │ suspicious_import_ratio     │ filtrar contra nuestra lista de 13 APIs / total       │
 ├─────┼─────────────────────────────┼───────────────────────────────────────────────────────┤
 │ 4   │ max_section_entropy         │ max(s.entropy) de section.sections                    │
 ├─────┼─────────────────────────────┼───────────────────────────────────────────────────────┤
 │ 5   │ mean_section_entropy        │ mean(s.entropy)                                       │
 ├─────┼─────────────────────────────┼───────────────────────────────────────────────────────┤
 │ 6   │ min_section_entropy         │ min(s.entropy)                                        │
 ├─────┼─────────────────────────────┼───────────────────────────────────────────────────────┤
 │ 7   │ has_tls_callbacks           │ general.has_tls (0/1)                                 │
 ├─────┼─────────────────────────────┼───────────────────────────────────────────────────────┤
 │ 8   │ tls_callback_count          │ general.has_tls como proxy (0 o 1)                    │
 ├─────┼─────────────────────────────┼───────────────────────────────────────────────────────┤
 │ 9   │ num_wx_sections             │ contar secciones con MEM_WRITE + MEM_EXECUTE en props │
 ├─────┼─────────────────────────────┼───────────────────────────────────────────────────────┤
 │ 10  │ has_packer_section          │ nombres de sección contra lista de packers            │
 ├─────┼─────────────────────────────┼───────────────────────────────────────────────────────┤
 │ 11  │ few_imports                 │ 1 si 0 < imports < 5                                  │
 ├─────┼─────────────────────────────┼───────────────────────────────────────────────────────┤
 │ 12  │ entry_point_in_last_section │ comparar EP con rango VA de última sección            │
 └─────┴─────────────────────────────┴───────────────────────────────────────────────────────┘
 Algoritmo RF (CART + Gini)

 - Split search: todos los midpoints entre valores distintos (exacto, no quantiles)
 - Bootstrap: sampling con reemplazo, N muestras por árbol
 - Feature bagging: 4 features aleatorias por split (sqrt(13) ≈ 4)
 - Stopping: max_depth=10, min_samples_leaf=5, nodo puro
 - Paralelismo: rayon par_iter sobre árboles (embarrassingly parallel)
 - Salida: RandomForest directamente compatible con ml_model.rs existente

 Parámetros por defecto

 n_estimators = 100
 max_depth = 10
 min_samples_leaf = 5
 max_features = 4
 random_seed = 42
 threshold = 0.5

 Archivos nuevos (4)

 1. crates/rustguard-core/src/training/mod.rs

 - Módulo raíz: re-exports

 2. crates/rustguard-core/src/training/trainer.rs (~300 líneas)

 - TrainingSample { features: [f64; 13], label: u8 }
 - ForestParams { n_estimators, max_depth, min_samples_leaf, max_features, seed, threshold }
 - TrainingData con presorted indices por feature
 - train_forest(samples, params) -> RandomForest
 - Funciones internas: build_node, find_best_split, weighted_gini, bootstrap_sample, sample_without_replacement
 - Produce directamente DecisionNode/DecisionTree/RandomForest de ml_model.rs
 - ~10 tests unitarios

 3. crates/rustguard-core/src/training/ember.rs (~150 líneas)

 - load_ember_jsonl(path) -> Result<Vec<TrainingSample>> — carga .jsonl (descomprimido)
 - load_ember_gz(path) -> Result<Vec<TrainingSample>> — carga .jsonl.gz via flate2
 - Mapeo de JSON EMBER → nuestras 13 features
 - max_samples: Option<usize> para limitar carga (EMBER tiene 600K+ por archivo)
 - ~3 tests

 4. crates/rustguard-core/src/training/dataset.rs (~100 líneas)

 - load_csv(path) -> Result<Vec<TrainingSample>> — CSV: 13 columnas numéricas + label
 - save_csv(samples, path) -> Result<()>
 - train_test_split(samples, test_ratio, seed) -> (Vec, Vec)
 - evaluate(model, test_data) -> Metrics { accuracy, precision, recall, f1, auc }
 - ~5 tests

 Archivos a modificar (6)

 5. crates/rustguard-core/Cargo.toml

 - +flate2 = "1"

 6. crates/rustguard-core/src/lib.rs

 - +pub mod training;
 - +re-exports: TrainingSample, ForestParams, train_forest

 7. crates/rustguard-cli/src/commands/extract_features.rs (NUEVO ~80 líneas)

 - Recorre directorio con walkdir, llama extract_features() por cada PE
 - Output CSV: 13 features + is_pe + filepath + label
 - Progress bar con indicatif

 8. crates/rustguard-cli/src/commands/train.rs (NUEVO ~120 líneas)

 - Carga datos (CSV benign + CSV/EMBER malware)
 - Llama train_forest()
 - Evalúa con train_test_split
 - Imprime métricas (accuracy, precision, recall, F1)
 - Guarda modelo JSON

 9. crates/rustguard-cli/src/commands/mod.rs

 - +pub mod extract_features; +pub mod train;

 10. crates/rustguard-cli/src/main.rs

 - +ExtractFeatures { path, output, label } y Train { benign, malware, ember, output, trees, depth, seed } en Commands
 - Match arms para nuevos comandos

 Orden de implementación

 1. flate2 en Cargo.toml
 2. training/mod.rs + training/trainer.rs — el algoritmo RF completo + tests
 3. training/dataset.rs — CSV I/O + split + evaluación
 4. training/ember.rs — parser EMBER .jsonl/.jsonl.gz
 5. lib.rs — módulo + re-exports
 6. commands/extract_features.rs — CLI extracción
 7. commands/train.rs — CLI entrenamiento
 8. commands/mod.rs + main.rs — registrar comandos
 9. Build + test
 10. Extraer features de System32 + entrenar modelo real

 Verificación

 1. cargo build sin errores ni warnings
 2. cargo test — 64 tests existentes + ~18 nuevos = 82+ pasando
 3. rustguard extract-features C:\Windows\System32 --label 0 --output benign.csv
   - Genera CSV con ~200-500 PEs
 4. rustguard train --benign benign.csv --ember train_features_0.jsonl --output model.json --trees 100 --depth 10
   - Entrena en ~5 segundos
   - Imprime: accuracy > 90%, precision > 85%, recall > 85%
 5. Configurar model_path = "model.json" en rustguard.toml
 6. rustguard scan <dir> usa el modelo entrenado en lugar del hand-tuned

 Estimaciones de rendimiento

 - Presort: 13 sorts × 100K = ~50ms
 - Entrenamiento: 100 árboles × ~50M ops = ~2-5 segundos (con rayon)
 - Memoria pico: ~50MB para 100K muestras (features + sorted indices + node buffers)
 - Modelo JSON: ~500KB-2MB para 100 árboles depth 10

 Edge cases

 - EMBER JSON con campos faltantes → skip muestra con warning
 - Sección sin entropy → usar 0.0
 - División de nodo donde todos van a un lado → crear leaf
 - Archivo .jsonl.gz corrupto → error claro con línea number
 - CSV con líneas vacías/comentarios → skip silencioso
 - Modelo con 0 árboles → error de validación
 - Test set vacío → skip evaluación con warning

 RustGuard Fase 7: System Tray GUI

 Contexto

 RustGuard tiene CLI completo (scan, watch, quarantine, update, train) pero carece de interfaz gráfica. Para ser un antivirus real en Windows necesita un icono en la bandeja del sistema con protección en tiempo real,   
 notificaciones toast, y menú contextual — sin necesidad de tener una terminal abierta.

 Decisiones del usuario

 - Binario separado rustguard-tray (nuevo workspace member, no subcomando CLI)
 - Settings abre rustguard.toml en el editor de texto (notepad)
 - Scan Now abre un diálogo nativo de selección de carpeta, luego escanea

 Dependencias nuevas (crates/rustguard-tray/Cargo.toml)

 ┌──────────────────────────────┬─────────┬───────────────────────────────────────────────────┐
 │            Crate             │ Versión │                       Razón                       │
 ├──────────────────────────────┼─────────┼───────────────────────────────────────────────────┤
 │ tray-icon                    │ 0.21    │ Icono en bandeja + menú contextual (incluye muda) │
 ├──────────────────────────────┼─────────┼───────────────────────────────────────────────────┤
 │ winrt-notification           │ 0.5     │ Notificaciones toast de Windows                   │
 ├──────────────────────────────┼─────────┼───────────────────────────────────────────────────┤
 │ rfd                          │ 0.15    │ Diálogo nativo para seleccionar carpeta           │
 ├──────────────────────────────┼─────────┼───────────────────────────────────────────────────┤
 │ windows-sys                  │ 0.59    │ Message loop Win32 (GetMessageW, SetTimer)        │
 ├──────────────────────────────┼─────────┼───────────────────────────────────────────────────┤
 │ tracing + tracing-subscriber │ 0.1/0.3 │ Logging (a archivo, no hay consola)               │
 └──────────────────────────────┴─────────┴───────────────────────────────────────────────────┘

 rustguard-core ya está como path dependency.

 Arquitectura

 Threading

 Main Thread (Win32 message loop):
   ├── Crea TrayIcon + Menu
   ├── SetTimer(100ms) → WM_TIMER → poll channels
   ├── TrayIconEvent::receiver() → click events
   ├── MenuEvent::receiver() → menu clicks
   └── cmd_rx (mpsc) ← worker threads

 Watcher Thread (spawned al inicio):
   ├── FileWatcher::run(watch_path, shutdown, callback)
   └── callback envía TrayCommand::WatchEvent por cmd_tx

 Scan Thread (spawned on-demand):
   ├── ScanOrchestrator::scan(folder, progress_cb)
   └── envía ScanProgress/ScanComplete por cmd_tx


 Estados del icono

 ┌─────────────┬──────────┬──────────────────────────────────────┬───────────────────────────────────┐
 │   Estado    │  Color   │               Tooltip                │              Cuándo               │
 ├─────────────┼──────────┼──────────────────────────────────────┼───────────────────────────────────┤
 │ Protected   │ Verde    │ "RustGuard | Protegido | N archivos" │ Watcher activo, sin amenazas      │
 ├─────────────┼──────────┼──────────────────────────────────────┼───────────────────────────────────┤
 │ Scanning    │ Amarillo │ "RustGuard | Escaneando..."          │ Scan on-demand en progreso        │
 ├─────────────┼──────────┼──────────────────────────────────────┼───────────────────────────────────┤
 │ ThreatFound │ Rojo     │ "RustGuard | AMENAZA DETECTADA"      │ Amenaza reciente (auto-clear 30s) │
 ├─────────────┼──────────┼──────────────────────────────────────┼───────────────────────────────────┤
 │ Paused      │ Gris     │ "RustGuard | Pausado"                │ Watcher detenido por usuario      │
 └─────────────┴──────────┴──────────────────────────────────────┴───────────────────────────────────┘

 Menú contextual (click derecho)

 Scan Now...              → abre folder picker, escanea
 Pause Protection         → detiene watcher (toggle: Resume Protection)
 Update Signatures        → descarga firmas en background
 ─────────────────────
 Status: Protected        (disabled/gris, informativo)
 Files scanned: 0         (disabled/gris, se actualiza)
 ─────────────────────
 Settings                 → abre rustguard.toml en notepad
 Exit RustGuard           → shutdown limpio


 Comunicación entre threads

 enum TrayCommand {
     WatchEvent(WatchEvent, WatchStats),
     ScanStarted,
     ScanProgress { done: u64, total: u64 },
     ScanComplete { results: Vec<ScanResult>, elapsed: Duration },
     ScanError(String),
     UpdateComplete { count: u32 },
     UpdateError(String),
 }

 Toast notifications

 - Amenaza detectada: título + nombre de amenaza + ruta del archivo
 - Scan completo: archivos escaneados + amenazas encontradas
 - Firmas actualizadas: cantidad de firmas cargadas
 - Error: contexto + mensaje de error

 Archivos nuevos (6)

 1. crates/rustguard-tray/Cargo.toml (~30 líneas)

 Manifest con dependencias listadas arriba.

 2. crates/rustguard-tray/src/main.rs (~180 líneas)

 - #![windows_subsystem = "windows"] — oculta ventana de consola
 - Carga config (busca config/rustguard.toml relativo al .exe, luego cwd)
 - Inicializa tracing (a stderr o archivo)
 - Crea TrayApp::new(config)
 - SetTimer(0, 0, 100, None) — timer de 100ms para poll
 - Message loop: GetMessageW → en WM_TIMER: app.poll_channels() + check MenuEvent + check TrayIconEvent
 - Al salir: app.shutdown()

 3. crates/rustguard-tray/src/app.rs (~320 líneas)

 Struct principal TrayApp:
 - Estado: AppState enum, config, config_path, WatchStats
 - Tray: TrayIcon, MenuItems (refs para update dinámico), IconSet
 - Channels: mpsc::Sender/Receiver<TrayCommand>
 - Threads: JoinHandle para watcher y scan, Arc<AtomicBool> shutdown

 Métodos clave:
 - new(config, config_path) → construye todo, spawna watcher
 - poll_channels() → drain cmd_rx, dispatch por variante
 - handle_menu_event(event) → match event.id contra menu items
 - spawn_watcher() → thread con FileWatcher::run + callback que envía por channel
 - start_scan() → rfd::FileDialog::pick_folder() + spawn thread con ScanOrchestrator
 - toggle_protection() → pause/resume watcher
 - start_update() → spawn thread con update_from_remote_verified
 - open_settings() → Command::new("notepad.exe").arg(config_path)
 - request_exit() → shutdown + PostQuitMessage(0)
 - build_orchestrator(config) → registra 4 detectores (mismo patrón que commands/watch.rs:31-60)
 - resolve_watch_path() → config.tray.watch_path o auto-detect %USERPROFILE%\Downloads

 4. crates/rustguard-tray/src/icons.rs (~80 líneas)

 - IconSet struct con datos RGBA para 4 estados
 - make_circle_icon([r,g,b,a]) → Vec<u8> — genera círculo 32x32 programáticamente
 - IconSet::icon_for_state(state) → Icon — construye Icon::from_rgba() desde datos cacheados
 - Colores: verde (0x4CAF50), amarillo (0xFFC107), rojo (0xF44336), gris (0x9E9E9E)

 5. crates/rustguard-tray/src/menu.rs (~100 líneas)

 - MenuItems struct — refs a cada MenuItem para updates dinámicos
 - build_menu() → (Menu, MenuItems) — construye el menú completo
 - Updates dinámicos: set_text() para status/stats, set_enabled() para scan during progress

 6. crates/rustguard-tray/src/notify.rs (~70 líneas)

 - notify_threat(path, threat_name, quarantined)
 - notify_scan_complete(files_scanned, threats, elapsed_secs)
 - notify_update(count)
 - notify_error(context, error)
 - Usa Toast::POWERSHELL_APP_ID inicialmente (producción: registrar AUMID propio)

 Archivos a modificar (4)

 7. Cargo.toml (workspace root)

 - Agregar "crates/rustguard-tray" a workspace.members

 8. crates/rustguard-core/src/config.rs

 - Agregar TrayConfig { watch_path: Option<PathBuf>, auto_quarantine: bool } con Default
 - Agregar #[serde(default)] pub tray: TrayConfig a Config
 - Agregar TrayConfig::default() en impl Default for Config
 - Resolver tray.watch_path relativo en resolve_paths()

 9. crates/rustguard-core/src/watcher.rs

 - Agregar #[derive(Clone)] a WatchEvent y WatchStats
 - (Necesario para enviar eventos clonados por el channel mpsc)

 10. config/rustguard.toml

 - Agregar sección [tray] con watch_path y auto_quarantine

 Orden de implementación

 Fase 1 — Fundación (compile + tray visible)
 1. Crear directorio crates/rustguard-tray/
 2. Cargo.toml del tray con dependencias
 3. Agregar al workspace root
 4. icons.rs — generación programática de iconos
 5. menu.rs — construcción del menú
 6. main.rs minimal — crea tray icon + message loop + "Exit" funciona
 7. Verificar: cargo build, ejecutar .exe, ver icono verde, menú contextual, "Exit" cierra

 Fase 2 — Motor (watcher + config)
 8. TrayConfig en config.rs + #[derive(Clone)] en watcher.rs
 9. app.rs — TrayApp struct, TrayCommand, channels
 10. spawn_watcher() — FileWatcher en thread background
 11. poll_channels() — drain channel, actualizar estado/menú
 12. Conectar con main.rs — crear TrayApp, poll en WM_TIMER
 13. Verificar: ejecutar, soltar archivo en Downloads, icono cambia si amenaza

 Fase 3 — Interacción (scan, pause, toast)
 14. notify.rs — 4 funciones de notificación
 15. start_scan() — rfd folder picker + scan thread
 16. toggle_protection() — pause/resume watcher
 17. open_settings() — notepad con config
 18. start_update() — actualización en background
 19. Conectar todos los handlers de menú
 20. Verificar: cada item del menú funciona, toast aparece en amenazas/scan

 Fase 4 — Polish
 21. Auto-clear estado rojo después de 30s
 22. Tooltip dinámico con stats
 23. Disable "Scan Now" durante scan activo
 24. Manejo graceful si sig DB no existe (warning toast, continúa sin hash detector)

 Edge cases

 - Watch path no existe → watcher falla, mostrar toast de error, icono gris
 - Sig DB missing → skip hash detector, toast sugiriendo rustguard update
 - Scan durante scan → ignorar click, "Scan Now" deshabilitado
 - rfd folder picker bloquea main thread → OK, es modal, channels se acumulan y drenan al cerrar
 - Icono no visible → Windows puede ocultarlo en overflow, es limitación del OS
 - Tooltip > 127 chars → truncar, Windows limita longitud
 - winrt-notification con GNU toolchain → verificar compilación, fallback a balloon tips si falla
 - Múltiples instancias → sin mutex por ahora (harmless pero wasteful)
 - Config sin [tray] → #[serde(default)] da valores sensatos

 Verificación

 1. cargo build -p rustguard-tray compila sin errores
 2. cargo test --workspace — 83 tests existentes siguen pasando
 3. Ejecutar rustguard-tray.exe — icono verde aparece en bandeja
 4. Click derecho → menú con todos los items
 5. "Scan Now..." → folder picker → escaneo → toast con resultados
 6. Copiar archivo en Downloads → watcher lo detecta, stats se actualizan
 7. "Pause Protection" → icono gris, texto cambia a "Resume Protection"
 8. "Update Signatures" → toast con resultado
 9. "Settings" → notepad abre rustguard.toml
 10. "Exit RustGuard" → proceso termina limpiamente

  RustGuard Installer — Plan de Instalación Real

 Contexto

 RustGuard ya tiene CLI + System Tray GUI funcionando en la máquina de desarrollo. Para instalarlo en otro PC (ej. el de mamá) se necesita un instalador que empaquete todos los archivos necesarios, los coloque en la    
 ubicación correcta, configure auto-start, y permita desinstalación limpia. Se usará Inno Setup 6 (ya instalado en C:\Program Files (x86)\Inno Setup 6\ISCC.exe).

 Decisiones

 - Per-user install a {localappdata}\RustGuard — no requiere admin/UAC
 - Solo el tray se instala (el CLI es para desarrollo/avanzado)
 - Auto-start vía registro HKCU\...\Run (ya implementado en autostart.rs)
 - Inno Setup 6 como herramienta de creación del instalador (.iss → .exe)

 Archivos a empaquetar en el instalador

 ┌──────────────────────────┬─────────────────────────────────────────┬─────────────────────────────┬────────────────────────────────────┐
 │         Archivo          │             Origen (build)              │      Destino (install)      │               Notas                │
 ├──────────────────────────┼─────────────────────────────────────────┼─────────────────────────────┼────────────────────────────────────┤
 │ rustguard-tray.exe       │ C:/rg-build2/release/rustguard-tray.exe │ {app}\rustguard-tray.exe    │ Binario principal                  │
 ├──────────────────────────┼─────────────────────────────────────────┼─────────────────────────────┼────────────────────────────────────┤
 │ rustguard.exe            │ C:/rg-build2/release/rustguard.exe      │ {app}\rustguard.exe         │ CLI (para rustguard update futuro) │
 ├──────────────────────────┼─────────────────────────────────────────┼─────────────────────────────┼────────────────────────────────────┤
 │ config/rustguard.toml    │ Nuevo archivo producción                │ {app}\config\rustguard.toml │ Config limpia para usuario final   │
 ├──────────────────────────┼─────────────────────────────────────────┼─────────────────────────────┼────────────────────────────────────┤
 │ model.json               │ model.json (proyecto raíz)              │ {app}\model.json            │ Modelo ML entrenado (~15MB)        │
 ├──────────────────────────┼─────────────────────────────────────────┼─────────────────────────────┼────────────────────────────────────┤
 │ data/yara-rules/*.yar    │ data/yara-rules/                        │ {app}\data\yara-rules\*.yar │ Reglas YARA                        │
 ├──────────────────────────┼─────────────────────────────────────────┼─────────────────────────────┼────────────────────────────────────┤
 │ data/quarantine/.gitkeep │ —                                       │ {app}\data\quarantine\      │ Dir vacío para cuarentena          │
 └──────────────────────────┴─────────────────────────────────────────┴─────────────────────────────┴────────────────────────────────────┘

 No se necesitan DLLs de mingw — el binario GNU es estáticamente enlazado.

 Archivos nuevos a crear (3)

 1. installer/rustguard.iss — Script Inno Setup (~80 líneas)

 [Setup]
 AppName=RustGuard
 AppVersion=0.1.0
 DefaultDirName={localappdata}\RustGuard
 PrivilegesRequired=lowest
 OutputDir=..\installer\output
 OutputBaseFilename=RustGuard-Setup-0.1.0
 Compression=lzma2
 SolidCompression=yes
 DisableProgramGroupPage=yes
 UninstallDisplayName=RustGuard Antivirus

 [Files]
 Source: "{#BuildDir}\release\rustguard-tray.exe"; DestDir: "{app}"; Flags: ignoreversion
 Source: "{#BuildDir}\release\rustguard.exe"; DestDir: "{app}"; Flags: ignoreversion
 Source: "{#SourceDir}\installer\config\rustguard.toml"; DestDir: "{app}\config"; Flags: ignoreversion
 Source: "{#SourceDir}\model.json"; DestDir: "{app}"; Flags: ignoreversion
 Source: "{#SourceDir}\data\yara-rules\*.yar"; DestDir: "{app}\data\yara-rules"; Flags: ignoreversion

 [Dirs]
 Name: "{app}\data\quarantine"
 Name: "{app}\data\signatures"

 [Icons]
 Name: "{userstartmenu}\RustGuard"; Filename: "{app}\rustguard-tray.exe"

 [Registry]
 Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "RustGuard"; ValueData: """{app}\rustguard-tray.exe"""; Flags: uninsdeletevalue

 [Run]
 Filename: "{app}\rustguard-tray.exe"; Description: "Launch RustGuard"; Flags: nowait postinstall skipifsilent

 [UninstallRun]
 Filename: "taskkill"; Parameters: "/F /IM rustguard-tray.exe"; Flags: runhidden; RunOnceId: "KillTray"

 2. installer/config/rustguard.toml — Config de producción (~20 líneas)

 Config limpia para usuario final:
 - watch_path omitido (auto-detecta Downloads)
 - auto_quarantine = false (seguro por defecto)
 - heuristics.threshold = 75
 - ml.enabled = true, ml.threshold = 0.60
 - model_path = "model.json" (relativo al exe)
 - Paths de YARA/signatures relativos al exe

 3. installer/build.sh — Script de build completo (~25 líneas)

 #!/bin/bash
 # Build RustGuard release + create installer
 set -e

 export PATH="/c/Users/gran_/.cargo/bin:/c/Users/gran_/mingw64/bin:$PATH"
 export CARGO_TARGET_DIR="C:/rg-build2"

 # 1. Build release
 cargo build --release -p rustguard-tray -p rustguard-cli

 # 2. Run Inno Setup compiler
 "/c/Program Files (x86)/Inno Setup 6/ISCC.exe" \
   "/DSourceDir=$(pwd)" \
   "/DBuildDir=C:/rg-build2" \
   installer/rustguard.iss

 echo "Installer created: installer/output/RustGuard-Setup-0.1.0.exe"

 Archivos a modificar (1)

 4. .gitignore

 - Agregar installer/output/ (no commitear el .exe del instalador)

 Config de producción vs desarrollo

 ┌──────────────────────┬─────────────────────────────┬────────────────────────────────────────┐
 │        Campo         │ Dev (config/rustguard.toml) │ Prod (installer/config/rustguard.toml) │
 ├──────────────────────┼─────────────────────────────┼────────────────────────────────────────┤
 │ signatures.path      │ data/signatures/hashes.sig  │ data/signatures/hashes.sig (relativo)  │
 ├──────────────────────┼─────────────────────────────┼────────────────────────────────────────┤
 │ yara.rules_dir       │ data/yara-rules             │ data/yara-rules (relativo)             │
 ├──────────────────────┼─────────────────────────────┼────────────────────────────────────────┤
 │ ml.model_path        │ model.json                  │ model.json (relativo)                  │
 ├──────────────────────┼─────────────────────────────┼────────────────────────────────────────┤
 │ ml.threshold         │ 0.60                        │ 0.60                                   │
 ├──────────────────────┼─────────────────────────────┼────────────────────────────────────────┤
 │ heuristics.threshold │ 75                          │ 75                                     │
 ├──────────────────────┼─────────────────────────────┼────────────────────────────────────────┤
 │ tray.watch_path      │ (no definido)               │ (no definido → auto Downloads)         │
 ├──────────────────────┼─────────────────────────────┼────────────────────────────────────────┤
 │ logging.level        │ info                        │ warn (menos ruido)                     │
 └──────────────────────┴─────────────────────────────┴────────────────────────────────────────┘

 Funciona porque main.rs:find_config() ya busca config relativa al exe.

 Orden de implementación

 1. Crear directorio installer/ y installer/config/
 2. Escribir installer/config/rustguard.toml (config producción)
 3. Escribir installer/rustguard.iss (script Inno Setup)
 4. Escribir installer/build.sh (script build + installer)
 5. Agregar installer/output/ a .gitignore
 6. Build release: cargo build --release -p rustguard-tray -p rustguard-cli
 7. Compilar instalador: ejecutar ISCC.exe con el .iss
 8. Verificar: instalar en la misma máquina, verificar que todo funciona

 Verificación

 1. installer/build.sh completa sin errores
 2. installer/output/RustGuard-Setup-0.1.0.exe existe (~20MB estimado)
 3. Ejecutar instalador → instala en %LOCALAPPDATA%\RustGuard
 4. Verificar archivos: exe, config, model.json, yara-rules, dirs vacíos
 5. RustGuard se lanza automáticamente post-instalación
 6. Icono verde en bandeja, menú funcional
 7. Cerrar sesión + iniciar sesión → auto-start funciona
 8. "Agregar o quitar programas" → RustGuard aparece, desinstalar funciona limpiamente
 9. Post-desinstalación: directorio eliminado, registro limpio

 Edge Cases

 - model.json no existe → build.sh falla con mensaje claro (el modelo debe existir antes de empaquetar)
 - ISCC.exe no encontrado → build.sh falla (Inno Setup debe estar instalado)
 - Tray ya corriendo al desinstalar → taskkill /F /IM rustguard-tray.exe en UninstallRun
 - Reinstalación → Inno Setup maneja upgrade in-place automáticamente
 - Sin firma de código → Windows SmartScreen puede mostrar warning en primer ejecución (aceptable para uso personal/familiar)