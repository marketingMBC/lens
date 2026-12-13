/**
 * Todos los topes de MBC Lens en un solo lugar (SPEC §2.4, §2.5, §3).
 *
 * Regla: ningún analizador define sus propios números mágicos de seguridad; si necesita un tope
 * nuevo, lo agrega acá con un comentario de por qué. Lo único configurable desde el entorno es
 * `LENS_MAX_BYTES` (tamaño máximo de un archivo o recurso), y solo puede BAJAR el tope duro.
 */

const MiB = 1024 * 1024;

/** Tope duro por archivo/recurso. `LENS_MAX_BYTES` puede bajarlo, nunca subirlo. */
const HARD_MAX_BYTES = 512 * MiB;
const DEFAULT_MAX_BYTES = 200 * MiB;

function maxBytesFromEnv(): number {
  const raw = process.env.LENS_MAX_BYTES;
  if (raw === undefined || raw === "") return DEFAULT_MAX_BYTES;
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n <= 0) return DEFAULT_MAX_BYTES;
  return Math.min(n, HARD_MAX_BYTES);
}

export const LIMITS = Object.freeze({
  /** Tamaño máximo de un archivo leído del lab o descargado. */
  maxFileBytes: maxBytesFromEnv(),

  net: Object.freeze({
    /** Deadline total por recurso (todas las redirecciones incluidas). */
    timeoutMs: 30_000,
    /** Tiempo máximo para resolver DNS de un host. */
    dnsTimeoutMs: 5_000,
    /** SPEC §2.5: máximo 5 redirecciones. */
    maxRedirects: 5,
    /** Tope de bytes por recurso (cuerpo ya decodificado). */
    maxBytes: maxBytesFromEnv(),
    /** Tope de headers que devolvemos (cantidad y largo de cada valor). */
    maxHeaders: 200,
    maxHeaderValueChars: 8_192,
  }),

  archive: Object.freeze({
    /** Máximo de entradas que listamos/extraemos de un zip/asar. */
    maxEntries: 50_000,
    /** Máximo de bytes descomprimidos de UNA entrada. */
    maxEntryBytes: 256 * MiB,
    /** Máximo de bytes descomprimidos sumando todas las entradas extraídas (review WALLS #1: 1 GiB → 512 MiB). */
    maxTotalBytes: 512 * MiB,
    /**
     * Razón de compresión máxima (descomprimido/comprimido). Se aplica por entrada Y AGREGADA
     * (bytes inflados acumulados / bytes comprimidos acumulados), así muchas entradas chicas
     * muy comprimidas no la esquivan.
     */
    maxRatio: 200,
    /** Bajo este tamaño (por entrada, o acumulado en el agregado) no aplicamos la razón. */
    ratioFloorBytes: 1 * MiB,
    /** Largo máximo del nombre de una entrada. */
    maxNameLength: 1_024,
    /** Profundidad máxima de directorios en un asar. */
    maxDepth: 64,
    /** Tamaño máximo del header JSON de un asar. */
    maxAsarHeaderBytes: 64 * MiB,
    /** Trozo de entrada comprimida que se empuja por vez al inflador (acota memoria por paso). */
    inflateChunkBytes: 4 * 1024,
  }),

  /** Parsers de ejecutables (Mach-O, ELF, PE, WASM). Todo conteo que declara el objetivo se acota acá. */
  binary: Object.freeze({
    /** Arquitecturas máximas en un Mach-O universal (fat). Más que esto no es un fat real. */
    maxFatArchs: 16,
    /** Load commands (Mach-O) o program headers (ELF) que recorremos por imagen. */
    maxLoadCommands: 4_096,
    /** Secciones por imagen. */
    maxSections: 1_024,
    /** Librerías enlazadas (dylibs, DT_NEEDED, DLLs importadas) por imagen. */
    maxLibraries: 2_048,
    /** Símbolos/funciones importadas o exportadas que leemos por imagen (suma). */
    maxSymbols: 20_000,
    /** Símbolos que devolvemos inline por categoría (el resto queda en el artefacto). */
    maxSymbolsInline: 300,
    /** Elementos de un vector WASM (imports, exports, secciones, nombres) que recorremos. */
    maxWasmItems: 50_000,
    /** Tamaño máximo del blob de firma de código (SuperBlob) que interpretamos. */
    maxCodeSignatureBytes: 8 * MiB,
    /** Tamaño máximo de un blob de entitlements. */
    maxEntitlementsBytes: 1 * MiB,
    /** Strings relevantes (URLs, rutas, versiones) por categoría que devolvemos. */
    maxRelevantStrings: 300,
    /** Envoltorio gzip/brotli (builds Unity WebGL): bytes máximos al descomprimir. */
    maxDecompressedBytes: maxBytesFromEnv(),
  }),

  /** Análisis de apps Electron. */
  electron: Object.freeze({
    /** Archivos JS propios (fuera de node_modules) que se parsean con acorn buscando flags. */
    maxJsFiles: 400,
    /** Tamaño máximo de UN archivo JS que se parsea. */
    maxJsFileBytes: 16 * MiB,
    /** Suma de bytes de JS parseados por corrida. */
    maxJsTotalBytes: 96 * MiB,
    /** Bytes máximos que escribe `extract: true` (además de los topes de archive). */
    maxExtractBytes: 256 * MiB,
    /** Endpoints (URLs únicas) que devolvemos. */
    maxEndpoints: 500,
  }),

  untrusted: Object.freeze({
    /** Largo máximo de cada texto no confiable en una respuesta. */
    maxChars: 4_000,
    /** Máximo de bloques no confiables por respuesta. */
    maxItems: 500,
  }),

  output: Object.freeze({
    /** Máximo de hallazgos por respuesta. */
    maxFindings: 500,
    /** Tope aproximado del JSON de respuesta (caracteres). Los analizadores recortan antes. */
    maxResultChars: 2_000_000,
  }),

  lab: Object.freeze({
    /** Máximo de entradas que devuelve un listado del lab. */
    maxListEntries: 2_000,
    /** Profundidad máxima al recorrer el lab. */
    maxDepth: 12,
    /** Las corridas en runs/ más viejas que esto se purgan al arrancar el servidor (y con lens_lab_purge). */
    runTtlHours: 168,
  }),

  /**
   * Analizadores móviles (`android`, `ios`): AXML/protobuf, DEX, DER/CMS, bplist, Mach-O.
   * Los bytes por archivo nunca superan `archive.maxEntryBytes` (lo impone `readZipEntry`).
   */
  mobile: Object.freeze({
    /** Máximo de bytes que leemos de un manifiesto/plist/xml de recursos. */
    maxXmlBytes: 8 * MiB,
    /** AXML/protobuf: máximo de chunks, strings, elementos y atributos por elemento. */
    maxXmlChunks: 200_000,
    maxPoolStrings: 500_000,
    maxXmlElements: 100_000,
    maxXmlAttributes: 512,
    maxXmlDepth: 128,
    /** Largo máximo de un string decodificado de un pool/plist. */
    maxStringChars: 16_384,

    /** DEX: cuántos .dex miramos, bytes por .dex y strings por .dex. */
    maxDexFiles: 64,
    maxDexBytes: 128 * MiB,
    maxDexStrings: 400_000,
    maxDexTypes: 400_000,

    /** Bytes totales de texto que escaneamos en busca de endpoints/secretos. */
    maxScanChars: 24 * 1024 * 1024,
    /** Bytes de un binario nativo/ejecutable que leemos para strings. */
    maxBinaryBytes: 160 * MiB,
    /** Archivos de texto de assets/recursos que escaneamos y bytes de cada uno. */
    maxTextFiles: 400,
    maxTextFileBytes: 4 * MiB,
    /** Recursos XML que decodificamos buscando network-security-config. */
    maxResXmlFiles: 300,

    /** Endpoints/dominios devueltos y hallazgos de secretos. */
    maxEndpoints: 300,
    maxDomains: 200,
    maxSecretFindings: 100,
    /** Componentes y deep links devueltos en `data` (el resto se cuenta). */
    maxComponents: 1_000,
    maxDeepLinks: 300,
    maxNativeLibs: 1_000,
    /** Hallazgos por componente exportado antes de agruparlos. */
    maxExportedFindings: 40,

    /** DER/BER: profundidad y nodos (certificados, PKCS#7, CMS). */
    maxDerDepth: 32,
    maxDerNodes: 50_000,
    maxCerts: 16,

    /** bplist: objetos, profundidad y largo de colecciones. */
    maxPlistObjects: 500_000,
    maxPlistDepth: 64,
    maxPlistCollection: 100_000,

    /** Mach-O: comandos de carga, arquitecturas de un fat, bytes de la firma. */
    maxLoadCommands: 4_096,
    maxFatArches: 16,
    maxCodeSigBytes: 16 * MiB,

    /** APK anidados en .xapk y bytes de cada uno. */
    maxNestedApks: 32,
    maxNestedApkBytes: 256 * MiB,
  }),

  strings: Object.freeze({
    defaultMinLength: 6,
    maxMinLength: 256,
    /** Máximo de strings devueltos inline (el archivo de artefacto puede tener más). */
    maxInline: 2_000,
    /** Máximo de strings escritos al artefacto. */
    maxArtifact: 200_000,
    /** Largo máximo de un string individual (se trunca). */
    maxStringLength: 1_024,
  }),

  search: Object.freeze({
    /**
     * Tope por archivo para buscar (review WALLS #1, Baja 9): un archivo se carga entero y se
     * convierte a string (~3× su tamaño en memoria). Los más grandes se omiten y se informa.
     */
    maxFileBytes: 32 * MiB,
    /** Tope de bytes recorridos en una búsqueda (suma de archivos). */
    maxTotalBytes: 256 * MiB,
    maxPatternLength: 512,
    /**
     * Repetición máxima en cuantificadores {n,m}. 16 es el borde medido (21-oct-2026, Node 26):
     * hasta {0,16} el motor lineal de V8 rescata `(a|aa){0,m}$`; con {0,20} ya no (1,1 s).
     */
    maxRepeat: 16,
    /** Líneas más largas se cortan antes de aplicar la regex (acota el peor caso). */
    maxLineLength: 4_096,
    maxMatches: 1_000,
    maxFiles: 5_000,
    /** Deadline cooperativo de la búsqueda completa. */
    timeoutMs: 10_000,
    /** Caracteres de contexto a cada lado del match. */
    contextChars: 80,
  }),
});

export type Limits = typeof LIMITS;
