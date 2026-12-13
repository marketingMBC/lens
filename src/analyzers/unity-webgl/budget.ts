/**
 * Presupuesto ORBI para recintos WebGL. NO se inventa: se copia del estándar XR interno de Meta Build City.
 *
 * Fuente: estándar XR interno de MBC, §3 «WebGL en navegador (recintos)» (19-oct-2026). Tabla textual:
 *   - Descarga inicial ≤ 50 MB comprimido.
 *   - Heap WASM ≤ 512 MB escritorio · ≤ 256 MB si se aspira a móvil.
 *   - Memoria pestaña iOS ~300 MB confiables (WebKit bug 269777).
 *   - Compresión de transporte: Brotli con `Content-Encoding` correcto.
 *   - Texturas: KTX2/ASTC, nunca RGBA32 crudo (no medible desde afuera sin abrir data.unity3d).
 * Versión del motor MBC: Unity 2022.3.60f1 (mismo estándar, §4.2).
 *
 * Unidades: la descarga se compara en 10^6 bytes (el documento no distingue MB de MiB); el heap en
 * MiB, porque el mismo documento iguala «256 MB» a `INITIAL_MEMORY=268435456`. Va en la respuesta.
 */
export const ORBI_BUDGET = Object.freeze({
  source: "estándar XR interno de MBC (ORBI) §3 «WebGL en navegador (recintos)» (19-oct-2026)",
  unit_note:
    "descarga: MB = 1.000.000 bytes (el documento no distingue MB de MiB); heap: MiB, porque el mismo documento iguala 256 MB a INITIAL_MEMORY=268435456",
  initialDownloadCompressedBytes: 50_000_000,
  heapDesktopBytes: 512 * 1024 * 1024,
  heapMobileBytes: 256 * 1024 * 1024,
  iosTabBytes: 300_000_000,
  transportCompression: "br",
  mbcUnityVersion: "2022.3.60f1",
});
