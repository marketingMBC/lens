/** Tipos comunes a los parsers de `binary`. Todos los strings vienen del objetivo: se limpian en inspect.ts. */

export interface SectionInfo {
  name: string;
  /** Segmento (Mach-O) o vacío. */
  segment?: string;
  /** Offset en el archivo (absoluto) y tamaño en disco. */
  offset: number;
  size: number;
  /** Entropía de Shannon (bits/byte) si la sección tiene bytes en el archivo. */
  entropy?: number;
  /** Atributos legibles (ej. `exec`, `write`, `nobits`). */
  attrs?: string[];
}

export interface ImportedSymbol {
  /** Librería de la que viene, si el formato lo dice. */
  library?: string;
  name: string;
}

/** Lo que todo parser devuelve además de sus campos propios. */
export interface ParseIssues {
  /** Estructuras inválidas o sospechosas (offsets fuera de rango, tamaños que mienten…). Texto NUESTRO. */
  anomalies: string[];
  /** Topes alcanzados, formato `binary.maxX=N`. */
  limits: string[];
}

export const newIssues = (): ParseIssues => ({ anomalies: [], limits: [] });

/** Anota una anomalía sin repetir y con tope (un archivo hostil puede generar miles). */
export function anomaly(issues: ParseIssues, msg: string): void {
  if (issues.anomalies.length >= 200) return;
  if (!issues.anomalies.includes(msg)) issues.anomalies.push(msg);
}

export function limit(issues: ParseIssues, what: string): void {
  if (!issues.limits.includes(what)) issues.limits.push(what);
}
