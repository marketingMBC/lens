/** Helpers de test: un lab temporal por archivo de test (vitest corre cada archivo en su proceso). */
import { mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import * as path from "node:path";

import { resetLabRootCache } from "../../src/core/jail.js";

/** Crea un directorio temporal «outside» y un lab dentro de otro temporal; apunta LENS_LAB ahí. */
export function freshLab(): { lab: string; outside: string } {
  const base = realpathSync(mkdtempSync(path.join(tmpdir(), "mbc-lens-test-")));
  const lab = path.join(base, "lab");
  const outside = path.join(base, "outside");
  process.env.LENS_LAB = lab;
  resetLabRootCache();
  return { lab, outside };
}
