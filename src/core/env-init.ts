/**
 * Efecto de arranque: limpia `process.env` (SPEC §2.2).
 *
 * DEBE ser el primer import de `server.ts` y `cli.ts`. `tests/invariants.test.ts` lo verifica.
 */
import { cleanEnvironment } from "./env.js";

cleanEnvironment(process.env);
