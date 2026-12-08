/** The `/omfg` sheet's terminal look: the shared titled sheet (see `./btw`). */
import { defineRolePainter } from "@reverse/tui/term/paint";
import { paintSheet } from "./btw";

defineRolePainter("col", "omp.overlay.omfg", paintSheet);
