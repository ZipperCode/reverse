/** The Spotlight notice (`text` role `omp.tool.spotlight`) is native-only: the terminal draws nothing. */
import { defineRolePainter, EMPTY_BLOCK } from "@reverse/tui/term/paint";

defineRolePainter("text", "omp.tool.spotlight", () => EMPTY_BLOCK);
