import { createThemeStore } from "@reverse/stats/client/theme-store";

/** The collab guest client's single theme store, persisted separately from the stats dashboard. */
export const collabTheme = createThemeStore("omp-collab-theme");
