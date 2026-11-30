#include "th.h"
#include <unistd.h>
static void summary(int c) { printf("RESULT %-24s pass=%d fail=%d\n", g_catname[c], g_pass[c], g_fail[c]); }
int main(int argc, char **argv) {
  const char *w = argc > 1 ? argv[1] : "all"; int bad = 0; setvbuf(stdout, NULL, _IONBF, 0);
  for (int i = 2; i < argc; i++) if (!strcmp(argv[i], "-v")) g_verbose = 1;
  if (argc > 1 && !strcmp(argv[1], "-v")) { g_verbose = 1; w = "all"; }
  if (!strcmp(w, "all") || !strcmp(w, "unit")) { run_unit(); summary(CAT_UNIT); }
  if (!strcmp(w, "all") || !strcmp(w, "vectors")) { run_vectors(); summary(CAT_VECTOR); }
  if (!strcmp(w, "all") || !strcmp(w, "sim")) { run_sim(); summary(CAT_SIM); }
  if (!strcmp(w, "all") || !strcmp(w, "fault")) { run_fault(); summary(CAT_FAULT); }
  for (int c = 0; c < CAT_N; c++) bad += g_fail[c];
  return bad ? 1 : 0;
}
