/*
 * platform_fixture.c — a minimal ET_DYN image used by test_platform.
 *
 * Built with -nostdlib so the loader has no external imports to resolve; the
 * functions only return constants. c2_module_map must map it, locate these
 * exports through the dynamic symbol table, and release it.
 */

int c2_fixture_value(void) {
  return 4242;
}

int c2_fixture_add(int a, int b) {
  return a + b;
}

const char *c2_fixture_name(void) {
  return "fixture";
}
