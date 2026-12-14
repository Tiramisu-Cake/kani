// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

// f2_rows_whole.c with plain char in place of unsigned char. The guard that cbmc#9388 builds for
// an entry at a constant offset, `(char *)p == (char *)&object + offset`, then compares p itself
// with an address plus a constant, which is the form cbmc#9633 decides from the value set of p.
// Expected by the source: verifies. Predicted with CBMC 6.11.0: fails as f2_rows_whole.c.
#include <assert.h>

char nondet_char(void);
unsigned long nondet_ulong(void);

int main(void) {
  char t0 = nondet_char();
  char t1 = nondet_char();
  char rows[2][16] = {{0}};
  rows[0][5] = t0;
  rows[1][5] = t1;
  char *pointers[2] = {(char *)&rows[0], (char *)&rows + 16};
  unsigned long index = nondet_ulong();
  __CPROVER_assume(index < 2);
  char tags[2] = {t0, t1};
  char value = *(pointers[index] + 5);
  assert(value == tags[index]);
  return 0;
}
