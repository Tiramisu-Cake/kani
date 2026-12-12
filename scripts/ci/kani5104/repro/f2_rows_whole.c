// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

// Form 2 of issue 5104 without Kani. As c/rows.c (the C program of the comment of 12 November),
// except the pointer to the second row: `(u8 *)&rows + 16`, a byte offset from the whole array,
// the shape of Kani's `each_mut` result, in place of `(u8 *)&rows[1]`.
// Expected by the source: verifies. Predicted with CBMC 6.11.0 defaults: the assertion fails
// with index 1 (the read gives rows[0][5]), also with --no-simplify, --no-propagation and
// --paths lifo.
#include <assert.h>

unsigned char nondet_uchar(void);
unsigned long nondet_ulong(void);

int main(void) {
  unsigned char t0 = nondet_uchar();
  unsigned char t1 = nondet_uchar();
  unsigned char rows[2][16] = {{0}};
  rows[0][5] = t0;
  rows[1][5] = t1;
  unsigned char *pointers[2] = {(unsigned char *)&rows[0], (unsigned char *)&rows + 16};
  unsigned long index = nondet_ulong();
  __CPROVER_assume(index < 2);
  unsigned char tags[2] = {t0, t1};
  unsigned char value = *(pointers[index] + 5);
  assert(value == tags[index]);
  return 0;
}
