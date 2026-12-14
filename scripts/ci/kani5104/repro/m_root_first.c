// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

// Probe: the offset of a value-set entry for a struct member. p is &a[1].y or &b. The entry for
// a is numbered first, so the entry for b is the outer case of the dereference, with the exact
// guard p == &b; the value for the entry of a is used whenever p does not point to b. The result
// shows whether that value is a[1].y.
// Expected by the source: verifies.
#include <assert.h>

struct pair {
  int x;
  int y;
};

int nondet_int(void);
_Bool nondet_bool(void);

int main(void) {
  struct pair a[2];
  a[0].x = nondet_int();
  a[0].y = nondet_int();
  a[1].x = nondet_int();
  a[1].y = nondet_int();
  int b = nondet_int();
  _Bool c = nondet_bool();
  int *p;
  if (c)
    p = &a[1].y;
  else
    p = &b;
  int got = *p;
  assert(got == (c ? a[1].y : b));
  return 0;
}
