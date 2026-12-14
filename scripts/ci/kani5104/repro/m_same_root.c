// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

// Probe: two members of one array of structs. p is &a[0].x or &a[1].y: two entries of the root
// a, the outer one (numbered last) for a[1].y at a non-zero offset. With only same_object as its
// guard, the dereference would read it also when p is &a[0].x.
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
  _Bool c = nondet_bool();
  int *p;
  if (c)
    p = &a[0].x;
  else
    p = &a[1].y;
  int got = *p;
  assert(got == (c ? a[0].x : a[1].y));
  return 0;
}
