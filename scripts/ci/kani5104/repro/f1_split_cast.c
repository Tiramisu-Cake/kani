// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

// Form 1 of issue 5104 without Kani. The cast to a byte pointer, the byte offset and the cast
// back are three statements, as in Kani's `add` (cast in `wrapping_byte_offset`, offset in
// `wrapping_add`, cast back on return). In f1_byte_offset.c they are one expression, symex folds
// it into `base + 1`, and that program verifies.
// Expected by the source: verifies. CBMC 6.11.0 (run 49097907339): the assertion fails, and
// `--program-only` has `got == 2` whatever c is. With --no-simplify, --no-propagation or
// --paths lifo it verifies.
#include <assert.h>

_Bool nondet_bool(void);

int main(void) {
  unsigned char v[2][1] = {{1}, {2}};
  unsigned char (*base)[1] = (unsigned char (*)[1])&v;
  unsigned char *byte = (unsigned char *)base;
  unsigned char *moved = byte + 1;
  unsigned char (*second)[1] = (unsigned char (*)[1])moved;
  _Bool c = nondet_bool();
  unsigned char (*s)[1];
  if (c)
    s = base;
  else
    s = second;
  unsigned char got = (*s)[0];
  assert(got == (c ? 1 : 2));
  return 0;
}
