// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

// Form 1 of issue 5104 without Kani, second attempt. As f1_byte_offset.c, but the cast to a byte
// pointer, the byte offset and the cast back are three statements, as in Kani's `add` (cast in
// `wrapping_byte_offset`, offset in `wrapping_add`, cast back on return). In f1_byte_offset.c they
// are one expression, and symex folds `(row *)((u8 *)base + 1)` into `base + 1` while `base` is
// still a symbol (`--program-only`: `second == v + 1`, the same as f1_typed_offset.c).
// Expected by the source: verifies. Predicted with CBMC 6.11.0 defaults: the assertion fails
// with c = 1 (the read gives v[1][0] = 2).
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
