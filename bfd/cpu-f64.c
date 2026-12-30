/* BFD backend for F64.
   Copyright (C) 2026 Free Software Foundation, Inc.

   This file is part of BFD, the Binary File Descriptor library.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with this program; see the file COPYING3.  If not,
   see <http://www.gnu.org/licenses/>.  */

#include "sysdep.h"
#include "bfd.h"
#include "libbfd.h"

static const bfd_arch_info_type *
f64_compatible (const bfd_arch_info_type *a, const bfd_arch_info_type *b)
{
  if (a->arch != b->arch)
    return NULL;
  return a;
}

const bfd_arch_info_type bfd_f64_arch =
{
  64,			/* Bits in a word.  */
  64,			/* Bits in an address.  */
  8,			/* Bits in a byte.  */
  bfd_arch_f64,
  bfd_mach_f64,
  "f64",		/* Architecture name.  */
  "f64",		/* Printable name.  */
  2,			/* Section alignment power (4-byte insns).  */
  true,			/* The default.  */
  f64_compatible,
  bfd_default_scan,
  bfd_arch_default_fill,
  NULL,
  0			/* Maximum offset of a reloc from insn start.  */
};
