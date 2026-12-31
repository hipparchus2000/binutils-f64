/* F64 ELF definitions.
   Copyright (C) 2026 Free Software Foundation, Inc.

   This file is part of GDB, GAS, and the GNU binutils.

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

#ifndef _ELF_F64_H
#define _ELF_F64_H

/* e_machine: no assigned value exists yet.  EM_F64_PROVISIONAL is a
   private placeholder (see include/elf/common.h); objects carrying
   it must not be shipped publicly until an assignment is obtained.  */

/* e_flags */
#define EF_F64_FLOAT_ABI_SOFT	0x0000
#define EF_F64_FLOAT_ABI_HARD	0x0002
#define EF_F64_FLOAT_ABI	0x0002

/* Relocation types.  HI20/LO15_I form an absolute LUI+ADDI pair:
   hi = (S+A+0x800)>>12 (imm20 field), lo = S+A-(hi<<12) (imm15).
   PCREL_HI20/PCREL_LO15_I form an AUIPC+ADDI/JALR pair; the LO15
   relocation is placed on the second instruction and P is the
   address of the AUIPC (relocation address minus 4).
   BRANCH15: (S+A-P)>>2 in the split B-format imm15.
   JAL20: (S+A-P)>>2 in imm20.  */
enum
{
  R_F64_NONE = 0,
  R_F64_64 = 1,
  R_F64_32 = 2,
  R_F64_16 = 3,
  R_F64_8 = 4,
  R_F64_PC64 = 5,
  R_F64_PC32 = 6,
  R_F64_HI20 = 7,
  R_F64_LO15_I = 8,
  R_F64_LO15_S = 9,
  R_F64_BRANCH15 = 10,
  R_F64_JAL20 = 11,
  R_F64_CALL = 12,		/* slice 6 */
  R_F64_GOT_HI20 = 13,		/* slice 6 */
  R_F64_GOT_LO15_I = 14,	/* slice 6 */
  R_F64_TLS_GOT_HI20 = 15,	/* slice 6 */
  R_F64_TLS_TPREL_HI20 = 16,	/* slice 6 */
  R_F64_TLS_TPREL_LO15_I = 17,	/* slice 6 */
  R_F64_TLS_TPREL_LO15_S = 18,	/* slice 6 */
  R_F64_RELAX = 19,		/* reserved */
  R_F64_ALIGN = 20,		/* reserved */
  R_F64_PCREL_HI20 = 21,
  R_F64_PCREL_LO15_I = 22,
  /* Dynamic relocations, frozen 31 Dec 2026 (append-only; BFD
     dynamic support staged, -shared fails loudly until stage 1). */
  R_F64_RELATIVE = 23,
  R_F64_GLOB_DAT = 24,
  R_F64_JUMP_SLOT = 25,
  R_F64_COPY = 26,
  R_F64_IRELATIVE = 27,
  R_F64_TLS_DTPMOD64 = 28,
  R_F64_TLS_DTPREL64 = 29,
  R_F64_TLS_TPREL64 = 30,
  R_F64_TLS_GD_HI20 = 31,
  R_F64_TLS_LD_HI20 = 32,
  R_F64_CALL_PLT = 33
};

#endif /* _ELF_F64_H */
