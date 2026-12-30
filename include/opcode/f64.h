/* F64 opcode definitions.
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

#ifndef _OPCODE_F64_H
#define _OPCODE_F64_H

/* F64: fixed 32-bit instructions, op[31:25] rd[24:20] rs1[19:15]
   rs2[14:10] funct[9:0]; I imm15[14:0]; B imm15 split
   [24:20]=imm[14:10], [9:0]=imm[9:0], offset = sext(imm15)<<2;
   U/J imm20[19:0], J offset = sext(imm20)<<2;
   R3 rs3[9:5] funct[4:0]; V funct[9:3] mask[2:0].
   Encodings verified against F64-ISA.md and the golden model
   (30 Dec 2026).  LUI rd = sext32(imm20<<12); ECALL is SYSTEM
   opcode 0x40 with imm15 selector 0; all-zero word is illegal.  */

struct f64_opcode
{
  const char *name;
  unsigned int match;
  unsigned int mask;
  const char *args;
};

extern const struct f64_opcode f64_opcodes[];
extern const unsigned int f64_num_opcodes;

#endif /* _OPCODE_F64_H */
