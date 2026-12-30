/* tc-f64.h -- Header file for tc-f64.c.
   Copyright (C) 2026 Free Software Foundation, Inc.

   This file is part of GAS, the GNU Assembler.

   GAS is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.

   GAS is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with GAS; see the file COPYING.  If not, write to the Free
   Software Foundation, 51 Franklin Street - Fifth Floor, Boston, MA
   02110-1301, USA.  */

#define TC_F64

#define LISTING_HEADER "F64 GAS "

#define TARGET_ARCH bfd_arch_f64
#define TARGET_MACH bfd_mach_f64
#define TARGET_FORMAT "elf64-f64"

#ifndef TARGET_BYTES_BIG_ENDIAN
#define TARGET_BYTES_BIG_ENDIAN 0
#endif

#define DOUBLESLASH_LINE_COMMENTS 1
#define DIFF_EXPR_OK 1
#define MD_PCREL_FROM_SECTION(FIXP, SEC) md_pcrel_from_section (FIXP, SEC)
#define WORKING_DOT_WORD
#define MD_APPLY_SYM_VALUE(FIX) 0

/* NOP is ADDI r0, r0, 0 (the all-zero word is illegal).  */
#define md_single_noop_insn "nop"
#define md_number_to_chars number_to_chars_littleendian
