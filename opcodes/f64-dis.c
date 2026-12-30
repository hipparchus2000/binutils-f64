/* Disassembler for F64.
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

#include "sysdep.h"
#include <stdio.h>
#include "disassemble.h"
#include "opcode/f64.h"
#include "libiberty.h"

static const char *const f64_gpr_names[32] =
{
  "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2",
  "s0", "s1", "a0", "a1", "a2", "a3", "a4", "a5",
  "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7",
  "s8", "s9", "s10", "s11", "t3", "t4", "t5", "t6"
};

static const char *const f64_csr_names[][2] =
{
  { "fcsr", "0x003" }, { "sstatus", "0x100" }, { "sie", "0x104" },
  { "stvec", "0x105" }, { "sscratch", "0x140" }, { "sepc", "0x141" },
  { "scause", "0x142" }, { "stval", "0x143" }, { "sip", "0x144" },
  { "stimecmp", "0x14d" }, { "ptbr", "0x180" }, { "pmpcfg0", "0x3a0" },
  { "cycle", "0xc00" }, { "time", "0xc01" }, { "instret", "0xc02" },
  { "hartid", "0xf14" }, { "sarch", "0xf15" }
};

static int
f64_sext (unsigned int value, unsigned int bits)
{
  unsigned int mask = 1u << (bits - 1);
  return (int) ((value & ((mask << 1) - 1)) ^ mask) - (int) mask;
}

int
print_insn_f64 (bfd_vma pc, struct disassemble_info *info)
{
  bfd_byte buffer[4];
  unsigned int insn;
  unsigned int i;
  fprintf_ftype func = info->fprintf_func;
  void *stream = info->stream;
  int status = (*info->read_memory_func) (pc, buffer, 4, info);
  if (status != 0)
    {
      (*info->memory_error_func) (status, pc, info);
      return -1;
    }
  insn = bfd_getl32 (buffer);
  info->insn_info_valid = 1;
  info->branch_delay_insns = 0;
  info->data_size = 0;
  info->insn_type = dis_nonbranch;
  info->target = 0;
  info->target2 = 0;

  if (insn == 0)
    {
      (*func) (stream, ".word\t0x00000000");
      return 4;
    }
  if (insn == 0x02000000)	/* ADDI r0,r0,0 */
    {
      (*func) (stream, "nop");
      return 4;
    }

  for (i = 0; i < f64_num_opcodes; i++)
    {
      const struct f64_opcode *op = &f64_opcodes[i];
      const char *args;
      bool first = true;
      if ((insn & op->mask) != op->match)
	continue;
      (*func) (stream, "%s", op->name);
      for (args = op->args; *args; args++)
	{
	  if (*args == ',')
	    continue;
	  if (*args == 'k' && (insn & 7) == 0)
	    continue;
	  if (*args == 'r')
	    {
	      unsigned int rm = ((insn >> 25) == 0x36)
				? ((insn >> 7) & 7) : ((insn >> 4) & 7);
	      if (rm == 7)
		continue;
	    }
	  if (!first)
	    (*func) (stream, ",");
	  (*func) (stream, "%s", first ? "\t" : " ");
	  first = false;
	  switch (*args)
	    {
	    case 'd': case 'T':
	      (*func) (stream, "%s", f64_gpr_names[(insn >> 20) & 31]);
	      break;
	    case 't':
	      (*func) (stream, "%s", f64_gpr_names[(insn >> 10) & 31]);
	      break;
	    case 's':
	      (*func) (stream, "%s", f64_gpr_names[(insn >> 15) & 31]);
	      break;
	    case 'u':
	      (*func) (stream, "%s", f64_gpr_names[(insn >> 5) & 31]);
	      break;
	    case 'v': case 'X':
	      (*func) (stream, "v%u", (insn >> 20) & 31);
	      break;
	    case 'x':
	      (*func) (stream, "v%u", (insn >> 10) & 31);
	      break;
	    case 'w':
	      (*func) (stream, "v%u", (insn >> 15) & 31);
	      break;
	    case 'y':
	      (*func) (stream, "v%u", (insn >> 5) & 31);
	      break;
	    case 'K':
	      (*func) (stream, "k%u", (insn >> 20) & 7);
	      break;
	    case 'm':
	      (*func) (stream, "k%u", (insn >> 15) & 7);
	      break;
	    case 'n':
	      (*func) (stream, "k%u", (insn >> 10) & 7);
	      break;
	    case 'i':
	      (*func) (stream, "%d", f64_sext (insn & 0x7FFF, 15));
	      break;
	    case 'h':
	      (*func) (stream, "%u", insn & 63);
	      break;
	    case 'j':
	      (*func) (stream, "%d", f64_sext (insn & 0xFFFFF, 20));
	      break;
	    case 'b':
	      {
		unsigned int imm = (((insn >> 20) & 31) << 10)
				   | (insn & 0x3FF);
		bfd_vma target = pc + (f64_sext (imm, 15) << 2);
		info->insn_type = dis_condbranch;
		info->target = target;
		(*info->print_address_func) (target, info);
	      }
	      break;
	    case 'J':
	      {
		bfd_vma target = pc + (f64_sext (insn & 0xFFFFF, 20) << 2);
		info->insn_type = dis_branch;
		info->target = target;
		(*info->print_address_func) (target, info);
	      }
	      break;
	    case 'o':
	      (*func) (stream, "%d(%s)", f64_sext (insn & 0x7FFF, 15),
		       f64_gpr_names[(insn >> 15) & 31]);
	      break;
	    case 'q':
	      (*func) (stream, "%d(%s)",
		       f64_sext ((insn >> 3) & 0xFFF, 12) << 4,
		       f64_gpr_names[(insn >> 15) & 31]);
	      break;
	    case 'a':
	      (*func) (stream, "(%s)", f64_gpr_names[(insn >> 15) & 31]);
	      break;
	    case 'c':
	      {
		unsigned int csr = insn & 0x7FFF;
		unsigned int j;
		const char *name = NULL;
		for (j = 0; j < ARRAY_SIZE (f64_csr_names); j++)
		  if (csr == (unsigned int) strtol (f64_csr_names[j][1],
						    NULL, 0))
		    name = f64_csr_names[j][0];
		if (name)
		  (*func) (stream, "%s", name);
		else if (csr >= 0x3B0 && csr <= 0x3B7)
		  (*func) (stream, "pmpaddr%u", csr - 0x3B0);
		else
		  (*func) (stream, "0x%x", csr);
	      }
	      break;
	    case '5':
	      if ((insn >> 25) == 0x3D)
		{
		  if (!strncmp (op->name, "vsplat", 6))
		    (*func) (stream, "%d",
			     f64_sext ((insn >> 10) & 31, 5));
		  else
		    (*func) (stream, "%u", (insn >> 10) & 31);
		}
	      else
		(*func) (stream, "%u", (insn >> 15) & 31);
	      break;
	    case 'e':
	      (*func) (stream, "%u", (insn >> 10) & 31);
	      break;
	    case 'r':
	      {
		static const char *const rm_names[8] =
		  { "rne", "rtz", "rdn", "rup", "rmm", "?", "?", "dyn" };
		unsigned int rm = ((insn >> 25) == 0x36)
				  ? ((insn >> 7) & 7) : ((insn >> 4) & 7);
		if (rm != 7)
		  (*func) (stream, "%s", rm_names[rm]);
		else
		  first = true;	/* suppress separator next time */
	      }
	      break;
	    case 'k':
	      if ((insn & 7) != 0)
		(*func) (stream, "k%u", insn & 7);
	      else
		first = true;
	      break;
	    default:
	      (*func) (stream, "?");
	      break;
	    }
	}
      return 4;
    }
  (*func) (stream, ".word\t0x%08x", insn);
  return 4;
}
