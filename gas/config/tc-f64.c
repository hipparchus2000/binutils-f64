/* tc-f64.c -- Assemble for F64.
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

#include "as.h"
#include "safe-ctype.h"
#include "opcode/f64.h"
#include "elf/f64.h"

const char comment_chars[] = "#";
const char line_comment_chars[] = "#";
const char line_separator_chars[] = ";";
const char md_shortopts[] = "";
enum f64_options { OPTION_MABI = OPTION_MD_BASE, OPTION_MARCH };
const struct option md_longopts[] =
{
  { "mabi", required_argument, NULL, OPTION_MABI },
  { "march", required_argument, NULL, OPTION_MARCH },
  { NULL, no_argument, NULL, 0 }
};
const size_t md_longopts_size = sizeof (md_longopts);
int
md_parse_option (int c, const char *arg)
{
  switch (c)
    {
    case OPTION_MABI:
      if (strcmp (arg, "lp64") != 0 && strcmp (arg, "lp64d-f64") != 0)
	return 0;
      break;
    case OPTION_MARCH:
      if (strcmp (arg, "f64") != 0)
	return 0;
      break;
    default:
      return 0;
    }
  return 1;
}
static void f64_s_section (int);
const pseudo_typeS md_pseudo_table[] =
{
  { "rodata", f64_s_section, 0 },
  { "sdata", f64_s_section, 1 },
  { "sbss", f64_s_section, 2 },
  { NULL, 0, 0 }
};

static void
f64_s_section (int which)
{
  static const char *const names[3] = { ".rodata", ".sdata", ".sbss" };
  subseg_new (names[which], 0);
  demand_empty_rest_of_line ();
}
const char EXP_CHARS[] = "eE";
const char FLT_CHARS[] = "dDfF";

static const char *const f64_gpr_names[32] =
{
  "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2",
  "s0", "s1", "a0", "a1", "a2", "a3", "a4", "a5",
  "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7",
  "s8", "s9", "s10", "s11", "t3", "t4", "t5", "t6"
};

static htab_t f64_opcode_hash;

void
md_begin (void)
{
  unsigned int i;
  f64_opcode_hash = str_htab_create ();
  for (i = 0; i < f64_num_opcodes; i++)
    str_hash_insert (f64_opcode_hash, f64_opcodes[i].name,
		     (void *) &f64_opcodes[i], 0);
}

void
md_show_usage (FILE *stream ATTRIBUTE_UNUSED)
{
}

symbolS *
md_undefined_symbol (char *name ATTRIBUTE_UNUSED)
{
  return NULL;
}

valueT
md_section_align (asection *section ATTRIBUTE_UNUSED, valueT size)
{
  return size;
}

long
md_pcrel_from_section (fixS *fixp, segT sec)
{
  if (fixp->fx_addsy != NULL
      && S_GET_SEGMENT (fixp->fx_addsy) == sec)
    return fixp->fx_frag->fr_address + fixp->fx_where;
  return 0;
}

/* ---- operand parsing helpers ---- */

static char *
skip_space (char *s)
{
  while (*s == ' ' || *s == '\t')
    s++;
  return s;
}

/* Parse a register of the given class at *P (updated past it).
   Class: 'g' GPR, 'v' vector, 'k' mask.  Returns -1 on failure.  */
static int
parse_reg (char **p, char class)
{
  char *s = skip_space (*p);
  char name[16];
  unsigned int n = 0;
  int i;
  while ((ISALNUM (*s) || *s == '_') && n < sizeof (name) - 1)
    name[n++] = *s++;
  name[n] = 0;
  if (n == 0)
    return -1;
  if (class == 'g')
    {
      if (!strcmp (name, "fp"))
	{ *p = s; return 8; }
      for (i = 0; i < 32; i++)
	if (!strcmp (name, f64_gpr_names[i]))
	  { *p = s; return i; }
      if (name[0] == 'r' && name[1])
	{
	  char *end;
	  long v = strtol (name + 1, &end, 10);
	  if (*end == 0 && v >= 0 && v < 32)
	    { *p = s; return (int) v; }
	}
      return -1;
    }
  if (name[0] == class && name[1])
    {
      char *end;
      long v = strtol (name + 1, &end, 10);
      long max = class == 'v' ? 31 : 7;
      if (*end == 0 && v >= 0 && v <= max)
	{ *p = s; return (int) v; }
    }
  return -1;
}

static int
parse_csr (char **p)
{
  static const struct { const char *name; int num; } csrs[] =
    {
      { "fcsr", 0x003 }, { "sstatus", 0x100 }, { "sie", 0x104 },
      { "stvec", 0x105 }, { "sscratch", 0x140 }, { "sepc", 0x141 },
      { "scause", 0x142 }, { "stval", 0x143 }, { "sip", 0x144 },
      { "stimecmp", 0x14d }, { "ptbr", 0x180 }, { "pmpcfg0", 0x3a0 },
      { "cycle", 0xc00 }, { "time", 0xc01 }, { "instret", 0xc02 },
      { "hartid", 0xf14 }, { "sarch", 0xf15 }
    };
  char *s = skip_space (*p);
  char name[16];
  unsigned int n = 0, i;
  while ((ISALNUM (*s) || *s == '_') && n < sizeof (name) - 1)
    name[n++] = *s++;
  name[n] = 0;
  for (i = 0; i < ARRAY_SIZE (csrs); i++)
    if (!strcmp (name, csrs[i].name))
      { *p = s; return csrs[i].num; }
  if (!strncmp (name, "pmpaddr", 7) && name[7] >= '0' && name[7] <= '7'
      && name[8] == 0)
    { *p = s; return 0x3b0 + name[7] - '0'; }
  /* Numeric CSR.  */
  {
    char *end;
    long v = strtol (skip_space (*p), &end, 0);
    if (end != skip_space (*p) && v >= 0 && v <= 0x7FFF)
      { *p = end; return (int) v; }
  }
  return -1;
}

static void
emit_insn (uint32_t insn)
{
  char *frag = frag_more (4);
  md_number_to_chars (frag, insn, 4);
}

/* Assemble one table instruction.  ARGS points past the mnemonic.  */
static void
assemble_table (const struct f64_opcode *op, char *args)
{
  uint32_t insn = op->match;
  /* FP rounding mode defaults to dynamic (7); explicit ,rm
     operand overrides below.  */
  if ((op->match >> 25) == 0x34)
    insn |= 7u << 4;
  else if ((op->match >> 25) == 0x36)
    insn |= 7u << 7;
  const char *a;
  char *p = args;
  bool first = true;
  /* Relocation to attach to this instruction, if any.  */
  expressionS reloc_exp;
  bfd_reloc_code_real_type reloc = BFD_RELOC_NONE;
  bool have_reloc = false;

  for (a = op->args; *a; a++)
    {
      if (*a == ',')
	continue;
      p = skip_space (p);
      if (!first)
	{
	  if (*p != ',')
	    {
	      /* Optional trailing operands (r, k) may be omitted.  */
	      if (*a == 'r' || *a == 'k')
		continue;
	      as_bad (_("expected comma before operand in `%s'"), op->name);
	      return;
	    }
	  p++;
	}
      first = false;
      switch (*a)
	{
	case 'd': case 'T': case 'v': case 'X': case 'K':
	  {
	    char class = (*a == 'v' || *a == 'X') ? 'v'
			 : (*a == 'K' ? 'k' : 'g');
	    int r = parse_reg (&p, class);
	    if (r < 0) { as_bad (_("bad register in `%s'"), op->name); return; }
	    insn |= (uint32_t) r << 20;
	  }
	  break;
	case 's': case 'w': case 'm':
	  {
	    char class = *a == 'w' ? 'v' : (*a == 'm' ? 'k' : 'g');
	    int r = parse_reg (&p, class);
	    if (r < 0) { as_bad (_("bad register in `%s'"), op->name); return; }
	    insn |= (uint32_t) r << 15;
	  }
	  break;
	case 't': case 'x':
	  {
	    char class = *a == 'x' ? 'v' : 'g';
	    int r = parse_reg (&p, class);
	    if (r < 0) { as_bad (_("bad register in `%s'"), op->name); return; }
	    insn |= (uint32_t) r << 10;
	  }
	  break;
	case 'y': case 'u':
	  {
	    /* rs3 is bits [9:5] in R3/FP_R3 formats.  */
	    char class = *a == 'y' ? 'v' : 'g';
	    int r = parse_reg (&p, class);
	    if (r < 0) { as_bad (_("bad register in `%s'"), op->name); return; }
	    insn |= (uint32_t) r << 5;
	  }
	  break;
	case 'n':
	  {
	    int r = parse_reg (&p, 'k');
	    if (r < 0) { as_bad (_("bad mask register")); return; }
	    insn |= (uint32_t) r << 10;
	  }
	  break;
	case 'i': case 'j': case 'h': case '5': case 'e':
	  {
	    expressionS exp;
	    char *save = input_line_pointer;
	    input_line_pointer = p;
	    expression (&exp);
	    p = input_line_pointer;
	    input_line_pointer = save;
	    if (exp.X_op != O_constant)
	      {
		/* %hi(sym) / %lo(sym) style is handled by pseudos;
		   a bare symbol here is an error for immediates.  */
		as_bad (_("immediate must be a constant in `%s'"), op->name);
		return;
	      }
	    if (*a == 'i')
	      {
		if (exp.X_add_number < -16384 || exp.X_add_number > 16383)
		  { as_bad (_("imm15 out of range")); return; }
		insn |= (uint32_t) exp.X_add_number & 0x7FFF;
	      }
	    else if (*a == 'j')
	      {
		if (exp.X_add_number < -524288 || exp.X_add_number > 524287)
		  { as_bad (_("imm20 out of range")); return; }
		insn |= (uint32_t) exp.X_add_number & 0xFFFFF;
	      }
	    else if (*a == 'h')
	      {
		if (exp.X_add_number < 0 || exp.X_add_number > 63)
		  { as_bad (_("shift amount out of range")); return; }
		insn |= (uint32_t) exp.X_add_number;
	      }
	    else if (*a == '5')
	      {
		/* imm5 in rs1 field for CSR-immediate; in vs2 field
		   (bits 14:10) for V_I.  Distinguish by opcode.  */
		if (exp.X_add_number < -16 || exp.X_add_number > 31)
		  { as_bad (_("imm5 out of range")); return; }
		if ((op->match >> 25) == 0x3D)
		  insn |= ((uint32_t) exp.X_add_number & 31) << 10;
		else
		  insn |= ((uint32_t) exp.X_add_number & 31) << 15;
	      }
	    else /* 'e' */
	      {
		if (exp.X_add_number < 0 || exp.X_add_number > 31)
		  { as_bad (_("element index out of range")); return; }
		insn |= (uint32_t) exp.X_add_number << 10;
	      }
	  }
	  break;
	case 'b': case 'J':
	  {
	    expressionS exp;
	    char *save = input_line_pointer;
	    input_line_pointer = p;
	    expression (&exp);
	    p = input_line_pointer;
	    input_line_pointer = save;
	    reloc_exp = exp;
	    reloc = *a == 'b' ? BFD_RELOC_F64_BRANCH15
			      : BFD_RELOC_F64_JAL20;
	    have_reloc = true;
	  }
	  break;
	case 'o': case 'q':
	  {
	    /* offset(rs1); offset may be a constant or %lo(sym).  */
	    expressionS exp;
	    char *save = input_line_pointer;
	    p = skip_space (p);
	    if (*p == '(')
	      {
		exp.X_op = O_constant;
		exp.X_add_number = 0;
		exp.X_add_symbol = NULL;
		exp.X_op_symbol = NULL;
	      }
	    else
	      {
		input_line_pointer = p;
		expression (&exp);
		p = input_line_pointer;
		input_line_pointer = save;
	      }
	    p = skip_space (p);
	    if (*p != '(')
	      { as_bad (_("expected (register) in `%s'"), op->name); return; }
	    p++;
	    {
	      int r = parse_reg (&p, 'g');
	      if (r < 0) { as_bad (_("bad base register")); return; }
	      insn |= (uint32_t) r << 15;
	    }
	    p = skip_space (p);
	    if (*p != ')')
	      { as_bad (_("expected ) in `%s'"), op->name); return; }
	    p++;
	    if (exp.X_op == O_constant)
	      {
		if (*a == 'o')
		  {
		    if (exp.X_add_number < -16384
			|| exp.X_add_number > 16383)
		      { as_bad (_("load/store offset out of range")); return; }
		    insn |= (uint32_t) exp.X_add_number & 0x7FFF;
		  }
		else
		  {
		    if ((exp.X_add_number & 15) != 0
			|| exp.X_add_number < -32768
			|| exp.X_add_number > 32752)
		      { as_bad (_("vector offset must be 16-aligned, "
				  "-32768..32752")); return; }
		    insn |= ((uint32_t) (exp.X_add_number >> 4) & 0xFFF) << 3;
		  }
	      }
	    else
	      {
		if (*a == 'q')
		  { as_bad (_("relocation not supported for vector offset"));
		    return; }
		reloc_exp = exp;
		reloc = BFD_RELOC_F64_LO15_S;
		/* Load vs store: opcode 0x18-0x1E/0x30/0x31 loads use
		   LO15_I field semantics (same bits); stores LO15_S.  */
		{
		  unsigned int opc = op->match >> 25;
		  if ((opc >= 0x18 && opc <= 0x1F) || opc == 0x30
		      || opc == 0x31)
		    reloc = BFD_RELOC_F64_LO15_I;
		}
		have_reloc = true;
	      }
	  }
	  break;
	case 'a':
	  {
	    int r;
	    p = skip_space (p);
	    if (*p != '(')
	      { as_bad (_("expected (register) in `%s'"), op->name); return; }
	    p++;
	    r = parse_reg (&p, 'g');
	    if (r < 0) { as_bad (_("bad base register")); return; }
	    insn |= (uint32_t) r << 15;
	    p = skip_space (p);
	    if (*p != ')')
	      { as_bad (_("expected ) in `%s'"), op->name); return; }
	    p++;
	  }
	  break;
	case 'c':
	  {
	    int csr = parse_csr (&p);
	    if (csr < 0) { as_bad (_("bad CSR in `%s'"), op->name); return; }
	    insn |= (uint32_t) csr & 0x7FFF;
	  }
	  break;
	case 'r':
	  {
	    static const char *const rm_names[8] =
	      { "rne", "rtz", "rdn", "rup", "rmm", NULL, NULL, "dyn" };
	    char name[8];
	    unsigned int n = 0;
	    int rm = 7, i;
	    p = skip_space (p);
	    while (ISALPHA (*p) && n < sizeof (name) - 1)
	      name[n++] = *p++;
	    name[n] = 0;
	    for (i = 0; i < 8; i++)
	      if (rm_names[i] && !strcmp (name, rm_names[i]))
		rm = i;
	    if (n && rm == 7 && strcmp (name, "dyn"))
	      { as_bad (_("bad rounding mode `%s'"), name); return; }
	    if ((op->match >> 25) == 0x36)
	      insn = (insn & ~(7u << 7)) | ((uint32_t) rm << 7);
	    else
	      insn = (insn & ~(7u << 4)) | ((uint32_t) rm << 4);
	  }
	  break;
	case 'k':
	  {
	    int r = parse_reg (&p, 'k');
	    if (r < 0) { as_bad (_("bad mask register")); return; }
	    insn |= (uint32_t) r;
	  }
	  break;
	default:
	  as_bad (_("internal: bad operand code %c"), *a);
	  return;
	}
    }
  p = skip_space (p);
  if (*p && *p != '#')
    {
      as_bad (_("junk at end of line: `%s'"), p);
      return;
    }
  if (insn == 0)
    as_warn (_("encoding is the all-zero illegal word; "
	       "use nop (addi zero, zero, 0) instead"));
  if (have_reloc)
    {
      char *frag = frag_more (4);
      fix_new_exp (frag_now, frag - frag_now->fr_literal, 4,
		   &reloc_exp,
		   reloc == BFD_RELOC_F64_BRANCH15
		   || reloc == BFD_RELOC_F64_JAL20,
		   reloc);
      md_number_to_chars (frag, insn, 4);
    }
  else
    emit_insn (insn);
}

/* ---- pseudo-instructions ---- */

static const struct f64_opcode *
lookup (const char *name)
{
  return (const struct f64_opcode *)
    str_hash_find (f64_opcode_hash, name);
}

static void
assemble_pseudo (const char *name, char *args)
{
  char *p = args;
  if (!strcmp (name, "nop"))
    { emit_insn (0x02000000); return; }
  if (!strcmp (name, "ret"))
    { assemble_table (lookup ("jalr"), (char *) "zero, 0(ra)"); return; }
  if (!strcmp (name, "mv") || !strcmp (name, "not")
      || !strcmp (name, "neg") || !strcmp (name, "seqz"))
    {
      int rd = parse_reg (&p, 'g');
      int rs;
      p = skip_space (p);
      if (rd < 0 || *p != ',') { as_bad (_("bad `%s' operands"), name); return; }
      p++;
      rs = parse_reg (&p, 'g');
      if (rs < 0) { as_bad (_("bad `%s' operands"), name); return; }
      if (!strcmp (name, "mv"))
	emit_insn ((0x01u << 25) | (rd << 20) | (rs << 15));
      else if (!strcmp (name, "not"))
	emit_insn ((0x04u << 25) | (rd << 20) | (rs << 15) | 0x7FFF);
      else if (!strcmp (name, "neg"))
	emit_insn ((0x00u << 25) | (rd << 20) | (rs << 10) | 1);
      else
	emit_insn ((0x06u << 25) | (rd << 20) | (rs << 15) | 1);
      return;
    }
  if (!strcmp (name, "j") || !strcmp (name, "jr")
      || !strcmp (name, "call") || !strcmp (name, "tail"))
    {
      expressionS exp;
      char *save = input_line_pointer;
      if (!strcmp (name, "jr"))
	{
	  int rs = parse_reg (&p, 'g');
	  if (rs < 0) { as_bad (_("bad jr operand")); return; }
	  emit_insn ((0x2Fu << 25) | (rs << 15));
	  return;
	}
      input_line_pointer = p;
      expression (&exp);
      input_line_pointer = save;
      if (!strcmp (name, "j"))
	{
	  char *frag = frag_more (4);
	  fix_new_exp (frag_now, frag - frag_now->fr_literal, 4, &exp,
		       true, BFD_RELOC_F64_JAL20);
	  md_number_to_chars (frag, 0x2Eu << 25, 4);
	}
      else
	{
	  /* call/tail: auipc ra/t6, %pcrel_hi(sym);
	     jalr ra/t6, %pcrel_lo(sym)(ra/t6)  */
	  int rd = !strcmp (name, "call") ? 1 : 31;
	  char *frag = frag_more (4);
	  fix_new_exp (frag_now, frag - frag_now->fr_literal, 4, &exp,
		       true, BFD_RELOC_F64_PCREL_HI20);
	  md_number_to_chars (frag, (0x0Bu << 25) | (rd << 20), 4);
	  frag = frag_more (4);
	  fix_new_exp (frag_now, frag - frag_now->fr_literal, 4, &exp,
		       true, BFD_RELOC_F64_PCREL_LO15_I);
	  md_number_to_chars (frag,
			      (0x2Fu << 25) | (rd << 20) | (rd << 15), 4);
	}
      return;
    }
  if (!strcmp (name, "la.pic") || !strcmp (name, "ld.got")
      || !strcmp (name, "la.tls.le") || !strcmp (name, "ld.tls.ie")
      || !strcmp (name, "la.tls.gd") || !strcmp (name, "la.tls.ld"))
    {
      /* Slice 6 PIC/GOT/TLS pseudos (tp = r4, TLS block base):
	 la.pic    rd,sym  auipc+addi PC-relative address
	 ld.got    rd,sym  auipc+ld via linker GOT entry
	 la.tls.le rd,sym  lui+addi TPREL offset, add tp
	 ld.tls.ie rd,sym  auipc+ld GOT TPREL offset, add tp
	 la.tls.gd rd,sym  auipc+addi address of GOT pair
			   (DTPMOD,DTPREL) for __tls_get_addr
	 la.tls.ld rd,sym  same, local-dynamic module pair  */
      int rd = parse_reg (&p, 'g');
      expressionS exp;
      char *save = input_line_pointer;
      char *frag;
      bfd_reloc_code_real_type hi_reloc, lo_reloc;
      uint32_t hi_op, lo_op;
      bool pcrel = true;
      p = skip_space (p);
      if (rd < 0 || *p != ',')
	{ as_bad (_("bad %s operands"), name); return; }
      p++;
      input_line_pointer = p;
      expression (&exp);
      input_line_pointer = save;
      if (!strcmp (name, "la.pic"))
	{ hi_reloc = BFD_RELOC_F64_PCREL_HI20;
	  lo_reloc = BFD_RELOC_F64_PCREL_LO15_I;
	  hi_op = 0x0B; lo_op = 0x01; }
      else if (!strcmp (name, "ld.got"))
	{ hi_reloc = BFD_RELOC_F64_GOT_HI20;
	  lo_reloc = BFD_RELOC_F64_GOT_LO15_I;
	  hi_op = 0x0B; lo_op = 0x1B; } /* ld */
      else if (!strcmp (name, "ld.tls.ie"))
	{ hi_reloc = BFD_RELOC_F64_TLS_GOT_HI20;
	  lo_reloc = BFD_RELOC_F64_GOT_LO15_I;
	  hi_op = 0x0B; lo_op = 0x1B; }
      else if (!strcmp (name, "la.tls.gd"))
	{ hi_reloc = BFD_RELOC_F64_TLS_GD_HI20;
	  lo_reloc = BFD_RELOC_F64_GOT_LO15_I;
	  hi_op = 0x0B; lo_op = 0x01; } /* auipc+addi */
      else if (!strcmp (name, "la.tls.ld"))
	{ hi_reloc = BFD_RELOC_F64_TLS_LD_HI20;
	  lo_reloc = BFD_RELOC_F64_GOT_LO15_I;
	  hi_op = 0x0B; lo_op = 0x01; }
      else
	{ hi_reloc = BFD_RELOC_F64_TLS_TPREL_HI20;
	  lo_reloc = BFD_RELOC_F64_TLS_TPREL_LO15_I;
	  hi_op = 0x0A; lo_op = 0x01; pcrel = false; } /* lui+addi */
      frag = frag_more (4);
      fix_new_exp (frag_now, frag - frag_now->fr_literal, 4, &exp,
		   pcrel, hi_reloc);
      md_number_to_chars (frag, (hi_op << 25) | (rd << 20), 4);
      frag = frag_more (4);
      fix_new_exp (frag_now, frag - frag_now->fr_literal, 4, &exp,
		   pcrel, lo_reloc);
      md_number_to_chars (frag,
			  (lo_op << 25) | (rd << 20) | (rd << 15), 4);
      if (!strcmp (name, "la.tls.le") || !strcmp (name, "ld.tls.ie"))
	emit_insn ((0x00u << 25) | (rd << 20) | (rd << 15) | (4 << 10));
      return;
    }
  if (!strcmp (name, "la"))
    {
      int rd = parse_reg (&p, 'g');
      expressionS exp;
      char *save = input_line_pointer;
      char *frag;
      p = skip_space (p);
      if (rd < 0 || *p != ',') { as_bad (_("bad la operands")); return; }
      p++;
      input_line_pointer = p;
      expression (&exp);
      input_line_pointer = save;
      frag = frag_more (4);
      fix_new_exp (frag_now, frag - frag_now->fr_literal, 4, &exp,
		   false, BFD_RELOC_F64_HI20);
      md_number_to_chars (frag, (0x0Au << 25) | (rd << 20), 4);
      frag = frag_more (4);
      fix_new_exp (frag_now, frag - frag_now->fr_literal, 4, &exp,
		   false, BFD_RELOC_F64_LO15_I);
      md_number_to_chars (frag,
			  (0x01u << 25) | (rd << 20) | (rd << 15), 4);
      return;
    }
  if (!strcmp (name, "li"))
    {
      int rd = parse_reg (&p, 'g');
      expressionS exp;
      char *save = input_line_pointer;
      int64_t v;
      p = skip_space (p);
      if (rd < 0 || *p != ',') { as_bad (_("bad li operands")); return; }
      p++;
      input_line_pointer = p;
      expression (&exp);
      input_line_pointer = save;
      if (exp.X_op != O_constant)
	{ as_bad (_("li requires a constant")); return; }
      v = exp.X_add_number;
      if (v >= -16384 && v <= 16383)
	emit_insn ((0x01u << 25) | (rd << 20) | ((uint32_t) v & 0x7FFF));
      else if (v >= -524288 && v <= 524287)
	emit_insn ((0x0Cu << 25) | (rd << 20) | ((uint32_t) v & 0xFFFFF));
      else if (v >= INT32_MIN && v <= INT32_MAX)
	{
	  int64_t hi = (v + 0x800) >> 12;
	  int64_t lo = v - (hi << 12);
	  emit_insn ((0x0Au << 25) | (rd << 20)
		     | ((uint32_t) hi & 0xFFFFF));
	  emit_insn ((0x0Du << 25) | (rd << 20) | (rd << 15)
		     | ((uint32_t) lo & 0x7FFF));
	}
      else
	{
	  /* 14-bit chunks: li20 top, then slli 14 / addi chunk.  */
	  uint64_t uv = (uint64_t) v;
	  int chunks[5];
	  int i, top = 4;
	  for (i = 0; i < 5; i++)
	    chunks[i] = (int) ((uv >> (14 * i)) & 0x3FFF);
	  while (top > 0 && chunks[top] == 0
		 && (v >= 0 || chunks[top - 1] < 0x2000))
	    top--;
	  if (v < 0)
	    {
	      /* Sign-extend from the top chunk via li20 if it fits.  */
	      int64_t sv = (int64_t) (uv >> (14 * top));
	      if (sv >= -524288 && sv <= 524287)
		{
		  emit_insn ((0x0Cu << 25) | (rd << 20)
			     | ((uint32_t) sv & 0xFFFFF));
		  for (i = top - 1; i >= 0; i--)
		    {
		      emit_insn ((0x07u << 25) | (rd << 20)
				 | (rd << 15) | 14);
		      if (chunks[i])
			emit_insn ((0x01u << 25) | (rd << 20)
				   | (rd << 15) | chunks[i]);
		    }
		  return;
		}
	    }
	  emit_insn ((0x0Cu << 25) | (rd << 20) | chunks[top]);
	  for (i = top - 1; i >= 0; i--)
	    {
	      emit_insn ((0x07u << 25) | (rd << 20) | (rd << 15) | 14);
	      if (chunks[i])
		emit_insn ((0x01u << 25) | (rd << 20) | (rd << 15)
			   | chunks[i]);
	    }
	}
      return;
    }
  if (!strcmp (name, "beqz") || !strcmp (name, "bnez")
      || !strcmp (name, "blez") || !strcmp (name, "bgez")
      || !strcmp (name, "bltz") || !strcmp (name, "bgtz"))
    {
      int rs = parse_reg (&p, 'g');
      char buf[128];
      const char *real = !strcmp (name, "beqz") ? "beq"
			 : !strcmp (name, "bnez") ? "bne"
			 : !strcmp (name, "blez") ? "bge"
			 : !strcmp (name, "bgez") ? "bge"
			 : !strcmp (name, "bltz") ? "blt" : "blt";
      p = skip_space (p);
      if (rs < 0 || *p != ',') { as_bad (_("bad branch operands")); return; }
      p++;
      if (!strcmp (name, "blez") || !strcmp (name, "bgtz"))
	snprintf (buf, sizeof buf, "zero, %s, %s",
		  f64_gpr_names[rs], p);
      else
	snprintf (buf, sizeof buf, "%s, zero, %s",
		  f64_gpr_names[rs], p);
      assemble_table (lookup (real), buf);
      return;
    }
  if (!strcmp (name, "csrr"))
    {
      int rd = parse_reg (&p, 'g');
      int csr;
      p = skip_space (p);
      if (rd < 0 || *p != ',') { as_bad (_("bad csrr operands")); return; }
      p++;
      csr = parse_csr (&p);
      if (csr < 0) { as_bad (_("bad CSR")); return; }
      emit_insn ((0x42u << 25) | (rd << 20) | (uint32_t) csr);
      return;
    }
  if (!strcmp (name, "csrw"))
    {
      int csr = parse_csr (&p);
      int rs;
      p = skip_space (p);
      if (csr < 0 || *p != ',') { as_bad (_("bad csrw operands")); return; }
      p++;
      rs = parse_reg (&p, 'g');
      if (rs < 0) { as_bad (_("bad csrw operands")); return; }
      emit_insn ((0x41u << 25) | (rs << 15) | (uint32_t) csr);
      return;
    }
  as_bad (_("unknown instruction `%s'"), name);
}

void
md_assemble (char *str)
{
  char *p = skip_space (str);
  char name[32];
  unsigned int n = 0;
  const struct f64_opcode *op;
  while ((*p && !ISSPACE (*p)) && n < sizeof (name) - 1)
    name[n++] = TOLOWER (*p++);
  name[n] = 0;
  op = lookup (name);
  if (op)
    assemble_table (op, p);
  else
    assemble_pseudo (name, p);
}

void
md_apply_fix (fixS *fixp, valueT *valp, segT seg ATTRIBUTE_UNUSED)
{
  char *where = fixp->fx_frag->fr_literal + fixp->fx_where;
  valueT value = *valp;
  uint32_t insn = bfd_getl32 ((bfd_byte *) where);

  if (fixp->fx_r_type == BFD_RELOC_F64_TLS_GOT_HI20
      || fixp->fx_r_type == BFD_RELOC_F64_TLS_TPREL_HI20
      || fixp->fx_r_type == BFD_RELOC_F64_TLS_TPREL_LO15_I
      || fixp->fx_r_type == BFD_RELOC_F64_TLS_TPREL_LO15_S
      || fixp->fx_r_type == BFD_RELOC_F64_TLS_GD_HI20
      || fixp->fx_r_type == BFD_RELOC_F64_TLS_LD_HI20)
    {
      /* Mark the symbol STT_TLS, so an undefined TLS reference
	 matches a TLS definition in a shared library (otherwise
	 ld reports a TLS/non-TLS mismatch).  */
      if (fixp->fx_addsy != NULL)
	S_SET_THREAD_LOCAL (fixp->fx_addsy);
      fixp->fx_done = 0; /* linker GOT/TLS arithmetic */
    }
  else if (fixp->fx_r_type == BFD_RELOC_F64_GOT_HI20
      || fixp->fx_r_type == BFD_RELOC_F64_GOT_LO15_I)
    fixp->fx_done = 0; /* linker GOT arithmetic */
  else if (fixp->fx_addsy == NULL)
    fixp->fx_done = 1;
  else if (fixp->fx_r_type == BFD_RELOC_F64_BRANCH15
	   || fixp->fx_r_type == BFD_RELOC_F64_JAL20
	   || fixp->fx_r_type == BFD_RELOC_F64_PCREL_HI20
	   || fixp->fx_r_type == BFD_RELOC_F64_PCREL_LO15_I)
    {
      /* PC-relative: keep the reloc unless resolved in-section.
	 value already includes -place via md_pcrel_from_section
	 handling in write.c when fx_pcrel is set.  */
      if (S_GET_SEGMENT (fixp->fx_addsy) == seg
	  && !S_FORCE_RELOC (fixp->fx_addsy, 1))
	fixp->fx_done = 1;
    }

  if (!fixp->fx_done)
    {
      /* Leave addend in fx_offset for the linker.  For PC-relative
	 fixups VALUE already has S and -place folded in (see
	 md_pcrel_from_section); recover the original addend A from
	 VALUE = S + A - place, or the linker subtracts place twice
	 for defined global symbols.  */
      if (fixp->fx_pcrel)
	{
	  /* md_pcrel_from_section only subtracts place for symbols
	     defined in this section.  */
	  valueT place = (fixp->fx_addsy
			  && S_GET_SEGMENT (fixp->fx_addsy) == seg)
	    ? fixp->fx_frag->fr_address + fixp->fx_where : 0;
	  valueT symval = (fixp->fx_addsy
			   && S_GET_SEGMENT (fixp->fx_addsy) != undefined_section)
	    ? (valueT) S_GET_VALUE (fixp->fx_addsy) : 0;
	  fixp->fx_offset = value + place - symval;
	}
      else if (fixp->fx_addsy != NULL
	       && S_GET_SEGMENT (fixp->fx_addsy) != undefined_section)
	/* VALUE = S + A for a defined symbol; BFD adds S again via
	   the relocation value, so leave only the explicit addend.
	   Local section symbols have value 0, preserving A.  This
	   applies to HI20/LO15 (la) as well as GOT/TLS: la of a
	   defined global at section offset 32 previously computed
	   sym+32.  */
	fixp->fx_offset = value - S_GET_VALUE (fixp->fx_addsy);
      else
	fixp->fx_offset = value;
      return;
    }

  switch (fixp->fx_r_type)
    {
    case BFD_RELOC_F64_BRANCH15:
      {
	int64_t off = (int64_t) value;
	uint32_t imm;
	if ((off & 3) || off < -65536 || off > 65532)
	  as_bad_where (fixp->fx_file, fixp->fx_line,
			_("branch offset out of range"));
	imm = (uint32_t) (off >> 2) & 0x7FFF;
	insn = (insn & ~0x1F003FF) | (((imm >> 10) & 31) << 20)
	       | (imm & 0x3FF);
	md_number_to_chars (where, insn, 4);
      }
      break;
    case BFD_RELOC_F64_JAL20:
      {
	int64_t off = (int64_t) value;
	if ((off & 3) || off < -2097152 || off > 2097148)
	  as_bad_where (fixp->fx_file, fixp->fx_line,
			_("jal offset out of range"));
	insn = (insn & ~0xFFFFF) | ((uint32_t) (off >> 2) & 0xFFFFF);
	md_number_to_chars (where, insn, 4);
      }
      break;
    case BFD_RELOC_F64_HI20:
    case BFD_RELOC_F64_PCREL_HI20:
      insn = (insn & ~0xFFFFF)
	     | ((uint32_t) (((int64_t) value + 0x800) >> 12) & 0xFFFFF);
      md_number_to_chars (where, insn, 4);
      break;
    case BFD_RELOC_F64_LO15_I:
    case BFD_RELOC_F64_LO15_S:
    case BFD_RELOC_F64_PCREL_LO15_I:
      {
	/* For the PC-relative pair, VALUE here is S+A minus this
	   instruction's address; the pair value is relative to the
	   AUIPC 4 bytes earlier.  */
	int64_t v = (int64_t) value
	  + (fixp->fx_r_type == BFD_RELOC_F64_PCREL_LO15_I ? 4 : 0);
	int64_t lo = v - ((((v + 0x800) >> 12)) << 12);
	insn = (insn & ~0x7FFF) | ((uint32_t) lo & 0x7FFF);
	md_number_to_chars (where, insn, 4);
      }
      break;
    case BFD_RELOC_64:
      md_number_to_chars (where, value, 8);
      break;
    case BFD_RELOC_32:
    case BFD_RELOC_32_PCREL:
      md_number_to_chars (where, value, 4);
      break;
    case BFD_RELOC_16:
      md_number_to_chars (where, value, 2);
      break;
    case BFD_RELOC_8:
      md_number_to_chars (where, value, 1);
      break;
    default:
      break;
    }
}

arelent *
tc_gen_reloc (asection *section ATTRIBUTE_UNUSED, fixS *fixp)
{
  arelent *rel = XNEW (arelent);
  rel->sym_ptr_ptr = XNEW (asymbol *);
  *rel->sym_ptr_ptr = symbol_get_bfdsym (fixp->fx_addsy);
  rel->address = fixp->fx_frag->fr_address + fixp->fx_where;
  rel->addend = fixp->fx_offset;
  rel->howto = bfd_reloc_type_lookup (stdoutput, fixp->fx_r_type);
  if (rel->howto == NULL)
    {
      as_bad_where (fixp->fx_file, fixp->fx_line,
		    _("cannot represent relocation type %s"),
		    bfd_get_reloc_code_name (fixp->fx_r_type));
      return NULL;
    }
  return rel;
}

int
md_estimate_size_before_relax (fragS *fragp ATTRIBUTE_UNUSED,
			       asection *sec ATTRIBUTE_UNUSED)
{
  as_fatal (_("md_estimate_size_before_relax called"));
  return 0;
}

void
md_convert_frag (bfd *abfd ATTRIBUTE_UNUSED, segT sec ATTRIBUTE_UNUSED,
		 fragS *fragp ATTRIBUTE_UNUSED)
{
  as_fatal (_("md_convert_frag called"));
}

void
md_operand (expressionS *expressionP ATTRIBUTE_UNUSED)
{
}

const char *
md_atof (int type, char *litP, int *sizeP)
{
  return ieee_md_atof (type, litP, sizeP, false);
}
