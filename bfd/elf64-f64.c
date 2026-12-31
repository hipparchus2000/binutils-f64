/* F64 specific support for 64-bit ELF.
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
#include "elf-bfd.h"
#include "elf/f64.h"
#include "libiberty.h"

#define BASEADDR(SEC) ((SEC)->output_section->vma + (SEC)->output_offset)

/* Relocation howto table, indexed by ELF relocation type.  The
   special_function is NULL: f64_elf_relocate_section performs all
   relocation arithmetic itself (fields are not contiguous for
   BRANCH15, and HI20/LO15 need pair arithmetic).  */
#define F64_HOWTO(type, bits, pcrel, name)			\
  HOWTO (type, 0, 2, bits, pcrel, 0, complain_overflow_dont,	\
	 NULL, name, false, 0, 0, pcrel)

static reloc_howto_type f64_elf_howto_table[] =
{
  F64_HOWTO (R_F64_NONE, 0, false, "R_F64_NONE"),
  F64_HOWTO (R_F64_64, 64, false, "R_F64_64"),
  F64_HOWTO (R_F64_32, 32, false, "R_F64_32"),
  F64_HOWTO (R_F64_16, 16, false, "R_F64_16"),
  F64_HOWTO (R_F64_8, 8, false, "R_F64_8"),
  F64_HOWTO (R_F64_PC64, 64, true, "R_F64_PC64"),
  F64_HOWTO (R_F64_PC32, 32, true, "R_F64_PC32"),
  F64_HOWTO (R_F64_HI20, 20, false, "R_F64_HI20"),
  F64_HOWTO (R_F64_LO15_I, 15, false, "R_F64_LO15_I"),
  F64_HOWTO (R_F64_LO15_S, 15, false, "R_F64_LO15_S"),
  F64_HOWTO (R_F64_BRANCH15, 15, true, "R_F64_BRANCH15"),
  F64_HOWTO (R_F64_JAL20, 20, true, "R_F64_JAL20"),
  F64_HOWTO (R_F64_CALL, 0, true, "R_F64_CALL"),
  F64_HOWTO (R_F64_GOT_HI20, 20, true, "R_F64_GOT_HI20"),
  F64_HOWTO (R_F64_GOT_LO15_I, 15, true, "R_F64_GOT_LO15_I"),
  F64_HOWTO (R_F64_TLS_GOT_HI20, 20, true, "R_F64_TLS_GOT_HI20"),
  F64_HOWTO (R_F64_TLS_TPREL_HI20, 20, false, "R_F64_TLS_TPREL_HI20"),
  F64_HOWTO (R_F64_TLS_TPREL_LO15_I, 15, false, "R_F64_TLS_TPREL_LO15_I"),
  F64_HOWTO (R_F64_TLS_TPREL_LO15_S, 15, false, "R_F64_TLS_TPREL_LO15_S"),
  F64_HOWTO (R_F64_RELAX, 0, false, "R_F64_RELAX"),
  F64_HOWTO (R_F64_ALIGN, 0, false, "R_F64_ALIGN"),
  F64_HOWTO (R_F64_PCREL_HI20, 20, true, "R_F64_PCREL_HI20"),
  F64_HOWTO (R_F64_PCREL_LO15_I, 15, true, "R_F64_PCREL_LO15_I")
};

static reloc_howto_type *
f64_reloc_type_lookup (bfd *abfd ATTRIBUTE_UNUSED,
		       bfd_reloc_code_real_type code)
{
  switch (code)
    {
    case BFD_RELOC_NONE: return &f64_elf_howto_table[R_F64_NONE];
    case BFD_RELOC_64: return &f64_elf_howto_table[R_F64_64];
    case BFD_RELOC_32: return &f64_elf_howto_table[R_F64_32];
    case BFD_RELOC_16: return &f64_elf_howto_table[R_F64_16];
    case BFD_RELOC_8: return &f64_elf_howto_table[R_F64_8];
    case BFD_RELOC_64_PCREL: return &f64_elf_howto_table[R_F64_PC64];
    case BFD_RELOC_32_PCREL: return &f64_elf_howto_table[R_F64_PC32];
    case BFD_RELOC_F64_HI20: return &f64_elf_howto_table[R_F64_HI20];
    case BFD_RELOC_F64_LO15_I: return &f64_elf_howto_table[R_F64_LO15_I];
    case BFD_RELOC_F64_LO15_S: return &f64_elf_howto_table[R_F64_LO15_S];
    case BFD_RELOC_F64_BRANCH15: return &f64_elf_howto_table[R_F64_BRANCH15];
    case BFD_RELOC_F64_JAL20: return &f64_elf_howto_table[R_F64_JAL20];
    case BFD_RELOC_F64_PCREL_HI20:
      return &f64_elf_howto_table[R_F64_PCREL_HI20];
    case BFD_RELOC_F64_PCREL_LO15_I:
      return &f64_elf_howto_table[R_F64_PCREL_LO15_I];
    case BFD_RELOC_F64_GOT_HI20:
      return &f64_elf_howto_table[R_F64_GOT_HI20];
    case BFD_RELOC_F64_GOT_LO15_I:
      return &f64_elf_howto_table[R_F64_GOT_LO15_I];
    case BFD_RELOC_F64_TLS_GOT_HI20:
      return &f64_elf_howto_table[R_F64_TLS_GOT_HI20];
    case BFD_RELOC_F64_TLS_TPREL_HI20:
      return &f64_elf_howto_table[R_F64_TLS_TPREL_HI20];
    case BFD_RELOC_F64_TLS_TPREL_LO15_I:
      return &f64_elf_howto_table[R_F64_TLS_TPREL_LO15_I];
    case BFD_RELOC_F64_TLS_TPREL_LO15_S:
      return &f64_elf_howto_table[R_F64_TLS_TPREL_LO15_S];
    default: return NULL;
    }
}

static reloc_howto_type *
f64_reloc_name_lookup (bfd *abfd ATTRIBUTE_UNUSED, const char *r_name)
{
  unsigned int i;
  for (i = 0; i < ARRAY_SIZE (f64_elf_howto_table); i++)
    if (f64_elf_howto_table[i].name != NULL
	&& strcasecmp (f64_elf_howto_table[i].name, r_name) == 0)
      return &f64_elf_howto_table[i];
  return NULL;
}

static bool
f64_info_to_howto (bfd *abfd, arelent *bfd_reloc,
		   Elf_Internal_Rela *elf_reloc)
{
  unsigned int r_type = ELF64_R_TYPE (elf_reloc->r_info);
  if (r_type >= ARRAY_SIZE (f64_elf_howto_table))
    {
      _bfd_error_handler (_("%pB: unsupported relocation type %#x"),
			  abfd, r_type);
      bfd_set_error (bfd_error_bad_value);
      return false;
    }
  bfd_reloc->howto = &f64_elf_howto_table[r_type];
  return true;
}

/* Sign-extend the low BITS of VALUE.  */
static bfd_signed_vma
f64_sext (bfd_vma value, unsigned int bits)
{
  bfd_vma mask = (bfd_vma) 1 << (bits - 1);
  return (bfd_signed_vma) ((value & ((mask << 1) - 1)) ^ mask)
	 - (bfd_signed_vma) mask;
}

/* HI20/LO15 pair arithmetic: HI = (VALUE + 0x800) >> 12 as a signed
   20-bit field, LO = VALUE - (HI << 12) in [-2048, 2047].  Returns
   false if VALUE cannot be reconstructed (out of LUI+ADDI range).  */
static bool
f64_hi_lo (bfd_signed_vma value, bfd_signed_vma *hi, bfd_signed_vma *lo)
{
  *hi = (value + 0x800) >> 12;
  if (*hi < -524288 || *hi > 524287)
    return false;
  *lo = value - (*hi << 12);
  return *lo >= -16384 && *lo <= 16383;
}

/* Slice 6 GOT/TLS.  tp (r4) points at the base of the TLS block
   (.tdata start, or .tbss if no .tdata); TPREL offsets are from tp.
   GOT entries are linker-allocated in .got, 8 bytes each.  The low
   bits of the stored offset are flags (entries are 8-aligned):
   bit0 = TLS entry (contents are a TPREL offset, not an address),
   bit1 = contents already written.  Static links only: dynamic
   GOT/PLT relocations are not yet generated.  */
static bfd_vma
f64_tls_base (struct bfd_link_info *info)
{
  asection *s = bfd_get_section_by_name (info->output_bfd, ".tdata");
  if (s == NULL || s->size == 0)
    {
      asection *b = bfd_get_section_by_name (info->output_bfd, ".tbss");
      if (b != NULL && (s == NULL || b->vma < s->vma))
	s = b;
    }
  return s ? s->vma : 0;
}

static bool
f64_elf_check_relocs (bfd *abfd, struct bfd_link_info *info,
		      asection *sec, const Elf_Internal_Rela *relocs)
{
  Elf_Internal_Shdr *symtab_hdr = &elf_symtab_hdr (abfd);
  struct elf_link_hash_entry **sym_hashes = elf_sym_hashes (abfd);
  const Elf_Internal_Rela *rel;

  if (bfd_link_relocatable (info))
    return true;
  for (rel = relocs; rel < relocs + sec->reloc_count; rel++)
    {
      unsigned int r_type = ELF64_R_TYPE (rel->r_info);
      unsigned long r_symndx = ELF64_R_SYM (rel->r_info);
      bool tls;
      asection *got;
      bfd_vma *offp;

      if (r_type != R_F64_GOT_HI20 && r_type != R_F64_TLS_GOT_HI20)
	continue;
      tls = r_type == R_F64_TLS_GOT_HI20;
      if (elf_hash_table (info)->dynobj == NULL
	  && !_bfd_elf_link_dynobj (info))
	return false;
      if (!_bfd_elf_create_got_section (elf_hash_table (info)->dynobj,
					info))
	return false;
      got = elf_hash_table (info)->sgot;
      if (got == NULL)
	return false;
      if (r_symndx < symtab_hdr->sh_info)
	{
	  if (elf_local_got_offsets (abfd) == NULL)
	    {
	      bfd_size_type amt = symtab_hdr->sh_info * sizeof (bfd_vma);
	      elf_local_got_offsets (abfd) = bfd_zalloc (abfd, amt);
	      if (elf_local_got_offsets (abfd) == NULL)
		return false;
	      for (unsigned long i = 0; i < symtab_hdr->sh_info; i++)
		elf_local_got_offsets (abfd)[i] = (bfd_vma) -1;
	    }
	  offp = &elf_local_got_offsets (abfd)[r_symndx];
	}
      else
	{
	  struct elf_link_hash_entry *h
	    = sym_hashes[r_symndx - symtab_hdr->sh_info];
	  while (h->root.type == bfd_link_hash_indirect
		 || h->root.type == bfd_link_hash_warning)
	    h = (struct elf_link_hash_entry *) h->root.u.i.link;
	  h->ref_regular = 1;
	  offp = &h->got.offset;
	}
      if (*offp == (bfd_vma) -1)
	{
	  *offp = got->size | (tls ? 1 : 0);
	  got->size += 8;
	}
      else if (((*offp & 1) != 0) != tls)
	{
	  _bfd_error_handler (_("%pB: symbol used for both GOT and "
				"TLS GOT"), abfd);
	  bfd_set_error (bfd_error_bad_value);
	  return false;
	}
    }
  return true;
}

static int
f64_elf_relocate_section (struct bfd_link_info *info,
			  bfd *input_bfd,
			  asection *input_section,
			  bfd_byte *contents,
			  Elf_Internal_Rela *relocs,
			  Elf_Internal_Sym *local_syms,
			  asection **local_sections)
{
  Elf_Internal_Shdr *symtab_hdr = &elf_symtab_hdr (input_bfd);
  struct elf_link_hash_entry **sym_hashes = elf_sym_hashes (input_bfd);
  Elf_Internal_Rela *rel;
  Elf_Internal_Rela *relend = relocs + input_section->reloc_count;

  for (rel = relocs; rel < relend; rel++)
    {
      reloc_howto_type *howto;
      unsigned long r_symndx = ELF64_R_SYM (rel->r_info);
      unsigned int r_type = ELF64_R_TYPE (rel->r_info);
      const Elf_Internal_Sym *sym = NULL;
      asection *sec = NULL;
      struct elf_link_hash_entry *h = NULL;
      bfd_vma relocation;
      bfd_reloc_status_type r = bfd_reloc_ok;
      const char *name = NULL;
      bfd_byte *where = contents + rel->r_offset;
      bfd_vma place = BASEADDR (input_section) + rel->r_offset;
      bfd_signed_vma value, hi = 0, lo = 0;
      uint32_t insn;

      if (r_type >= ARRAY_SIZE (f64_elf_howto_table))
	{
	  _bfd_error_handler (_("%pB: unsupported relocation type %#x"),
			      input_bfd, r_type);
	  bfd_set_error (bfd_error_bad_value);
	  return false;
	}
      howto = &f64_elf_howto_table[r_type];

      if (r_symndx < symtab_hdr->sh_info)
	{
	  sym = local_syms + r_symndx;
	  sec = local_sections[r_symndx];
	  /* Handles SEC_MERGE constant pools: adjusts r_addend to
	     the merged offset (torture loop-8).  */
	  relocation = _bfd_elf_rela_local_sym (info->output_bfd,
						sym, &sec, rel);
	  name = bfd_elf_string_from_elf_section
	    (input_bfd, symtab_hdr->sh_link, sym->st_name);
	  name = name == NULL ? bfd_section_name (sec) : name;
	}
      else
	{
	  bool warned ATTRIBUTE_UNUSED;
	  bool unresolved_reloc ATTRIBUTE_UNUSED;
	  bool ignored ATTRIBUTE_UNUSED;
	  RELOC_FOR_GLOBAL_SYMBOL (info, input_bfd, input_section, rel,
				   r_symndx, symtab_hdr, sym_hashes,
				   h, sec, relocation,
				   unresolved_reloc, warned, ignored);
	  name = h->root.root.string;
	}

      if (sec != NULL && discarded_section (sec))
	RELOC_AGAINST_DISCARDED_SECTION (info, input_bfd, input_section,
					 rel, 1, relend, R_F64_NONE,
					 howto, 0, contents);

      if (bfd_link_relocatable (info))
	continue;

      value = (bfd_signed_vma) relocation + rel->r_addend;
      insn = bfd_get_32 (input_bfd, where);

      switch (r_type)
	{
	case R_F64_NONE:
	  break;
	case R_F64_64:
	  bfd_put_64 (input_bfd, (bfd_vma) value, where);
	  break;
	case R_F64_32:
	  if (value != f64_sext ((bfd_vma) value, 32)
	      && value != (bfd_signed_vma) (uint32_t) value)
	    r = bfd_reloc_overflow;
	  bfd_put_32 (input_bfd, (bfd_vma) value, where);
	  break;
	case R_F64_16:
	  bfd_put_16 (input_bfd, (bfd_vma) value, where);
	  break;
	case R_F64_8:
	  *where = (bfd_byte) value;
	  break;
	case R_F64_PC64:
	  bfd_put_64 (input_bfd, (bfd_vma) (value - (bfd_signed_vma) place),
		      where);
	  break;
	case R_F64_PC32:
	  value -= (bfd_signed_vma) place;
	  if (value != f64_sext ((bfd_vma) value, 32))
	    r = bfd_reloc_overflow;
	  bfd_put_32 (input_bfd, (bfd_vma) value, where);
	  break;
	case R_F64_HI20:
	  if (!f64_hi_lo (value, &hi, &lo))
	    r = bfd_reloc_overflow;
	  insn = (insn & ~0xFFFFF) | ((uint32_t) hi & 0xFFFFF);
	  bfd_put_32 (input_bfd, insn, where);
	  break;
	case R_F64_LO15_I:
	case R_F64_LO15_S:
	  if (!f64_hi_lo (value, &hi, &lo))
	    r = bfd_reloc_overflow;
	  insn = (insn & ~0x7FFF) | ((uint32_t) lo & 0x7FFF);
	  bfd_put_32 (input_bfd, insn, where);
	  break;
	case R_F64_PCREL_HI20:
	  value -= (bfd_signed_vma) place;
	  if (!f64_hi_lo (value, &hi, &lo))
	    r = bfd_reloc_overflow;
	  insn = (insn & ~0xFFFFF) | ((uint32_t) hi & 0xFFFFF);
	  bfd_put_32 (input_bfd, insn, where);
	  break;
	case R_F64_PCREL_LO15_I:
	  /* Pair convention: P is the AUIPC, 4 bytes before this insn.  */
	  value -= (bfd_signed_vma) (place - 4);
	  if (!f64_hi_lo (value, &hi, &lo))
	    r = bfd_reloc_overflow;
	  insn = (insn & ~0x7FFF) | ((uint32_t) lo & 0x7FFF);
	  bfd_put_32 (input_bfd, insn, where);
	  break;
	case R_F64_BRANCH15:
	  value -= (bfd_signed_vma) place;
	  if ((value & 3) != 0 || value < -65536 || value > 65532)
	    r = bfd_reloc_overflow;
	  value = (value >> 2) & 0x7FFF;
	  insn = (insn & ~0x1F003FF)
		 | (uint32_t) (((value >> 10) & 0x1F) << 20)
		 | (uint32_t) (value & 0x3FF);
	  bfd_put_32 (input_bfd, insn, where);
	  break;
	case R_F64_JAL20:
	  value -= (bfd_signed_vma) place;
	  if ((value & 3) != 0 || value < -2097152 || value > 2097148)
	    r = bfd_reloc_overflow;
	  insn = (insn & ~0xFFFFF) | ((uint32_t) (value >> 2) & 0xFFFFF);
	  bfd_put_32 (input_bfd, insn, where);
	  break;
	case R_F64_GOT_HI20:
	case R_F64_GOT_LO15_I:
	case R_F64_TLS_GOT_HI20:
	  {
	    asection *got = elf_hash_table (info)->sgot;
	    bfd_vma off = (bfd_vma) -1;
	    if (got == NULL)
	      { r = bfd_reloc_notsupported; break; }
	    if (r_symndx < symtab_hdr->sh_info)
	      {
		if (elf_local_got_offsets (input_bfd))
		  off = elf_local_got_offsets (input_bfd)[r_symndx];
	      }
	    else if (h != NULL)
	      off = h->got.offset;
	    if (off == (bfd_vma) -1)
	      { r = bfd_reloc_notsupported; break; }
	    if (got->contents == NULL)
	      got->contents = bfd_zmalloc (got->size); got->alloced = 1;
	    if (!(off & 2))
	      {
		bfd_vma entry = (off & 1)
		  ? (bfd_vma) (value - (bfd_signed_vma) f64_tls_base (info))
		  : (bfd_vma) value;
		bfd_put_64 (input_bfd, entry,
			    got->contents + (off & ~(bfd_vma) 7));
		if (r_symndx < symtab_hdr->sh_info)
		  elf_local_got_offsets (input_bfd)[r_symndx] |= 2;
		else
		  h->got.offset |= 2;
	      }
	    value = (bfd_signed_vma) (got->output_section->vma
				      + got->output_offset
				      + (off & ~(bfd_vma) 7))
	      - (bfd_signed_vma) (r_type == R_F64_GOT_LO15_I
				  ? place - 4 : place);
	    if (!f64_hi_lo (value, &hi, &lo))
	      r = bfd_reloc_overflow;
	    if (r_type == R_F64_GOT_LO15_I)
	      insn = (insn & ~0x7FFF) | ((uint32_t) lo & 0x7FFF);
	    else
	      insn = (insn & ~0xFFFFF) | ((uint32_t) hi & 0xFFFFF);
	    bfd_put_32 (input_bfd, insn, where);
	  }
	  break;
	case R_F64_TLS_TPREL_HI20:
	  value -= (bfd_signed_vma) f64_tls_base (info);
	  if (!f64_hi_lo (value, &hi, &lo))
	    r = bfd_reloc_overflow;
	  insn = (insn & ~0xFFFFF) | ((uint32_t) hi & 0xFFFFF);
	  bfd_put_32 (input_bfd, insn, where);
	  break;
	case R_F64_TLS_TPREL_LO15_I:
	case R_F64_TLS_TPREL_LO15_S:
	  value -= (bfd_signed_vma) f64_tls_base (info);
	  if (!f64_hi_lo (value, &hi, &lo))
	    r = bfd_reloc_overflow;
	  insn = (insn & ~0x7FFF) | ((uint32_t) lo & 0x7FFF);
	  bfd_put_32 (input_bfd, insn, where);
	  break;
	default:
	  /* CALL/RELAX/ALIGN are reserved numbers only.
	     Fail loudly, never silently.  */
	  r = bfd_reloc_notsupported;
	  break;
	}

      if (r != bfd_reloc_ok)
	{
	  const char *msg = NULL;
	  switch (r)
	    {
	    case bfd_reloc_overflow:
	      (*info->callbacks->reloc_overflow)
		(info, (h ? &h->root : NULL), name, howto->name,
		 (bfd_vma) 0, input_bfd, input_section, rel->r_offset);
	      break;
	    case bfd_reloc_undefined:
	      (*info->callbacks->undefined_symbol)
		(info, name, input_bfd, input_section, rel->r_offset, true);
	      break;
	    case bfd_reloc_notsupported:
	      msg = _("relocation not yet implemented for F64 "
		      "(GOT/TLS/CALL backend pending)");
	      break;
	    default:
	      msg = _("internal error: unknown error");
	      break;
	    }
	  if (msg)
	    (*info->callbacks->warning) (info, msg, name, input_bfd,
					 input_section, rel->r_offset);
	  if (r == bfd_reloc_notsupported)
	    return false;
	}
    }
  return true;
}

static bool
f64_elf_create_dynamic_sections (bfd *output_bfd,
				 struct bfd_link_info *info)
{
  if (bfd_link_pic (info))
    {
      _bfd_error_handler (_("F64 dynamic linking not yet supported: "
                             "GOT contents would be baked at link-time "
                             "addresses (dynamic stage 1 pending)"));
      bfd_set_error (bfd_error_invalid_operation);
      return false;
    }
  return _bfd_elf_create_dynamic_sections (output_bfd, info);
}

static bool
f64_elf_relocs_compatible (const bfd_target *input,
			   const bfd_target *output)
{ return input == output; }

static bool
elf64_f64_merge_private_bfd_data (bfd *ibfd, struct bfd_link_info *info)
{
  if (!_bfd_generic_verify_endian_match (ibfd, info))
    return false;
  return true;
}

#define TARGET_LITTLE_SYM f64_elf64_vec
#define TARGET_LITTLE_NAME "elf64-f64"
#define ELF_ARCH bfd_arch_f64
#define ELF_MACHINE_CODE EM_F64_PROVISIONAL
#define ELF_MAXPAGESIZE 0x1000
#define elf_info_to_howto_rel f64_info_to_howto
#define elf_info_to_howto f64_info_to_howto
#define elf_backend_may_use_rel_p 0
#define elf_backend_may_use_rela_p 1
#define elf_backend_default_use_rela_p 1
#define elf_backend_relocate_section f64_elf_relocate_section
#define elf_backend_check_relocs f64_elf_check_relocs
#define elf_backend_relocs_compatible f64_elf_relocs_compatible
#define elf_backend_create_dynamic_sections f64_elf_create_dynamic_sections
#define elf_backend_want_got_plt 0
#define elf_backend_can_gc_sections 1
#define bfd_elf64_bfd_reloc_type_lookup f64_reloc_type_lookup
#define bfd_elf64_bfd_reloc_name_lookup f64_reloc_name_lookup
#define bfd_elf64_bfd_merge_private_bfd_data \
  elf64_f64_merge_private_bfd_data

#include "elf64-target.h"
