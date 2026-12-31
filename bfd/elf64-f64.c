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
#include "objalloc.h"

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
  F64_HOWTO (R_F64_PCREL_LO15_I, 15, true, "R_F64_PCREL_LO15_I"),
  /* Dynamic relocations (stage 1, 31 Dec 2026).  Semantics:
     RELATIVE: *P = B + A.  GLOB_DAT/JUMP_SLOT: *P = S.
     COPY: copy S size bytes to P.  IRELATIVE: *P = ((void *(*)(void))
     (B + A))(), the ifunc resolver result; A is the resolver
     address (link-time, so B is the load bias).  TLS_DTPMOD64:
     *P = module id of S (S = 0 means this module).  TLS_DTPREL64:
     *P = S + A - TLS block base of its module (S = 0: *P = A).
     TLS_TPREL64: *P = S + A - tp (IE GOT entries).  TLS_GD/LD_HI20
     are input relocations for GD/LD TLS GOT pairs; CALL_PLT is
     reserved for explicit PLT calls, not yet generated.  */
  F64_HOWTO (R_F64_RELATIVE, 64, false, "R_F64_RELATIVE"),
  F64_HOWTO (R_F64_GLOB_DAT, 64, false, "R_F64_GLOB_DAT"),
  F64_HOWTO (R_F64_JUMP_SLOT, 64, false, "R_F64_JUMP_SLOT"),
  F64_HOWTO (R_F64_COPY, 64, false, "R_F64_COPY"),
  F64_HOWTO (R_F64_IRELATIVE, 64, false, "R_F64_IRELATIVE"),
  F64_HOWTO (R_F64_TLS_DTPMOD64, 64, false, "R_F64_TLS_DTPMOD64"),
  F64_HOWTO (R_F64_TLS_DTPREL64, 64, false, "R_F64_TLS_DTPREL64"),
  F64_HOWTO (R_F64_TLS_TPREL64, 64, false, "R_F64_TLS_TPREL64"),
  F64_HOWTO (R_F64_TLS_GD_HI20, 20, true, "R_F64_TLS_GD_HI20"),
  F64_HOWTO (R_F64_TLS_LD_HI20, 20, true, "R_F64_TLS_LD_HI20"),
  F64_HOWTO (R_F64_CALL_PLT, 0, true, "R_F64_CALL_PLT")
};

/* GOT-entry flag bits packed into got.offset / local GOT offsets.
   Offsets are 8-aligned so bits 0-2 are free (1=TLS, 2=done,
   4=dynreloc reserved); the GD-pair flag must NOT use bit 3, which
   is a real offset bit (second GOT entry) -- that collision made
   IE TLS entries at offset 8 emit DTPMOD/DTPREL pairs.  Use bit 63
   and mask it out wherever the bare offset is needed.  */
#define F64_GOT_GD_PAIR ((bfd_vma) 1 << 63)
#define F64_GOT_OFFSET_MASK (~(bfd_vma) 7 & ~F64_GOT_GD_PAIR)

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
    case BFD_RELOC_F64_TLS_GD_HI20:
      return &f64_elf_howto_table[R_F64_TLS_GD_HI20];
    case BFD_RELOC_F64_TLS_LD_HI20:
      return &f64_elf_howto_table[R_F64_TLS_LD_HI20];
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
   bit1 = contents already written, bit2 = a dynamic relocation
   was reserved in .rela.got for this entry (PIC/dynamic links).
   Dynamic stage 1 (31 Dec 2026): GOT entries in PIC output get
   RELATIVE (locally bound), GLOB_DAT (preemptible/undefined) or
   TLS_TPREL64 (IE TLS) dynamic relocations; R_F64_64 in allocated
   PIC sections gets RELATIVE/R_F64_64; calls to preemptible
   globals go via a 12-byte PLT stub (auipc t1 / ld t1 / jalr t1)
   loading a .got.plt entry filled by JUMP_SLOT (eager binding;
   lazy resolver protocol is ld.so stage 5).  GD/LD TLS: GOT pair
   (DTPMOD, DTPREL) for __tls_get_addr; the pair always carries
   the variable's own DTPREL offset, including for LD, so the
   call result is the variable address.  IFUNC (31 Dec 2026):
   defined STT_GNU_IFUNC symbols referenced by call, address or
   GOT get a PLT stub whose GOT.PLT slot is filled by
   R_F64_IRELATIVE (addend = resolver address) when the symbol
   binds locally, in shared/PIE output (.plt/.rela.plt) and in
   static output (.iplt/.rela.iplt, for __rela_iplt processing);
   GOT and R_F64_64 slots against a locally bound defined ifunc
   likewise get IRELATIVE.  Preemptible defined ifuncs keep
   JUMP_SLOT/GLOB_DAT/R_F64_64 against the dynamic symbol, whose
   STT_GNU_IFUNC type tells the dynamic linker to call the
   resolver.  Local ifuncs get fake hash entries in a backend
   local hash table, as in the RISC-V backend.  */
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


/* Reserve one dynamic relocation in .rela.got (which combreloc
   maps to .rela.dyn).  */
static bool
f64_reserve_dynreloc (struct bfd_link_info *info)
{
  asection *srel = elf_hash_table (info)->srelgot;
  if (srel == NULL)
    return false;
  srel->size += sizeof (Elf64_External_Rela);
  return true;
}

/* Emit one dynamic relocation into .rela.got at the next slot.  */
static bool
f64_emit_dynreloc (struct bfd_link_info *info, bfd_vma offset,
		   unsigned int type, struct elf_link_hash_entry *h,
		   bfd_signed_vma addend)
{
  asection *srel = elf_hash_table (info)->srelgot;
  Elf_Internal_Rela rela;
  if (srel == NULL || srel->contents == NULL)
    return false;
  rela.r_offset = offset;
  rela.r_info = ELF64_R_INFO (h ? h->dynindx : 0, type);
  rela.r_addend = addend;
  bfd_elf64_swap_reloca_out (info->output_bfd, &rela,
			     srel->contents
			     + srel->reloc_count
			       * sizeof (Elf64_External_Rela));
  srel->reloc_count++;
  return true;
}

static bool
f64_ensure_dynamic_sections (struct bfd_link_info *info)
{
  if (elf_hash_table (info)->dynobj == NULL
      && !_bfd_elf_link_dynobj (info))
    return false;
  /* Only create dynamic sections for PIC/dynamic output; a static
     link that merely uses the GOT must not gain a .dynamic.  */
  if ((bfd_link_pic (info) || info->dynamic)
      && !elf_hash_table (info)->dynamic_sections_created
      && !bfd_elf_link_create_dynamic_sections (info))
    return false;
  if (!_bfd_elf_create_got_section (elf_hash_table (info)->dynobj,
				    info))
    return false;
  return true;
}

/* Backend hash entry/table: extra IFUNC accounting, plus a local
   hash table holding fake entries for local STT_GNU_IFUNC symbols
   (keyed by input bfd + symbol index, reusing indx/dynstr_index
   as in elfnn-riscv.c).  */
struct f64_elf_link_hash_entry
{
  struct elf_link_hash_entry root;
  /* Non-PIC R_F64_64 references to a defined ifunc needing an
     IRELATIVE (or, if preemptible, R_F64_64) dynamic relocation;
     space is reserved in late_size_sections, when it is known
     whether the output is dynamic or static.  PIC references are
     reserved in check_relocs like other R_F64_64 relocations.  */
  unsigned int irel_refs;
  /* This symbol's GOT entry holds an ifunc address and needs an
     IRELATIVE/GLOB_DAT relocation (reserved late, see above).  */
  bool got_irel;
};

struct f64_elf_link_hash_table
{
  struct elf_link_hash_table root;
  htab_t loc_hash_table;
  struct objalloc *loc_hash_memory;
};

static struct f64_elf_link_hash_table *
f64_hash_table (struct bfd_link_info *info)
{
  return (struct f64_elf_link_hash_table *) info->hash;
}

static struct f64_elf_link_hash_entry *
f64_entry (struct elf_link_hash_entry *h)
{
  return (struct f64_elf_link_hash_entry *) h;
}

static bool
f64_ifunc_defined_p (struct elf_link_hash_entry *h)
{
  return h != NULL && h->type == STT_GNU_IFUNC && h->def_regular;
}

/* Resolver address of a defined ifunc (or any defined symbol).  */
static bfd_vma
f64_def_addr (struct elf_link_hash_entry *h)
{
  return (h->root.u.def.value
	  + h->root.u.def.section->output_section->vma
	  + h->root.u.def.section->output_offset);
}

static struct bfd_hash_entry *
f64_elf_link_hash_newfunc (struct bfd_hash_entry *entry,
			   struct bfd_hash_table *table,
			   const char *string)
{
  struct f64_elf_link_hash_entry *ret =
    (struct f64_elf_link_hash_entry *) entry;
  if (ret == NULL)
    ret = bfd_hash_allocate (table, sizeof (*ret));
  if (ret == NULL)
    return NULL;
  ret = ((struct f64_elf_link_hash_entry *)
	 _bfd_elf_link_hash_newfunc ((struct bfd_hash_entry *) ret,
				     table, string));
  if (ret != NULL)
    {
      ret->irel_refs = 0;
      ret->got_irel = false;
    }
  return (struct bfd_hash_entry *) ret;
}

static hashval_t
f64_elf_local_htab_hash (const void *ptr)
{
  const struct elf_link_hash_entry *h = ptr;
  return ELF_LOCAL_SYMBOL_HASH (h->indx, h->dynstr_index);
}

static int
f64_elf_local_htab_eq (const void *ptr1, const void *ptr2)
{
  const struct elf_link_hash_entry *h1 = ptr1;
  const struct elf_link_hash_entry *h2 = ptr2;
  return h1->indx == h2->indx && h1->dynstr_index == h2->dynstr_index;
}

static struct elf_link_hash_entry *
f64_elf_get_local_sym_hash (struct bfd_link_info *info, bfd *abfd,
			    unsigned long r_symndx, bool create)
{
  struct f64_elf_link_hash_table *htab = f64_hash_table (info);
  struct f64_elf_link_hash_entry eh, *ret;
  hashval_t hash = ELF_LOCAL_SYMBOL_HASH (abfd->sections->id, r_symndx);
  void **slot;

  memset (&eh, 0, sizeof (eh));
  eh.root.indx = abfd->sections->id;
  eh.root.dynstr_index = r_symndx;
  slot = htab_find_slot_with_hash (htab->loc_hash_table, &eh, hash,
				   create ? INSERT : NO_INSERT);
  if (slot == NULL)
    return NULL;
  if (*slot != NULL)
    return &((struct f64_elf_link_hash_entry *) *slot)->root;
  ret = objalloc_alloc (htab->loc_hash_memory, sizeof (*ret));
  if (ret == NULL)
    return NULL;
  memset (ret, 0, sizeof (*ret));
  ret->root.indx = abfd->sections->id;
  ret->root.dynstr_index = r_symndx;
  ret->root.dynindx = -1;
  ret->root.got.offset = (bfd_vma) -1;
  ret->root.plt.offset = (bfd_vma) -1;
  *slot = ret;
  return &ret->root;
}

static void
f64_elf_link_hash_table_free (bfd *obfd)
{
  struct f64_elf_link_hash_table *ret =
    (struct f64_elf_link_hash_table *) obfd->link.hash;
  if (ret->loc_hash_table)
    htab_delete (ret->loc_hash_table);
  if (ret->loc_hash_memory)
    objalloc_free (ret->loc_hash_memory);
  _bfd_elf_link_hash_table_free (obfd);
}

static struct bfd_link_hash_table *
f64_elf_link_hash_table_create (bfd *abfd)
{
  struct f64_elf_link_hash_table *ret = bfd_zmalloc (sizeof (*ret));
  if (ret == NULL)
    return NULL;
  if (!_bfd_elf_link_hash_table_init (&ret->root, abfd,
				      f64_elf_link_hash_newfunc,
				      sizeof (struct f64_elf_link_hash_entry)))
    {
      free (ret);
      return NULL;
    }
  ret->loc_hash_table = htab_try_create (64, f64_elf_local_htab_hash,
					 f64_elf_local_htab_eq, NULL);
  ret->loc_hash_memory = objalloc_create ();
  if (ret->loc_hash_table == NULL || ret->loc_hash_memory == NULL)
    {
      /* hash_table_free is not yet hooked up; free directly.  */
      if (ret->loc_hash_table)
	htab_delete (ret->loc_hash_table);
      if (ret->loc_hash_memory)
	objalloc_free (ret->loc_hash_memory);
      _bfd_elf_link_hash_table_free (abfd);
      return NULL;
    }
  ret->root.root.hash_table_free = f64_elf_link_hash_table_free;
  return &ret->root.root;
}

/* Create the generic ifunc sections (.iplt/.igot.plt/.rela.iplt
   for non-PIC, .rela.ifunc for PIC) if a defined ifunc is
   referenced.  Unused sections stay zero-sized and are excluded
   in late_size_sections.  */
static bool
f64_ensure_ifunc_sections (struct bfd_link_info *info)
{
  if (elf_hash_table (info)->dynobj == NULL
      && !_bfd_elf_link_dynobj (info))
    return false;
  return _bfd_elf_create_ifunc_sections (elf_hash_table (info)->dynobj,
					 info);
}

/* Emit one IRELATIVE relocation into .rela.iplt (static output).  */
static bool
f64_emit_irelplt (struct bfd_link_info *info, bfd_vma offset,
		  bfd_signed_vma addend)
{
  asection *srel = elf_hash_table (info)->irelplt;
  Elf_Internal_Rela rela;
  if (srel == NULL || srel->contents == NULL)
    return false;
  rela.r_offset = offset;
  rela.r_info = ELF64_R_INFO (0, R_F64_IRELATIVE);
  rela.r_addend = addend;
  bfd_elf64_swap_reloca_out (info->output_bfd, &rela,
			     srel->contents
			     + srel->reloc_count
			       * sizeof (Elf64_External_Rela));
  srel->reloc_count++;
  return true;
}

static bool
f64_elf_check_relocs (bfd *abfd, struct bfd_link_info *info,
		      asection *sec, const Elf_Internal_Rela *relocs)
{
  Elf_Internal_Shdr *symtab_hdr = &elf_symtab_hdr (abfd);
  struct elf_link_hash_entry **sym_hashes = elf_sym_hashes (abfd);
  const Elf_Internal_Rela *rel;
  bool pic = bfd_link_pic (info);

  if (bfd_link_relocatable (info))
    return true;
  for (rel = relocs; rel < relocs + sec->reloc_count; rel++)
    {
      unsigned int r_type = ELF64_R_TYPE (rel->r_info);
      unsigned long r_symndx = ELF64_R_SYM (rel->r_info);
      struct elf_link_hash_entry *h = NULL;
      bool tls;
      asection *got;
      bfd_vma *offp;

      if (r_symndx >= symtab_hdr->sh_info)
	{
	  h = sym_hashes[r_symndx - symtab_hdr->sh_info];
	  while (h->root.type == bfd_link_hash_indirect
		 || h->root.type == bfd_link_hash_warning)
	    h = (struct elf_link_hash_entry *) h->root.u.i.link;
	}
      else
	{
	  /* Local STT_GNU_IFUNC: fake hash entry, as in RISC-V.  */
	  Elf_Internal_Sym *isym =
	    bfd_sym_from_r_symndx (&elf_hash_table (info)->sym_cache,
				   abfd, r_symndx);
	  if (isym != NULL
	      && ELF_ST_TYPE (isym->st_info) == STT_GNU_IFUNC)
	    {
	      h = f64_elf_get_local_sym_hash (info, abfd, r_symndx, true);
	      if (h == NULL)
		return false;
	      h->root.root.string =
		bfd_elf_sym_name (abfd, symtab_hdr, isym, NULL);
	      h->type = STT_GNU_IFUNC;
	      h->def_regular = 1;
	      h->ref_regular = 1;
	      h->forced_local = 1;
	      h->root.type = bfd_link_hash_defined;
	      h->root.u.def.value = isym->st_value;
	      if (isym->st_shndx < elf_numsections (abfd))
		h->root.u.def.section =
		  elf_elfsections (abfd)[isym->st_shndx]->bfd_section;
	    }
	}
      if (f64_ifunc_defined_p (h)
	  && !f64_ensure_ifunc_sections (info))
	return false;

      /* Absolute 64-bit data relocations in allocated PIC sections
	 need a dynamic relocation; reserve space now, emit in
	 relocate_section.  In a non-PIC dynamic executable, a
	 non-GOT reference to a dynamic data symbol may need a copy
	 relocation, decided in adjust_dynamic_symbol.  */
      if (r_type == R_F64_64 && (sec->flags & SEC_ALLOC) != 0)
	{
	  if (h != NULL)
	    {
	      h->ref_regular = 1;
	      if (!pic)
		{
		  h->non_got_ref = 1;
		  /* Pointer to a defined ifunc: IRELATIVE slot,
		     reserved late (dynamic vs static sink).  */
		  if (f64_ifunc_defined_p (h))
		    f64_entry (h)->irel_refs++;
		}
	    }
	  if (pic)
	    {
	      if (!f64_ensure_dynamic_sections (info)
		  || !f64_reserve_dynreloc (info))
		return false;
	    }
	  continue;
	}

      /* Calls (PCREL pair) to preemptible globals go via the PLT
	 in PIC/dynamic output.  GCC PIC takes function addresses via
	 the GOT, so a PCREL_HI20 against a global in text is a call.
	 Hidden/internal symbols bind locally: no PLT.  Allocation is
	 deferred to late_size_sections because info->dynamic is not
	 yet known when the first regular object is checked (the
	 shared library may come later on the command line); in a
	 purely static link no PLT is allocated and the call stays
	 direct.  */
      if ((r_type == R_F64_PCREL_HI20 || r_type == R_F64_PCREL_LO15_I)
	  && h != NULL
	  && (ELF_ST_VISIBILITY (h->other) == STV_DEFAULT
	      || f64_ifunc_defined_p (h)))
	{
	  /* Defined ifuncs always go via PLT, even when they bind
	     locally (hidden/protected/local/static): a direct call
	     would call the resolver, not the implementation.  */
	  h->ref_regular = 1;
	  h->needs_plt = 1;
	  continue;
	}

      if (r_type != R_F64_GOT_HI20 && r_type != R_F64_TLS_GOT_HI20
	  && r_type != R_F64_TLS_GD_HI20
	  && r_type != R_F64_TLS_LD_HI20)
	{
	  if (h != NULL
	      && (r_type == R_F64_HI20 || r_type == R_F64_LO15_I
		  || r_type == R_F64_LO15_S))
	    {
	      h->ref_regular = 1;
	      if (!pic)
		h->non_got_ref = 1;
	      /* Absolute address of a defined ifunc is its PLT
		 stub address (relocate_section redirects), so a
		 PLT entry is needed even in a static link.  */
	      if (f64_ifunc_defined_p (h))
		h->needs_plt = 1;
	    }
	  continue;
	}
      tls = r_type != R_F64_GOT_HI20;
      bool gd_pair = (r_type == R_F64_TLS_GD_HI20
		      || r_type == R_F64_TLS_LD_HI20);
      if (!f64_ensure_dynamic_sections (info))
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
	  h->ref_regular = 1;
	  offp = &h->got.offset;
	}
      if (*offp == (bfd_vma) -1)
	{
	  /* GD/LD TLS: a GOT pair (DTPMOD, DTPREL), F64_GOT_GD_PAIR flag.  */
	  *offp = got->size | (tls ? 1 : 0) | (gd_pair ? F64_GOT_GD_PAIR : 0);
	  got->size += gd_pair ? 16 : 8;
	  if (!tls && f64_ifunc_defined_p (h))
	    /* IRELATIVE/GLOB_DAT for this GOT entry is reserved in
	       late_size_sections, when dynamic-vs-static output is
	       known; do not also reserve via the bit4 path.  */
	    f64_entry (h)->got_irel = true;
	  /* Dynamic relocation for this GOT entry: always in PIC;
	     in a dynamic executable only for global symbols (local
	     entries are baked at the fixed load address).  */
	  else if (pic || (info->dynamic && h != NULL
			   && r_symndx >= symtab_hdr->sh_info))
	    {
	      if (!f64_reserve_dynreloc (info)
		  || (gd_pair && !f64_reserve_dynreloc (info)))
		return false;
	      *offp |= 4;
	    }
	}
      else if (((*offp & 1) != 0) != tls
	       || (((*offp & F64_GOT_GD_PAIR) != 0) != gd_pair))
	{
	  _bfd_error_handler (_("%pB: symbol used for both GOT/TLS "
				"models (IE vs GD/LD mix unsupported)"),
			      abfd);
	  bfd_set_error (bfd_error_bad_value);
	  return false;
	}
    }
  return true;
}

/* PLT section for H in this output: .plt for dynamic output,
   .iplt for static ifunc output.  NULL if none allocated.  */
static asection *
f64_plt_section (struct bfd_link_info *info)
{
  return elf_hash_table (info)->dynamic_sections_created
    ? elf_hash_table (info)->splt
    : elf_hash_table (info)->iplt;
}

static bfd_vma
f64_plt_addr (struct bfd_link_info *info, struct elf_link_hash_entry *h)
{
  asection *splt = f64_plt_section (info);
  return splt->output_section->vma + splt->output_offset + h->plt.offset;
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
	  if (!bfd_link_relocatable (info)
	      && ELF_ST_TYPE (sym->st_info) == STT_GNU_IFUNC)
	    {
	      h = f64_elf_get_local_sym_hash (info, input_bfd,
					      r_symndx, false);
	      if (h != NULL)
		{
		  h->root.u.def.value = sym->st_value;
		  h->root.u.def.section = sec;
		}
	      else if ((input_section->flags & SEC_ALLOC) != 0)
		{
		  /* check_relocs creates the fake entry for every
		     allocated reference; reaching here means the
		     reference was not scanned.  Fail loudly.  */
		  _bfd_error_handler
		    (_("%pB: local STT_GNU_IFUNC symbol %s was not "
		       "recorded in check_relocs"), input_bfd, name);
		  bfd_set_error (bfd_error_bad_value);
		  return false;
		}
	    }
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

      /* Direct narrow/branch relocations against a defined ifunc
	 would encode the resolver address; GCC never emits them
	 (calls and addresses go via PLT/GOT).  Fail loudly.  */
      if (f64_ifunc_defined_p (h)
	  && (input_section->flags & SEC_ALLOC) != 0
	  && (r_type == R_F64_32 || r_type == R_F64_16
	      || r_type == R_F64_8 || r_type == R_F64_PC32
	      || r_type == R_F64_BRANCH15 || r_type == R_F64_JAL20))
	{
	  _bfd_error_handler
	    (_("%pB: relocation %s against STT_GNU_IFUNC symbol %s "
	       "is not supported; use a PLT/GOT reference"),
	     input_bfd, howto->name, name);
	  bfd_set_error (bfd_error_bad_value);
	  return false;
	}

      switch (r_type)
	{
	case R_F64_NONE:
	  break;
	case R_F64_64:
	  bfd_put_64 (input_bfd, (bfd_vma) value, where);
	  if ((input_section->flags & SEC_ALLOC) != 0
	      && f64_ifunc_defined_p (h))
	    {
	      /* Pointer slot against a defined ifunc.  Locally
		 bound: IRELATIVE, addend = resolver + addend.
		 Preemptible: R_F64_64 against the dynamic symbol.
		 Reserved in check_relocs (PIC) or late_size_sections
		 via irel_refs (non-PIC).  */
	      bool ok;
	      if (SYMBOL_REFERENCES_LOCAL (info, h))
		{
		  if (elf_hash_table (info)->dynamic_sections_created)
		    ok = f64_emit_dynreloc (info, place,
					    R_F64_IRELATIVE, NULL, value);
		  else
		    ok = f64_emit_irelplt (info, place, value);
		}
	      else
		ok = f64_emit_dynreloc (info, place, R_F64_64, h,
					rel->r_addend);
	      if (!ok)
		r = bfd_reloc_notsupported;
	    }
	  else if (bfd_link_pic (info)
	      && (input_section->flags & SEC_ALLOC) != 0)
	    {
	      /* Reserved in check_relocs.  Locally bound symbols get
		 RELATIVE; preemptible globals keep R_F64_64 against
		 the dynamic symbol.  */
	      bool ok;
	      if (h == NULL || h->dynindx == -1
		  || SYMBOL_REFERENCES_LOCAL (info, h))
		ok = f64_emit_dynreloc (info, place, R_F64_RELATIVE,
					NULL, value);
	      else
		ok = f64_emit_dynreloc (info, place, R_F64_64, h,
					rel->r_addend);
	      if (!ok)
		r = bfd_reloc_notsupported;
	    }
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
	  if (f64_ifunc_defined_p (h) && h->plt.offset != (bfd_vma) -1)
	    value = (bfd_signed_vma) f64_plt_addr (info, h) + rel->r_addend;
	  if (!f64_hi_lo (value, &hi, &lo))
	    r = bfd_reloc_overflow;
	  insn = (insn & ~0xFFFFF) | ((uint32_t) hi & 0xFFFFF);
	  bfd_put_32 (input_bfd, insn, where);
	  break;
	case R_F64_LO15_I:
	case R_F64_LO15_S:
	  if (f64_ifunc_defined_p (h) && h->plt.offset != (bfd_vma) -1)
	    value = (bfd_signed_vma) f64_plt_addr (info, h) + rel->r_addend;
	  if (!f64_hi_lo (value, &hi, &lo))
	    r = bfd_reloc_overflow;
	  insn = (insn & ~0x7FFF) | ((uint32_t) lo & 0x7FFF);
	  bfd_put_32 (input_bfd, insn, where);
	  break;
	case R_F64_PCREL_HI20:
	  if (h != NULL && h->plt.offset != (bfd_vma) -1)
	    value = (bfd_signed_vma) f64_plt_addr (info, h)
		    + rel->r_addend;
	  value -= (bfd_signed_vma) place;
	  if (!f64_hi_lo (value, &hi, &lo))
	    r = bfd_reloc_overflow;
	  insn = (insn & ~0xFFFFF) | ((uint32_t) hi & 0xFFFFF);
	  bfd_put_32 (input_bfd, insn, where);
	  break;
	case R_F64_PCREL_LO15_I:
	  if (h != NULL && h->plt.offset != (bfd_vma) -1)
	    value = (bfd_signed_vma) f64_plt_addr (info, h)
		    + rel->r_addend;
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
	case R_F64_TLS_GD_HI20:
	case R_F64_TLS_LD_HI20:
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
		bfd_vma got_addr = got->output_section->vma
				   + got->output_offset
				   + (off & F64_GOT_OFFSET_MASK);
		bfd_put_64 (input_bfd, entry,
			    got->contents + (off & F64_GOT_OFFSET_MASK));
		if (off & F64_GOT_GD_PAIR)
		  {
		    /* GD/LD pair: [DTPMOD, DTPREL].  Static link
		       bakes module 1 (main) and the TLS offset;
		       dynamic link emits DTPMOD64/DTPREL64.  */
		    bfd_put_64 (input_bfd, 1,
				got->contents + (off & F64_GOT_OFFSET_MASK));
		    bfd_put_64 (input_bfd, entry,
				got->contents + (off & F64_GOT_OFFSET_MASK) + 8);
		  }
		if (h != NULL && f64_entry (h)->got_irel
		    && !(off & F64_GOT_GD_PAIR) && !(off & 1))
		  {
		    /* GOT entry for a defined ifunc, reserved in
		       late_size_sections.  Locally bound: IRELATIVE
		       with the resolver as addend.  Preemptible:
		       GLOB_DAT against the dynamic symbol.  */
		    bool ok;
		    if (!elf_hash_table (info)->dynamic_sections_created)
		      ok = f64_emit_irelplt (info, got_addr,
					     (bfd_signed_vma) entry);
		    else if (SYMBOL_REFERENCES_LOCAL (info, h))
		      ok = f64_emit_dynreloc (info, got_addr,
					      R_F64_IRELATIVE, NULL,
					      (bfd_signed_vma) entry);
		    else
		      {
			bfd_put_64 (input_bfd, 0,
				    got->contents
				    + (off & F64_GOT_OFFSET_MASK));
			ok = f64_emit_dynreloc (info, got_addr,
						R_F64_GLOB_DAT, h, 0);
		      }
		    if (!ok)
		      r = bfd_reloc_notsupported;
		  }
		else if (off & 4)
		  {
		    /* Reserved in check_relocs: emit the dynamic
		       relocation for this GOT entry.  */
		    bool ok;
		    if (off & F64_GOT_GD_PAIR)
		      {
			if (h == NULL || h->dynindx == -1
			    || SYMBOL_REFERENCES_LOCAL (info, h))
			  /* Local/hidden/LD symbol: own module,
			     DTPREL is the link-time TLS offset.
			     (Previously this emitted dynindx -1 for
			     hidden symbols and addend 0 for local
			     symbols, both wrong.)  */
			  ok = f64_emit_dynreloc (info, got_addr,
						  R_F64_TLS_DTPMOD64,
						  NULL, 0)
			       && f64_emit_dynreloc (info, got_addr + 8,
						     R_F64_TLS_DTPREL64,
						     NULL,
						     (bfd_signed_vma) entry);
			else
			  ok = f64_emit_dynreloc (info, got_addr,
						  R_F64_TLS_DTPMOD64, h, 0)
			       && f64_emit_dynreloc (info, got_addr + 8,
						     R_F64_TLS_DTPREL64, h,
						     rel->r_addend);
		      }
		    else if (off & 1)
		      {
			/* IE TLS: GOT entry holds S+A-tp at runtime.  */
			if (h == NULL || h->dynindx == -1)
			  ok = f64_emit_dynreloc (info, got_addr,
						  R_F64_TLS_TPREL64, NULL,
						  (bfd_signed_vma) entry);
			else
			  ok = f64_emit_dynreloc (info, got_addr,
						  R_F64_TLS_TPREL64, h,
						  rel->r_addend);
		      }
		    else if (h == NULL || h->dynindx == -1
			     || SYMBOL_REFERENCES_LOCAL (info, h))
		      ok = f64_emit_dynreloc (info, got_addr,
					      R_F64_RELATIVE, NULL,
					      (bfd_signed_vma) entry);
		    else
		      {
			bfd_put_64 (input_bfd, 0,
				    got->contents + (off & F64_GOT_OFFSET_MASK));
			ok = f64_emit_dynreloc (info, got_addr,
						R_F64_GLOB_DAT, h, 0);
		      }
		    if (!ok)
		      r = bfd_reloc_notsupported;
		  }
		if (r_symndx < symtab_hdr->sh_info)
		  elf_local_got_offsets (input_bfd)[r_symndx] |= 2;
		else
		  h->got.offset |= 2;
	      }
	    value = (bfd_signed_vma) (got->output_section->vma
				      + got->output_offset
				      + (off & F64_GOT_OFFSET_MASK))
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
		      "(CALL_PLT input relocation pending)");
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
f64_elf_create_dynamic_sections (bfd *dynobj,
				 struct bfd_link_info *info)
{
  /* Stage 1: -shared/-pie supported via generic dynamic sections
     plus the GOT/PLT dynamic relocations emitted by this backend.  */
  return _bfd_elf_create_dynamic_sections (dynobj, info);
}

/* Decide copy relocations and keep PLT entries allocated in
   check_relocs.  Modelled on elf32-or1k.  */
static bool
f64_elf_adjust_dynamic_symbol (struct bfd_link_info *info,
			       struct elf_link_hash_entry *h)
{
  asection *s, *srel;

  if (h->type == STT_FUNC || h->type == STT_GNU_IFUNC || h->needs_plt)
    return true;
  if (h->is_weakalias)
    {
      struct elf_link_hash_entry *def = weakdef (h);
      h->root.u.def.section = def->root.u.def.section;
      h->root.u.def.value = def->root.u.def.value;
      return true;
    }
  if (bfd_link_pic (info) || !h->non_got_ref || info->nocopyreloc)
    return true;
  /* Non-GOT reference from a non-PIC executable to dynamic data:
     allocate a copy relocation (this backend records no dyn_relocs
     list, so the readonly-dynreloc shortcut does not apply).  */
  if ((h->root.u.def.section->flags & SEC_READONLY) != 0)
    {
      s = elf_hash_table (info)->sdynrelro;
      srel = elf_hash_table (info)->sreldynrelro;
    }
  else
    {
      s = elf_hash_table (info)->sdynbss;
      srel = elf_hash_table (info)->srelbss;
    }
  if (s == NULL || srel == NULL)
    return false;
  if ((h->root.u.def.section->flags & SEC_ALLOC) != 0 && h->size != 0)
    {
      srel->size += sizeof (Elf64_External_Rela);
      h->needs_copy = 1;
    }
  return _bfd_elf_adjust_dynamic_copy (info, h, s);
}


struct f64_allocate_dynrelocs_info
{
  struct bfd_link_info *info;
  bool failed;
};

static bool
f64_allocate_dynrelocs (struct elf_link_hash_entry *h, void *data)
{
  struct f64_allocate_dynrelocs_info *inf = data;
  struct bfd_link_info *info = inf->info;

  while (h->root.type == bfd_link_hash_indirect
	 || h->root.type == bfd_link_hash_warning)
    h = (struct elf_link_hash_entry *) h->root.u.i.link;

  if (h->needs_plt
      && h->plt.offset == (bfd_vma) -1
      && (!SYMBOL_CALLS_LOCAL (info, h) || f64_ifunc_defined_p (h)))
    {
      asection *splt = elf_hash_table (info)->splt;
      asection *sgotplt = elf_hash_table (info)->sgotplt;
      asection *srelplt = elf_hash_table (info)->srelplt;
      if (splt == NULL || sgotplt == NULL || srelplt == NULL)
	{
	  inf->failed = true;
	  return false;
	}
      h->plt.offset = splt->size;
      splt->size += 12;
      sgotplt->size += 8;
      srelplt->size += sizeof (Elf64_External_Rela);
    }

  /* IFUNC GOT entry and non-PIC R_F64_64 ifunc slots: reserve
     in .rela.got (combreloc .rela.dyn).  */
  if (f64_entry (h)->got_irel && !f64_reserve_dynreloc (info))
    {
      inf->failed = true;
      return false;
    }
  for (unsigned int i = 0; i < f64_entry (h)->irel_refs; i++)
    if (!f64_reserve_dynreloc (info))
      {
	inf->failed = true;
	return false;
      }

  /* GOT entry for a global in dynamic output needs a dynamic
     relocation even if check_relocs ran before info->dynamic was
     known.  */
  if (!f64_entry (h)->got_irel
      && h->got.offset != (bfd_vma) -1 && !(h->got.offset & 4))
    {
      if (!f64_reserve_dynreloc (info)
	  || ((h->got.offset & F64_GOT_GD_PAIR) && !f64_reserve_dynreloc (info)))
	{
	  inf->failed = true;
	  return false;
	}
      h->got.offset |= 4;
    }
  return true;
}

static int
f64_allocate_dynrelocs_local (void **slot, void *data)
{
  return f64_allocate_dynrelocs
    (&((struct f64_elf_link_hash_entry *) *slot)->root, data) ? 1 : 0;
}

/* Static output: allocate .iplt/.igot.plt entries and .rela.iplt
   space for defined ifuncs only; ordinary PLT references in a
   static link stay direct calls, as before.  */
static bool
f64_allocate_static_ifunc (struct elf_link_hash_entry *h, void *data)
{
  struct f64_allocate_dynrelocs_info *inf = data;
  struct bfd_link_info *info = inf->info;
  asection *iplt = elf_hash_table (info)->iplt;
  asection *igotplt = elf_hash_table (info)->igotplt;
  asection *irelplt = elf_hash_table (info)->irelplt;

  if (!f64_ifunc_defined_p (h))
    return true;
  if (h->needs_plt && h->plt.offset == (bfd_vma) -1)
    {
      if (iplt == NULL || igotplt == NULL || irelplt == NULL)
	{
	  inf->failed = true;
	  return false;
	}
      h->plt.offset = iplt->size;
      iplt->size += 12;
      igotplt->size += 8;
      irelplt->size += sizeof (Elf64_External_Rela);
    }
  if (f64_entry (h)->got_irel)
    {
      if (irelplt == NULL)
	{
	  inf->failed = true;
	  return false;
	}
      irelplt->size += sizeof (Elf64_External_Rela);
    }
  if (f64_entry (h)->irel_refs != 0)
    {
      if (irelplt == NULL)
	{
	  inf->failed = true;
	  return false;
	}
      irelplt->size += (f64_entry (h)->irel_refs
			* sizeof (Elf64_External_Rela));
    }
  return true;
}

static int
f64_allocate_static_ifunc_local (void **slot, void *data)
{
  return f64_allocate_static_ifunc
    (&((struct f64_elf_link_hash_entry *) *slot)->root, data) ? 1 : 0;
}

/* Allocate contents for linker-created dynamic sections and add
   DT_RELA/DT_JMPREL/DT_PLTGOT entries (values filled in
   finish_dynamic_sections / generic final link).  */
static bool
f64_elf_late_size_sections (struct bfd_link_info *info)
{
  bfd *dynobj = elf_hash_table (info)->dynobj;
  asection *s;
  bool relocs = false;

  if (dynobj == NULL)
    return true;
  {
    struct f64_allocate_dynrelocs_info inf;
    inf.info = info;
    inf.failed = false;
    if (elf_hash_table (info)->dynamic_sections_created)
      {
	elf_link_hash_traverse (elf_hash_table (info),
				f64_allocate_dynrelocs, &inf);
	if (!inf.failed && f64_hash_table (info)->loc_hash_table)
	  htab_traverse (f64_hash_table (info)->loc_hash_table,
			 f64_allocate_dynrelocs_local, &inf);
      }
    else
      {
	elf_link_hash_traverse (elf_hash_table (info),
				f64_allocate_static_ifunc, &inf);
	if (!inf.failed && f64_hash_table (info)->loc_hash_table)
	  htab_traverse (f64_hash_table (info)->loc_hash_table,
			 f64_allocate_static_ifunc_local, &inf);
      }
    if (inf.failed)
      return false;
  }
  for (s = dynobj->sections; s != NULL; s = s->next)
    {
      if ((s->flags & SEC_LINKER_CREATED) == 0)
	continue;
      if (s == elf_hash_table (info)->splt
	  || s == elf_hash_table (info)->sgot
	  || s == elf_hash_table (info)->sgotplt
	  || s == elf_hash_table (info)->iplt
	  || s == elf_hash_table (info)->igotplt
	  || s == elf_hash_table (info)->sdynbss
	  || s == elf_hash_table (info)->sdynrelro)
	{
	  /* Keep even if zero-sized; generic code strips.  */
	}
      else if (startswith (bfd_section_name (s), ".rela"))
	{
	  if (s->size != 0 && s != elf_hash_table (info)->srelplt)
	    relocs = true;
	  s->reloc_count = 0;
	}
      else
	continue;
      if (s->size == 0)
	{
	  s->flags |= SEC_EXCLUDE;
	  continue;
	}
      if ((s->flags & SEC_HAS_CONTENTS) == 0)
	continue;
      if (s->contents == NULL)
	{
	  s->contents = bfd_zalloc (dynobj, s->size);
	  if (s->contents == NULL)
	    return false;
	  s->alloced = 1;
	}
    }
  if (!elf_hash_table (info)->dynamic_sections_created)
    return true;
  return _bfd_elf_add_dynamic_tags (info, relocs);
}

/* Fill one PLT stub and its relocation.  PLT stub: auipc t1,hi /
   ld t1,lo(t1) / jalr t1, loading the GOT.PLT slot.  Dynamic
   output: .got.plt[3+index], relocation in .rela.plt at the
   stub index (JUMP_SLOT, RELATIVE if localised, IRELATIVE for a
   locally bound defined ifunc).  Static ifunc output:
   .igot.plt[index], IRELATIVE appended to .rela.iplt.  Eager
   binding; got.plt[0..2] reserved for a future lazy resolver.
   Called from finish_dynamic_sections for global and local
   (fake-entry) symbols alike, so local ifuncs are covered.  */
struct f64_fill_plt_info
{
  struct bfd_link_info *info;
  bool failed;
};

static bool
f64_fill_plt (struct elf_link_hash_entry *h, void *data)
{
  struct f64_fill_plt_info *inf = data;
  struct bfd_link_info *info = inf->info;
  bool dynamic = elf_hash_table (info)->dynamic_sections_created;
  asection *splt, *sgotplt, *srelplt;
  bfd_vma plt_index, plt_addr, got_addr, header;
  bfd_signed_vma hi, lo;
  Elf_Internal_Rela rela;
  bfd_byte *loc;

  while (h->root.type == bfd_link_hash_indirect
	 || h->root.type == bfd_link_hash_warning)
    h = (struct elf_link_hash_entry *) h->root.u.i.link;
  if (h->plt.offset == (bfd_vma) -1)
    return true;
  splt = dynamic ? elf_hash_table (info)->splt
		 : elf_hash_table (info)->iplt;
  sgotplt = dynamic ? elf_hash_table (info)->sgotplt
		    : elf_hash_table (info)->igotplt;
  srelplt = dynamic ? elf_hash_table (info)->srelplt
		    : elf_hash_table (info)->irelplt;
  header = dynamic ? 24 : 0;
  if (splt == NULL || sgotplt == NULL || srelplt == NULL
      || splt->contents == NULL || sgotplt->contents == NULL
      || srelplt->contents == NULL)
    { inf->failed = true; return false; }
  plt_index = h->plt.offset / 12;
  plt_addr = splt->output_section->vma + splt->output_offset
	     + h->plt.offset;
  got_addr = sgotplt->output_section->vma + sgotplt->output_offset
	     + header + plt_index * 8;
  if (!f64_hi_lo ((bfd_signed_vma) got_addr - (bfd_signed_vma) plt_addr,
		  &hi, &lo))
    { inf->failed = true; return false; }
  bfd_put_32 (info->output_bfd,
	      0x16600000 | ((uint32_t) hi & 0xFFFFF),
	      splt->contents + h->plt.offset);
  bfd_put_32 (info->output_bfd,
	      0x36630000 | ((uint32_t) lo & 0x7FFF),
	      splt->contents + h->plt.offset + 4);
  bfd_put_32 (info->output_bfd, 0x5e030000,
	      splt->contents + h->plt.offset + 8);
  /* Initial GOT.PLT contents: address of the stub itself, so an
     unresolved call loops visibly rather than jumping wild.
     IRELATIVE processing overwrites it with the implementation.  */
  bfd_put_64 (info->output_bfd, plt_addr,
	      sgotplt->contents + header + plt_index * 8);
  rela.r_offset = got_addr;
  if (f64_ifunc_defined_p (h) && SYMBOL_REFERENCES_LOCAL (info, h))
    {
      rela.r_info = ELF64_R_INFO (0, R_F64_IRELATIVE);
      rela.r_addend = (bfd_signed_vma) f64_def_addr (h);
    }
  else if (h->dynindx == -1)
    {
      /* Localised after PLT allocation: resolve at link time.  */
      rela.r_info = ELF64_R_INFO (0, R_F64_RELATIVE);
      rela.r_addend = (bfd_signed_vma) f64_def_addr (h);
    }
  else
    {
      rela.r_info = ELF64_R_INFO (h->dynindx, R_F64_JUMP_SLOT);
      rela.r_addend = 0;
    }
  if (dynamic)
    loc = srelplt->contents + plt_index * sizeof (Elf64_External_Rela);
  else
    loc = srelplt->contents
	  + srelplt->reloc_count++ * sizeof (Elf64_External_Rela);
  bfd_elf64_swap_reloca_out (info->output_bfd, &rela, loc);
  return true;
}

static int
f64_fill_plt_local (void **slot, void *data)
{
  return f64_fill_plt
    (&((struct f64_elf_link_hash_entry *) *slot)->root, data) ? 1 : 0;
}

static bool
f64_elf_finish_dynamic_symbol (struct bfd_link_info *info,
			       struct elf_link_hash_entry *h,
			       Elf_Internal_Sym *sym)
{
  if (h->plt.offset != (bfd_vma) -1 && !h->def_regular)
    sym->st_shndx = SHN_UNDEF;

  if (h->needs_copy)
    {
      asection *s;
      Elf_Internal_Rela rela;
      bfd_byte *loc;
      if (h->root.u.def.section == elf_hash_table (info)->sdynrelro)
	s = elf_hash_table (info)->sreldynrelro;
      else
	s = elf_hash_table (info)->srelbss;
      if (s == NULL || s->contents == NULL)
	return false;
      rela.r_offset = (h->root.u.def.value
		       + h->root.u.def.section->output_section->vma
		       + h->root.u.def.section->output_offset);
      rela.r_info = ELF64_R_INFO (h->dynindx, R_F64_COPY);
      rela.r_addend = 0;
      loc = s->contents + s->reloc_count * sizeof (Elf64_External_Rela);
      bfd_elf64_swap_reloca_out (info->output_bfd, &rela, loc);
      s->reloc_count++;
    }

  if (strcmp (h->root.root.string, "_DYNAMIC") == 0
      || h == elf_hash_table (info)->hgot)
    sym->st_shndx = SHN_ABS;
  return true;
}

/* Fill DT_PLTGOT / DT_JMPREL / DT_PLTRELSZ / DT_PLTREL values.  */
static bool
f64_elf_finish_dynamic_sections (struct bfd_link_info *info,
				 bfd_byte *buf ATTRIBUTE_UNUSED)
{
  asection *sgotplt = elf_hash_table (info)->sgotplt;
  asection *srelplt = elf_hash_table (info)->srelplt;
  asection *sdyn = elf_hash_table (info)->dynamic;
  elf_backend_data *obed = get_elf_backend_data (info->output_bfd);
  bfd_byte *p;
  struct f64_fill_plt_info plt_inf;

  /* Fill PLT stubs (dynamic .plt and static .iplt alike).  */
  plt_inf.info = info;
  plt_inf.failed = false;
  elf_link_hash_traverse (elf_hash_table (info), f64_fill_plt, &plt_inf);
  if (!plt_inf.failed && f64_hash_table (info)->loc_hash_table)
    htab_traverse (f64_hash_table (info)->loc_hash_table,
		   f64_fill_plt_local, &plt_inf);
  if (plt_inf.failed)
    return false;

  if (sdyn == NULL || sdyn->contents == NULL)
    return true;
  for (p = sdyn->contents; p < sdyn->contents + sdyn->size;
       p += obed->s->sizeof_dyn)
    {
      Elf_Internal_Dyn dyn;
      obed->s->swap_dyn_in (info->output_bfd, p, &dyn);
      if (dyn.d_tag == DT_NULL)
	break;
      if (dyn.d_tag == DT_PLTGOT && sgotplt != NULL)
	dyn.d_un.d_ptr = sgotplt->output_section->vma
			 + sgotplt->output_offset;
      else if (dyn.d_tag == DT_JMPREL && srelplt != NULL)
	dyn.d_un.d_ptr = srelplt->output_section->vma
			 + srelplt->output_offset;
      else if (dyn.d_tag == DT_PLTRELSZ && srelplt != NULL)
	dyn.d_un.d_val = srelplt->size;
      else if (dyn.d_tag == DT_PLTREL)
	dyn.d_un.d_val = DT_RELA;
      else
	continue;
      obed->s->swap_dyn_out (info->output_bfd, &dyn, p);
    }
  return true;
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
#define elf_backend_want_got_plt 1
#define elf_backend_got_header_size 24
#define elf_backend_dtrel_excludes_plt 1
#define elf_backend_adjust_dynamic_symbol f64_elf_adjust_dynamic_symbol
#define elf_backend_late_size_sections f64_elf_late_size_sections
#define elf_backend_finish_dynamic_symbol f64_elf_finish_dynamic_symbol
#define elf_backend_finish_dynamic_sections f64_elf_finish_dynamic_sections
#define elf_backend_can_gc_sections 1
#define bfd_elf64_bfd_reloc_type_lookup f64_reloc_type_lookup
#define bfd_elf64_bfd_reloc_name_lookup f64_reloc_name_lookup
#define bfd_elf64_bfd_merge_private_bfd_data \
  elf64_f64_merge_private_bfd_data
#define bfd_elf64_bfd_link_hash_table_create \
  f64_elf_link_hash_table_create

#include "elf64-target.h"
