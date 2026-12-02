// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2017 Josh Poimboeuf <jpoimboe@redhat.com>
 */

#include <unistd.h>
#include <asm/orc_types.h>
#include <objtool/objtool.h>
#include <objtool/orc.h>
#include <objtool/warn.h>

static int dump_orc_pair(Elf *elf, struct elf *dummy_elf, size_t shstrtab_idx,
			 size_t strtab_idx, Elf_Data *symtab,
			 struct orc_entry *orc, int nr_entries, int *orc_ip,
			 Elf64_Addr orc_ip_addr, Elf_Data *rela_orc_ip)
{
	GElf_Rela rela;
	GElf_Sym sym;
	GElf_Shdr sh;
	Elf_Scn *scn;
	char *name;
	int i;

	for (i = 0; i < nr_entries; i++) {
		if (rela_orc_ip) {
			if (!gelf_getrela(rela_orc_ip, i, &rela)) {
				ERROR_ELF("gelf_getrela");
				return -1;
			}

			if (!gelf_getsym(symtab, GELF_R_SYM(rela.r_info), &sym)) {
				ERROR_ELF("gelf_getsym");
				return -1;
			}

			if (GELF_ST_TYPE(sym.st_info) == STT_SECTION) {
				scn = elf_getscn(elf, sym.st_shndx);
				if (!scn) {
					ERROR_ELF("elf_getscn");
					return -1;
				}

				if (!gelf_getshdr(scn, &sh)) {
					ERROR_ELF("gelf_getshdr");
					return -1;
				}

				name = elf_strptr(elf, shstrtab_idx, sh.sh_name);
				if (!name) {
					ERROR_ELF("elf_strptr");
					return -1;
				}
			} else {
				name = elf_strptr(elf, strtab_idx, sym.st_name);
				if (!name) {
					ERROR_ELF("elf_strptr");
					return -1;
				}
			}

			printf("%s+%llx:", name, (unsigned long long)rela.r_addend);

		} else {
			printf("%llx:", (unsigned long long)(orc_ip_addr +
							     (i * sizeof(int)) +
							     orc_ip[i]));
		}

		orc_print_dump(dummy_elf, orc, i);
	}


	return 0;
}

int orc_dump(const char *filename)
{
	size_t nr_sections, shstrtab_idx, strtab_idx = 0;
	size_t *orc_idx = NULL, *ip_idx = NULL, nr_orc = 0, nr_ip = 0;
	Elf_Data *data, *symtab = NULL;
	struct elf dummy_elf = {};
	int fd, i, k, ret = -1;
	GElf_Shdr sh;
	Elf_Scn *scn;
	char *name;
	Elf *elf;

	elf_version(EV_CURRENT);

	fd = open(filename, O_RDONLY);
	if (fd == -1) {
		perror("open");
		return -1;
	}

	elf = elf_begin(fd, ELF_C_READ_MMAP, NULL);
	if (!elf) {
		ERROR_ELF("elf_begin");
		return -1;
	}

	if (!elf64_getehdr(elf)) {
		ERROR_ELF("elf64_getehdr");
		return -1;
	}
	memcpy(&dummy_elf.ehdr, elf64_getehdr(elf), sizeof(dummy_elf.ehdr));

	if (elf_getshdrnum(elf, &nr_sections)) {
		ERROR_ELF("elf_getshdrnum");
		return -1;
	}

	if (elf_getshdrstrndx(elf, &shstrtab_idx)) {
		ERROR_ELF("elf_getshdrstrndx");
		return -1;
	}

	orc_idx = calloc(nr_sections, sizeof(*orc_idx));
	ip_idx = calloc(nr_sections, sizeof(*ip_idx));
	if (!orc_idx || !ip_idx) {
		ERROR_GLIBC("calloc");
		goto out;
	}

	/*
	 * Relocatable objects may have one .orc_unwind/.orc_unwind_ip pair per
	 * text section (SHF_LINK_ORDER); pair them up in order of appearance.
	 */
	for (i = 0; i < nr_sections; i++) {
		scn = elf_getscn(elf, i);
		if (!scn) {
			ERROR_ELF("elf_getscn");
			goto out;
		}

		if (!gelf_getshdr(scn, &sh)) {
			ERROR_ELF("gelf_getshdr");
			goto out;
		}

		name = elf_strptr(elf, shstrtab_idx, sh.sh_name);
		if (!name) {
			ERROR_ELF("elf_strptr");
			goto out;
		}

		if (!strcmp(name, ".symtab")) {
			data = elf_getdata(scn, NULL);
			if (!data) {
				ERROR_ELF("elf_getdata");
				goto out;
			}
			symtab = data;
		} else if (!strcmp(name, ".strtab")) {
			strtab_idx = i;
		} else if (!strcmp(name, ".orc_unwind")) {
			orc_idx[nr_orc++] = i;
		} else if (!strcmp(name, ".orc_unwind_ip")) {
			ip_idx[nr_ip++] = i;
		}
	}

	if (!symtab || !strtab_idx || !nr_orc || !nr_ip) {
		ret = 0;
		goto out;
	}

	if (nr_orc != nr_ip) {
		ERROR("%zu .orc_unwind sections but %zu .orc_unwind_ip sections",
		      nr_orc, nr_ip);
		goto out;
	}

	for (k = 0; k < nr_ip; k++) {
		Elf_Data *orc_data, *ip_data, *rela_orc_ip = NULL;
		GElf_Shdr orc_sh, ip_sh;

		scn = elf_getscn(elf, orc_idx[k]);
		orc_data = scn ? elf_getdata(scn, NULL) : NULL;
		if (!orc_data || !gelf_getshdr(scn, &orc_sh)) {
			ERROR_ELF("elf_getscn/gelf_getshdr/elf_getdata");
			goto out;
		}

		scn = elf_getscn(elf, ip_idx[k]);
		ip_data = scn ? elf_getdata(scn, NULL) : NULL;
		if (!ip_data || !gelf_getshdr(scn, &ip_sh)) {
			ERROR_ELF("elf_getscn/gelf_getshdr/elf_getdata");
			goto out;
		}

		if (orc_sh.sh_size % sizeof(struct orc_entry) != 0 ||
		    ip_sh.sh_size / sizeof(int) != orc_sh.sh_size / sizeof(struct orc_entry)) {
			ERROR("bad .orc_unwind section size");
			goto out;
		}

		for (i = 0; i < nr_sections; i++) {
			scn = elf_getscn(elf, i);
			if (scn && gelf_getshdr(scn, &sh) &&
			    sh.sh_type == SHT_RELA && sh.sh_info == ip_idx[k]) {
				rela_orc_ip = elf_getdata(scn, NULL);
				break;
			}
		}

		if (dump_orc_pair(elf, &dummy_elf, shstrtab_idx, strtab_idx, symtab,
				  orc_data->d_buf,
				  orc_sh.sh_size / sizeof(struct orc_entry),
				  ip_data->d_buf, ip_sh.sh_addr, rela_orc_ip))
			goto out;
	}

	ret = 0;
out:
	free(orc_idx);
	free(ip_idx);
	elf_end(elf);
	close(fd);

	return ret;
}
