# SPDX-License-Identifier: GPL-2.0
#
# FG-KASLR host tool (fgkaslr-apply) and unit tests.
#
# Standalone:
#	make -C scripts/fgkaslr [O=/path/to/objdir]
#	make -C scripts/fgkaslr [O=...] check
#
# Under kbuild (scripts/Makefile descends here with CONFIG_FGKASLR),
# fgkaslr-apply is built as a host program so the x86 boot image build can
# query the scratch size needed by the decompressor.

ifdef srctree
hostprogs-always-y		+= fgkaslr-apply
fgkaslr-apply-objs		:= fgkaslr-apply.o fgkpack.o
HOST_EXTRACFLAGS		+= -idirafter $(srctree)/include -I$(srctree)/lib -I$(srctree)/lib/fgkaslr
HOSTCFLAGS_fgkaslr-apply.o	:= -std=gnu99 -DFGK_HOST_SINGLE_TU
else
SRC	:= $(patsubst %/,%,$(dir $(abspath $(lastword $(MAKEFILE_LIST)))))
LIB	:= $(abspath $(SRC)/../../lib/fgkaslr)
INC	:= -idirafter $(abspath $(SRC)/../../include) -I$(LIB) -I$(SRC)
O	?= $(SRC)
OUT	:= $(abspath $(O))
CC	?= cc
CFLAGS	?= -O2 -g
WFLAGS	:= -std=gnu99 -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare $(INC)
LIBFLAGS := -std=c99 -Wall -Wextra -Wpedantic -Wno-unused-parameter $(INC)

TOOLS	:= $(OUT)/fgkaslr-apply
TESTS	:= $(OUT)/tests/test-libfgk $(OUT)/tests/test-a64

all: $(TOOLS) $(TESTS)

$(OUT)/libfgk.o: $(LIB)/libfgk.c $(LIB)/libfgk.h $(SRC)/../../include/linux/fgkaslr_elf.h
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(LIBFLAGS) -c $< -o $@

# Freestanding build: the only external symbols may be mem{cpy,move,set}.
$(OUT)/libfgk-freestanding.o: $(LIB)/libfgk.c $(LIB)/libfgk.h $(SRC)/../../include/linux/fgkaslr_elf.h
	@mkdir -p $(dir $@)
	$(CC) -O2 $(LIBFLAGS) -ffreestanding -fno-builtin -fno-jump-tables -fPIE -c $< -o $@

$(OUT)/%.o: $(SRC)/%.c $(LIB)/libfgk.h $(SRC)/../../include/linux/fgkaslr_elf.h $(SRC)/fgkpack.h
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(WFLAGS) -c $< -o $@

$(OUT)/fgkaslr-apply: $(OUT)/fgkaslr-apply.o $(OUT)/libfgk.o $(OUT)/fgkpack.o
	$(CC) $(CFLAGS) $^ -o $@

$(OUT)/tests/test-libfgk: $(SRC)/tests/test-libfgk.c $(OUT)/libfgk.o $(OUT)/fgkpack.o \
			  $(LIB)/libfgk.h $(SRC)/fgkpack.h
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(WFLAGS) $< $(OUT)/libfgk.o $(OUT)/fgkpack.o -o $@

$(OUT)/tests/test-a64: $(SRC)/tests/test-a64.c $(OUT)/libfgk.o $(OUT)/fgkpack.o \
		      $(LIB)/libfgk.h $(SRC)/fgkpack.h
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(WFLAGS) $< $(OUT)/libfgk.o $(OUT)/fgkpack.o -o $@

check: all $(OUT)/libfgk-freestanding.o
	@undef=$$(nm -u $(OUT)/libfgk-freestanding.o | awk '{print $$2}' | \
		grep -v -x -e memcpy -e memmove -e memset || true); \
	if [ -n "$$undef" ]; then echo "libfgk not freestanding: $$undef"; exit 1; fi; \
	echo "libfgk freestanding: ok"
	@abs=$$(readelf -rW $(OUT)/libfgk-freestanding.o | grep -c R_X86_64_64 || true); \
	if [ "$$abs" != 0 ]; then echo "libfgk has $$abs absolute relocations"; exit 1; fi; \
	echo "libfgk has no absolute data references: ok"
	$(OUT)/tests/test-libfgk
	$(OUT)/tests/test-a64
	$(SRC)/tests/run-tests.sh $(OUT)

clean:
	rm -rf $(OUT)/*.o $(TOOLS) $(OUT)/tests

.PHONY: all check clean
endif
