# Test programs for the ABI comparison. They are ordinary static musl binaries.
CC = musl-gcc
CFLAGS = -static -O1 -g0 -Wall -Wextra -Wno-unused-result -Wno-sign-compare
OUT ?= build
VFS = $(patsubst vfs/%.c,$(OUT)/%,$(wildcard vfs/*.c))
MM = $(patsubst ../mm/%.c,$(OUT)/%,$(wildcard ../mm/mm*.c))

all: $(OUT)/abitest $(OUT)/fsfuzz $(OUT)/procfuzz $(OUT)/ttyfuzz $(OUT)/iofuzz $(VFS) $(MM)

$(OUT)/abitest: $(wildcard src/*.c) src/t.h | $(OUT)
	$(CC) $(CFLAGS) -Wno-infinite-recursion -Wno-stringop-overread -o $@ src/*.c -lpthread
$(OUT)/fsfuzz $(OUT)/procfuzz $(OUT)/ttyfuzz $(OUT)/iofuzz: $(OUT)/%: fuzz/%.c | $(OUT)
	$(CC) $(CFLAGS) -o $@ $<
$(OUT)/vfs_%: vfs/vfs_%.c vfs/vfs_t.h | $(OUT)
	$(CC) $(CFLAGS) -w -o $@ $<
$(OUT)/mm%: ../mm/mm%.c | $(OUT)
	$(CC) $(CFLAGS) -w -o $@ $<
$(OUT):
	mkdir -p $@
clean:
	rm -rf $(OUT)
.PHONY: all clean
