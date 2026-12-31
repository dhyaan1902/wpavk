CC         ?= gcc
GLSLC      ?= glslc
XXD        ?= xxd
LOCAL_SIZE ?= 256
PREFIX     ?= $(HOME)/.local
CFLAGS     = -O3 -Wall -Wextra -DLOCAL_SIZE=$(LOCAL_SIZE)u
LDFLAGS    = -lvulkan

all: wpavk

pbkdf2.spv: pbkdf2.comp
	$(GLSLC) --target-env=vulkan1.2 -O pbkdf2.comp -o pbkdf2.spv

pbkdf2_spv.h: pbkdf2.spv
	$(XXD) -i pbkdf2.spv > pbkdf2_spv.h

wpavk: main.c sha1_cpu.h hc22000.h cli_utils.h pbkdf2_spv.h
	$(CC) $(CFLAGS) main.c -o wpavk $(LDFLAGS)

install: wpavk
	install -Dm755 wpavk $(PREFIX)/bin/wpavk

uninstall:
	rm -f $(PREFIX)/bin/wpavk

clean:
	rm -f wpavk gpu-pbkdf2 pbkdf2.spv pbkdf2_spv.h

.PHONY: all install uninstall clean
