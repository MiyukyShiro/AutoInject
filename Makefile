PS5_PAYLOAD_SDK ?= /opt/ps5-payload-sdk
include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk

ELF := autoinject.elf
CFLAGS := -Wall -Werror -O2

all: $(ELF)

$(ELF): main.c json.c update.c unpack.c download.c builtin_menus.h icon0.png
	$(CC) $(CFLAGS) -o $@ main.c -lpthread

clean:
	rm -f $(ELF)
