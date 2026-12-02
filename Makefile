CC ?= gcc
CFLAGS ?= -Wall -Wextra -Iinclude -c

all: frame_decoder.o session_store.o

frame_decoder.o: src/frame_decoder.c include/netproto.h
	$(CC) $(CFLAGS) src/frame_decoder.c -o frame_decoder.o

session_store.o: src/session_store.c include/netproto.h
	$(CC) $(CFLAGS) src/session_store.c -o session_store.o

clean:
	rm -f *.o
