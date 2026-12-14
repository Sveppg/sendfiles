CC = gcc
CFLAGS = -std=gnu11 -O2 -Wall -Wextra -Werror -fstack-protector-strong 
LDLIBS = -pthread
COMMON = aes.o poet.o

all: client server
client: client.o $(COMMON)
	$(CC) $(CFLAGS) $^ -o $@ $(LDLIBS)
server: server.o $(COMMON)
	$(CC) $(CFLAGS) $^ -o $@ $(LDLIBS)
%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@
clean:
	rm -f client server *.o
.PHONY: all clean
