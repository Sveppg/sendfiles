
CC = gcc
CFLAGS = -std=gnu11 -O2 -Wall -Wextra -Werror -fstack-protector-strong
LDLIBS = -lsodium -pthread

COMMON = aes.o poet.o

all: client server gen_signkey
client: client.o $(COMMON)
	$(CC) $(CFLAGS) $^ -o $@ $(LDLIBS)
server: server.o $(COMMON)
	$(CC) $(CFLAGS) $^ -o $@ $(LDLIBS)
gen_signkey: gen_signkey.c
	$(CC) $(CFLAGS) $< -o $@ $(LDLIBS)
%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@
client.o server.o: kx.h helper.h poet.h
clean:
	rm -f client server gen_signkey *.o
.PHONY: all clean


# mkdir -p /tmp/poet-client /tmp/poet-server
#
#cp ./client /tmp/poet-client/
#cp ./server /tmp/poet-server/
#
#cp ./server.pk /tmp/poet-client/server.pk 
#cp ./server.sk /tmp/poet-server/server.sk 
#
#echo "Hallo POET Test" > /tmp/poet-client/test.txt
# dann cd in tmp für client und server