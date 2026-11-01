# Desktop (Linux / WSL / macOS) build of the protocol for testing before flashing.
# 1) Build mbedTLS 3.6 once:
#      git clone --depth 1 --branch v3.6.2 https://github.com/Mbed-TLS/mbedtls.git ~/mbedtls
#      cd ~/mbedtls && git submodule update --init && make -j lib
# 2) From this folder:  make MBEDTLS=~/mbedtls   then   make test
MBEDTLS ?= $(HOME)/mbedtls
CC      ?= gcc
CFLAGS  += -Wall -Wextra -O2 -I../components/lwhs/include -I../apps/node/main -I$(MBEDTLS)/include
LIBS     = -L$(MBEDTLS)/library -lmbedtls -lmbedx509 -lmbedcrypto
CORE     = ../components/lwhs/lwhs_crypto.c ../components/lwhs/lwhs_handshake.c \
           ../components/lwhs/lwhs_record.c ../components/lwhs/lwhs_platform_posix.c

all: test_vectors linux_node linux_tls

test_vectors: test_vectors.c $(CORE)
	$(CC) $(CFLAGS) $^ $(LIBS) -o $@
linux_node: linux_node.c $(CORE)
	$(CC) $(CFLAGS) $^ $(LIBS) -o $@
linux_tls: linux_tls.c ../apps/node/main/tls_modes.c $(CORE)
	$(CC) $(CFLAGS) $^ $(LIBS) -o $@

test: all
	./test_vectors
	python3 ../python/lwhs_ref.py vectors > /dev/null && echo "python vectors OK"

clean:
	rm -f test_vectors linux_node linux_tls bench_linux
.PHONY: all test clean

# Review 2 desktop benchmark: 205 handshakes per mode (first 5 are warm-up)
bench_linux: bench_linux.c ../apps/node/main/tls_modes.c $(CORE)
	$(CC) $(CFLAGS) $^ $(LIBS) -Wl,--wrap=calloc -Wl,--wrap=free -o $@
bench: bench_linux
	mkdir -p ../results/desktop
	cd ../apps/node/main/certs && for m in ours tls_psk tls_cert; do \
	    ../../../../tests/bench_linux $$m 205 > ../../../../results/desktop/$$m.csv; \
	    echo "$$m done"; done
