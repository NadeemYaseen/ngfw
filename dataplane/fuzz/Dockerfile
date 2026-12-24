# libFuzzer targets for the Gencore VPP plugins (SEC-03; gdpi's metadata extractors, DPI-08), with clang, ASan and UBSan. nDPI is
# the pinned version (dataplane/VERSIONS), built static with the same sanitizers so its
# dissectors are checked too. Run with dataplane/fuzz/run.sh.
FROM debian:trixie
ARG NDPI_TAG
ARG NDPI_REPO
RUN apt-get update && apt-get install -y --no-install-recommends \
      clang llvm libclang-rt-dev build-essential autoconf automake libtool pkg-config git ca-certificates python3 libssl-dev \
 && rm -rf /var/lib/apt/lists/*
ENV CC=clang
# Alignment is not checked: nDPI reads packet fields with unaligned loads throughout, which
# x86-64 (the only appliance target) does in hardware; every other UBSan check aborts.
ENV SAN="-fsanitize=address,undefined -fno-sanitize=alignment -fno-sanitize-recover=undefined -fno-omit-frame-pointer -g -O1"
RUN git clone --depth 1 --branch "$NDPI_TAG" "$NDPI_REPO" /src/nDPI \
 && cd /src/nDPI \
 && ./autogen.sh --with-only-libndpi >/dev/null \
 && CFLAGS="$SAN -fsanitize=fuzzer-no-link" LDFLAGS="-fsanitize=address,undefined" ./configure --with-only-libndpi --disable-shared >/dev/null \
 && CFLAGS="$SAN -fsanitize=fuzzer-no-link" make -j"$(nproc)" -C src/lib >/dev/null \
 && nm src/lib/libndpi.a | grep -q __sanitizer_cov
COPY plugins/gdpi/urldb.h plugins/gdpi/pkt.h plugins/gdpi/meta.h plugins/gdpi/meta.c /src/inc/gdpi/
COPY fuzz/ /src/fuzz/
RUN mkdir -p /out && cd /src/fuzz \
 && for t in fuzz_url_lookup fuzz_url_db; do \
      clang $SAN -fsanitize=fuzzer -I/src/inc -o /out/$t $t.c || exit 1; done \
 && clang $SAN -fsanitize=fuzzer -I/src/inc -o /out/fuzz_gdpi_meta fuzz_gdpi_meta.c /src/inc/gdpi/meta.c -lcrypto \
 && ln -s /src/nDPI/src/include /src/inc/ndpi \
 && clang $SAN -fsanitize=fuzzer -I/src/inc -o /out/fuzz_gdpi_ndpi fuzz_gdpi_ndpi.c \
      /src/nDPI/src/lib/libndpi.a -lm -lpthread \
 && python3 seeds.py /out/seeds
