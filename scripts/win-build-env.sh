#!/bin/bash
# Reproducible build environment for open-cisco-zta-win.
#
# Why this file exists
# --------------------
# rustup's `stable-x86_64-pc-windows-gnu` toolchain on this machine is
# *incomplete*: its bundled gcc reports
#     --sysroot=/c/buildroot/x86_64-1420-posix-seh-msvcrt-rt_v12-rev2/mingw64
# and that directory does not exist. So the compiler starts but cannot link,
# and `ring` / `openssl-sys` fail in their build scripts. Nothing in
# target/ had ever been produced on this host.
#
# The fix is a real mingw-w64 tree unpacked from MSYS2 packages under
# C:\mingw\root\mingw64, kept outside the repo so it survives `cargo clean`.
#
# Usage:
#     source scripts/win-build-env.sh
#     cargo check          # or: cargo test / cargo build --release
#
# Rebuilding C:\mingw from scratch, if it is ever lost:
#     cd /c/mingw
#     for f in *-any.pkg.tar.zst; do "$(cygpath 'C:\Windows\System32\tar.exe')" -xf "$f" -C root; done
#     # packages needed (MSYS2 mirror: /msys2/mingw/mingw64/):
#     #   gcc-14.2.0-3            <- must match the rustup toolchain's gcc 14.2.0
#     #   binutils-2.44-1         <- must match the assembler gcc was built against
#     #   crt-git-* / headers-git-* / winpthreads-* / libwinpthread-*
#     #   mpfr / mpc / isl / gmp / zlib / zstd / libiconv / gettext-runtime
#     #   openssl-4.1.1-2         <- provides libssl, libcrypto, openssl/*.h and *.pc
#     # Plus two DLLs rustup ships that MSYS2 puts elsewhere:
#     #   libwinpthread-1.dll, libgcc_s_seh-1.dll  -> from the rustup toolchain bin/
#     # And one generated stub:
#     #   x86_64-w64-mingw32/lib/default-manifest.o  -> `gcc -c` on an empty .c
#     #      (gcc's %endfile spec passes `default-manifest.o` to ld unconditionally,
#     #       even though the spec spells it `if-exists`; an empty COFF object is fine)

MINGW_ROOT="/c/mingw/root/mingw64"

if [ ! -x "$MINGW_ROOT/bin/gcc.exe" ]; then
    echo "win-build-env: $MINGW_ROOT/bin/gcc.exe missing -- see header of $0" >&2
    return 1 2>/dev/null || exit 1
fi

export PATH="$MINGW_ROOT/bin:/c/Users/Administrator/.cargo/bin:$PATH"

# openssl-sys looks for pkg-config first and gives up if it is absent. We have
# the .pc files but no pkg-config binary, so point it straight at the tree.
export OPENSSL_DIR="C:/mingw/root/mingw64"

# Keep rustc from probing for a linker it cannot use; it must find ours.
export CC="$MINGW_ROOT/bin/gcc.exe"
export AR="$MINGW_ROOT/bin/ar.exe"

echo "win-build-env: gcc = $(gcc --version 2>/dev/null | head -1)"
echo "win-build-env: OPENSSL_DIR = $OPENSSL_DIR"
