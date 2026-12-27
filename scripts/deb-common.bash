# What the packages of the daemon and of the server find out about their programs. build-deb.bash and
# build-server-deb.bash read it, with the programs in `binaries` and a function `fail`. Sets version, machine, arch and
# glibc.
# shellcheck shell=bash disable=SC2034,SC2154

version=$(cargo pkgid -p vigil-core | sed 's/.*[#@]//')
# Debian sorts 0.3.0~rc.1 before 0.3.0, and 0.3.0-rc.1 after it.
version=${version/-/\~}

machine=$(readelf --file-header --wide "${binaries[0]}" | sed -n 's/^ *Machine: *//p')
case ${machine} in
  "Advanced Micro Devices X86-64") arch=amd64 ;;
  AArch64) arch=arm64 ;;
  RISC-V) arch=riscv64 ;;
  *) fail "no Debian architecture is known for '${machine}'." ;;
esac

# control.in names the packages of these libraries.
unknown=$(readelf --dynamic --wide "${binaries[@]}" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p' | sort -u |
  grep -vE '^(libc\.so\.6|libm\.so\.6|libgcc_s\.so\.1|ld-linux.*)$' || true)
[[ -z ${unknown} ]] || fail "the binaries need libraries that the package does not depend on: ${unknown//$'\n'/ }"

# The newest symbol version that is required. The loader accepts a C library without the ones marked WEAK.
glibc=$(readelf --version-info --wide "${binaries[@]}" |
  sed -n 's/.*Name: GLIBC_\([0-9.]*\) *Flags: none.*/\1/p' | sort -uV | tail -n 1)
[[ -n ${glibc} ]] || fail "found no C library version in the binaries."
