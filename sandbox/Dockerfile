# parvsec CTF sandbox - Linux-native execution for untrusted challenge binaries.
#
# Two reasons this exists:
#   1. SAFETY. ctf-solver must never execute an untrusted challenge binary on
#      the host. This gives it somewhere to run one.
#   2. CORRECTNESS. pwn and many rev challenges target Linux glibc. An exploit
#      developed against macOS libc will not transfer, and gdb does not work
#      well on arm64 macOS. Debug here, not on the host.
#
# Build:  docker build -t parvsec-ctf:latest sandbox/
# Run:    docker run --rm -it --network none -v "$PWD:/work" parvsec-ctf:latest
#
# Note --network none. Add networking only for a challenge that genuinely needs
# to reach a remote service, and never give the container host network access.
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

# Core + rev + pwn toolchain. No registry overrides: whatever apt/pip mirror
# this build environment is configured for is what gets used.
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential gcc-multilib g++-multilib \
      gdb gdbserver strace ltrace \
      binutils elfutils patchelf file xxd \
      python3 python3-pip python3-venv python3-dev \
      ruby-full \
      radare2 upx-ucl \
      libssl-dev libffi-dev libgmp-dev \
      curl wget netcat-openbsd socat \
      unzip p7zip-full xz-utils \
      git vim less jq \
      binwalk foremost exiftool steghide \
      tshark sleuthkit \
      qemu-user qemu-user-static \
 && rm -rf /var/lib/apt/lists/*

# Python tooling in a venv (Ubuntu 24.04 is PEP 668 externally-managed too)
ENV VIRTUAL_ENV=/opt/ctf
RUN python3 -m venv "$VIRTUAL_ENV"
ENV PATH="$VIRTUAL_ENV/bin:$PATH"
RUN pip install --no-cache-dir \
      pwntools ROPgadget capstone unicorn keystone-engine \
      pycryptodome sympy gmpy2 z3-solver primefac \
      volatility3 oletools pypdf requests

# pwndbg - the reason to debug in here rather than with lldb on the host
RUN git clone --depth 1 https://github.com/pwndbg/pwndbg /opt/pwndbg \
 && cd /opt/pwndbg && ./setup.sh --update-deps || true

RUN gem install --no-document one_gadget seccomp-tools || true

# glibc debug symbols help enormously on heap challenges
RUN apt-get update && apt-get install -y --no-install-recommends \
      libc6-dbg \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /work
CMD ["/bin/bash"]
