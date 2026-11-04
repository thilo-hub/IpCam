# Dockerfile – Buildroot builder (Ubuntu 22.04)

FROM ubuntu:22.04

# Avoid interactive prompts during apt
ENV DEBIAN_FRONTEND=noninteractive

# Install base build tools + some extras for embedded work
RUN apt update && \
    apt install -y \
        build-essential \
        git \
        make \
        wget \
        unzip \
        bc \
        rsync \
        bison \
        flex \
        libssl-dev \
        libncurses-dev \
        python3 \
        python3-dev \
        python3-setuptools \
        python3-pip \
        liblz-dev \
        bzip2 \
        xz-utils \
        cpio \
        libelf-dev \
        libunwind-dev \
	file \
	vim-tiny

RUN rm -rf /var/lib/apt/lists/*


# Add a user for unprivileged builds (optional, but cleaner)
RUN useradd -m -s /bin/bash buildroot
USER buildroot
WORKDIR /home/buildroot

# Volume for the Buildroot tree (you’ll bind-mount it at runtime)
VOLUME ["/home/buildroot/buildroot"]
# internal directory where buildroot will write
RUN mkdir -p /home/buildroot/output && \
    chown buildroot:buildroot /home/buildroot/output

# important: create the volume dir *before* giving USER
VOLUME ["/home/buildroot/output"]


# Optional: set up PATH via env so it’s ready when you enter
ENV PATH="/home/buildroot/bin:$PATH"

# Default command: drop into a shell so you can run `make` interactively
CMD ["bash"]
