#!/bin/sh
docker run -it --rm --volume ../buildroot-2026.02:/home/buildroot/buildroot --volume buildroot-output:/home/buildroot/output --name buildroot1 buildroot-builder
