# syntax=docker/dockerfile:1
# Builds a tiny live ISO embedding hardware-discovery for linux/amd64 (hybrid BIOS + UEFI)
# or linux/arm64 (UEFI). Expects a prebuilt static binary (via `make iso`, `make iso-arm64`, or CI).

FROM alpine:3.24.4 AS iso-builder

ARG TARGETARCH
ARG BINARY=dist/hardware-discovery-linux-${TARGETARCH}
ARG ISO_NAME=hardware-discovery-linux-${TARGETARCH}.iso

RUN apk add --no-cache \
        busybox-static \
        ca-certificates \
        cpio \
        gzip \
        kmod \
        mtools \
        xorriso && \
    GRUB_EXTRA=""; \
    if [ "${TARGETARCH}" = "amd64" ]; then GRUB_EXTRA="grub-bios"; fi; \
    apk add --no-cache --no-scripts \
        linux-lts \
        grub \
        grub-efi \
        ${GRUB_EXTRA}

# Assemble minimal RAM-only initramfs rootfs.
RUN mkdir -p /rootfs/bin /rootfs/sbin /rootfs/usr/bin /rootfs/usr/sbin \
             /rootfs/etc/udhcpc /rootfs/etc/ssl/certs /rootfs/lib/modules \
             /rootfs/proc /rootfs/sys /rootfs/dev /rootfs/run /rootfs/tmp

# Install static busybox and create symlinks for all built-in applets.
RUN cp /bin/busybox.static /rootfs/bin/busybox && \
    chmod 0755 /rootfs/bin/busybox && \
    /rootfs/bin/busybox --list | while read -r cmd; do \
        [ "$cmd" = "busybox" ] && continue; \
        ln -sf /bin/busybox "/rootfs/bin/${cmd}"; \
    done

# Copy CA certificates so HTTPS registry/direct uploads work out of the box.
RUN cp /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/ca-certificates.crt

# Copy hardware-discovery-relevant kernel modules + all transitive dependencies from modules.dep.
RUN KVER=$(ls /lib/modules | head -n 1) && \
    depmod "${KVER}" && \
    mkdir -p "/rootfs/lib/modules/${KVER}/kernel/drivers/net" && \
    cp "/lib/modules/${KVER}/modules.order" "/rootfs/lib/modules/${KVER}/" 2>/dev/null || true && \
    cp "/lib/modules/${KVER}/modules.builtin" "/rootfs/lib/modules/${KVER}/" 2>/dev/null || true && \
    cp -a "/lib/modules/${KVER}/kernel/drivers/net/"*.ko* "/rootfs/lib/modules/${KVER}/kernel/drivers/net/" 2>/dev/null || true && \
    for dir in \
        drivers/ata drivers/block drivers/char/ipmi drivers/char/tpm \
        drivers/hwmon drivers/i2c drivers/infiniband drivers/md \
        drivers/message drivers/mmc drivers/net/ethernet drivers/net/phy \
        drivers/net/mdio drivers/net/pcs drivers/net/bonding \
        drivers/net/vmxnet3 drivers/net/hyperv \
        drivers/nvme drivers/pci drivers/scsi \
        drivers/usb/host drivers/usb/storage drivers/virtio \
        drivers/firmware/efi net/packet net/8021q; do \
        if [ -d "/lib/modules/${KVER}/kernel/${dir}" ]; then \
            mkdir -p "/rootfs/lib/modules/${KVER}/kernel/$(dirname "${dir}")" && \
            cp -a "/lib/modules/${KVER}/kernel/${dir}" "/rootfs/lib/modules/${KVER}/kernel/${dir}"; \
        fi; \
    done && \
    cd "/lib/modules/${KVER}" && \
    find "/rootfs/lib/modules/${KVER}/kernel" -name '*.ko*' | \
        sed "s|^/rootfs/lib/modules/${KVER}/||" | \
        awk 'NR==FNR{want[$0]=1; next} {sub(/:$/,"",$1); if (want[$1]) for(i=2;i<=NF;i++) print $i}' - modules.dep | \
        sort -u | while read -r dep; do \
            if [ -f "$dep" ] && [ ! -f "/rootfs/lib/modules/${KVER}/${dep}" ]; then \
                mkdir -p "/rootfs/lib/modules/${KVER}/$(dirname "$dep")" && \
                cp -a "$dep" "/rootfs/lib/modules/${KVER}/${dep}"; \
            fi; \
        done && \
    depmod -b /rootfs "${KVER}"

# Embed hardware-discovery static binary and init scripts.
COPY ${BINARY} /rootfs/usr/bin/hardware-discovery
COPY iso/init /rootfs/init
COPY iso/udhcpc.script /rootfs/etc/udhcpc/default.script
RUN chmod 0755 /rootfs/usr/bin/hardware-discovery /rootfs/init /rootfs/etc/udhcpc/default.script

# Pack initramfs.
RUN mkdir -p /iso/boot/grub && \
    cp /boot/vmlinuz-lts /iso/boot/vmlinuz && \
    (cd /rootfs && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -9 > /iso/boot/initramfs.cpio.gz)

COPY iso/grub.cfg /tmp/grub-amd64.cfg
COPY iso/grub-arm64.cfg /tmp/grub-arm64.cfg
RUN if [ "${TARGETARCH}" = "arm64" ]; then \
        cp /tmp/grub-arm64.cfg /iso/boot/grub/grub.cfg; \
    else \
        cp /tmp/grub-amd64.cfg /iso/boot/grub/grub.cfg; \
    fi

# Optional: sign kernel with a custom MOK/DB key if Docker build secrets sign_key and sign_cert are provided.
RUN --mount=type=secret,id=sign_key,required=false \
    --mount=type=secret,id=sign_cert,required=false \
    if [ -f /run/secrets/sign_key ] && [ -f /run/secrets/sign_cert ]; then \
        apk add --no-cache sbsigntool && \
        sbsign --key /run/secrets/sign_key --cert /run/secrets/sign_cert \
            --output /iso/boot/vmlinuz.signed /iso/boot/vmlinuz && \
        mv /iso/boot/vmlinuz.signed /iso/boot/vmlinuz; \
    fi

# Build bootable ISO (hybrid BIOS+UEFI on amd64, UEFI on arm64) and export direct PXE/iPXE netboot artifacts.
RUN mkdir -p /out && \
    grub-mkrescue -o "/out/${ISO_NAME}" /iso && \
    cp /iso/boot/vmlinuz "/out/hardware-discovery-vmlinuz-linux-${TARGETARCH}" && \
    cp /iso/boot/initramfs.cpio.gz "/out/hardware-discovery-initramfs-linux-${TARGETARCH}.cpio.gz"

FROM scratch AS export
COPY --from=iso-builder /out/ /
