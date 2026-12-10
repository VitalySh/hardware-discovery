# syntax=docker/dockerfile:1
# Builds a tiny live ISO embedding hardware-discovery for linux/amd64 (hybrid BIOS + UEFI)
# or linux/arm64 (UEFI) with a Microsoft-signed UEFI Secure Boot chain (shim-signed +
# signed GRUB + signed Debian kernel & modules).
# Expects a prebuilt static binary (via `make iso`, `make iso-arm64`, or CI).

FROM debian:trixie-slim AS iso-builder

ARG TARGETARCH
ARG BINARY=dist/hardware-discovery-linux-${TARGETARCH}
ARG ISO_NAME=hardware-discovery-linux-${TARGETARCH}.iso

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && \
    if [ "${TARGETARCH}" = "arm64" ]; then \
        ARCH_PKGS="linux-image-arm64 grub-efi-arm64-signed"; \
    else \
        ARCH_PKGS="linux-image-amd64 grub-efi-amd64-signed grub-pc-bin"; \
    fi && \
    apt-get install -y --no-install-recommends \
        busybox-static \
        ca-certificates \
        cpio \
        dosfstools \
        grub-common \
        gzip \
        kmod \
        mtools \
        sbsigntool \
        shim-signed \
        xorriso \
        xz-utils \
        zstd \
        ${ARCH_PKGS} && \
    rm -rf /var/lib/apt/lists/*

# Assemble minimal RAM-only initramfs rootfs.
RUN mkdir -p /rootfs/bin /rootfs/sbin /rootfs/usr/bin /rootfs/usr/sbin \
             /rootfs/etc/udhcpc /rootfs/etc/ssl/certs /rootfs/lib/modules \
             /rootfs/proc /rootfs/sys /rootfs/dev /rootfs/run /rootfs/tmp

# Install static busybox and create symlinks for all built-in applets.
RUN cp /bin/busybox /rootfs/bin/busybox && \
    chmod 0755 /rootfs/bin/busybox && \
    /rootfs/bin/busybox --list | while read -r cmd; do \
        [ "$cmd" = "busybox" ] && continue; \
        ln -sf /bin/busybox "/rootfs/bin/${cmd}"; \
    done

# Copy CA certificates so HTTPS registry/direct uploads work out of the box.
RUN cp /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/ca-certificates.crt

# Copy hardware-discovery-relevant kernel modules + all transitive dependencies from modules.dep.
# Decompress .ko.xz/.ko.zst so busybox modprobe can load them while preserving appended kernel signatures.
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
    find "/rootfs/lib/modules/${KVER}" -name '*.ko.xz' -exec xz -d {} + && \
    find "/rootfs/lib/modules/${KVER}" -name '*.ko.zst' -exec zstd -d --rm {} + && \
    depmod -b /rootfs "${KVER}"

# Embed hardware-discovery static binary and init scripts.
COPY ${BINARY} /rootfs/usr/bin/hardware-discovery
COPY iso/init /rootfs/init
COPY iso/udhcpc.script /rootfs/etc/udhcpc/default.script
RUN chmod 0755 /rootfs/usr/bin/hardware-discovery /rootfs/init /rootfs/etc/udhcpc/default.script

# Pack initramfs and stage signed kernel + signed UEFI shim/GRUB binaries.
# Note: Debian's signed CD GRUB (gcdx64.efi.signed / gcdaa64.efi.signed) locates the ISO root
# by searching for /.disk/info and then loads /boot/grub/grub.cfg.
RUN mkdir -p /iso/boot/grub /iso/.disk /iso/EFI/BOOT && \
    echo "hardware-discovery live ISO (${TARGETARCH})" > /iso/.disk/info && \
    cp /boot/vmlinuz-* /iso/boot/vmlinuz && \
    (cd /rootfs && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -9 > /iso/boot/initramfs.cpio.gz) && \
    if [ "${TARGETARCH}" = "arm64" ]; then \
        cp /usr/lib/shim/shimaa64.efi.signed /iso/EFI/BOOT/BOOTAA64.EFI && \
        cp /usr/lib/grub/arm64-efi-signed/gcdaa64.efi.signed /iso/EFI/BOOT/grubaa64.efi && \
        if [ -f /usr/lib/shim/mmaa64.efi.signed ]; then \
            cp /usr/lib/shim/mmaa64.efi.signed /iso/EFI/BOOT/mmaa64.efi; \
        fi; \
    else \
        cp /usr/lib/shim/shimx64.efi.signed /iso/EFI/BOOT/BOOTX64.EFI && \
        cp /usr/lib/grub/x86_64-efi-signed/gcdx64.efi.signed /iso/EFI/BOOT/grubx64.efi && \
        if [ -f /usr/lib/shim/mmx64.efi.signed ]; then \
            cp /usr/lib/shim/mmx64.efi.signed /iso/EFI/BOOT/mmx64.efi; \
        fi; \
    fi

COPY iso/grub.cfg /tmp/grub-amd64.cfg
COPY iso/grub-arm64.cfg /tmp/grub-arm64.cfg
RUN if [ "${TARGETARCH}" = "arm64" ]; then \
        cp /tmp/grub-arm64.cfg /iso/boot/grub/grub.cfg; \
    else \
        cp /tmp/grub-amd64.cfg /iso/boot/grub/grub.cfg; \
    fi

# Optional: additionally sign kernel and EFI binaries with a custom MOK/DB key if Docker build secrets
# sign_key and sign_cert are provided (for hosts that removed Microsoft UEFI CA keys).
RUN --mount=type=secret,id=sign_key,required=false \
    --mount=type=secret,id=sign_cert,required=false \
    if [ -f /run/secrets/sign_key ] && [ -f /run/secrets/sign_cert ]; then \
        for efi in /iso/boot/vmlinuz /iso/EFI/BOOT/*.EFI /iso/EFI/BOOT/*.efi; do \
            [ -f "$efi" ] || continue; \
            sbsign --key /run/secrets/sign_key --cert /run/secrets/sign_cert \
                --output "${efi}.signed" "$efi" && \
            mv "${efi}.signed" "$efi"; \
        done; \
    fi

# Build FAT16 EFI System Partition image, BIOS hybrid image (amd64), bootable ISO,
# and export direct PXE/iPXE netboot artifacts.
RUN mkdir -p /out && \
    dd if=/dev/zero of=/iso/boot/grub/efi.img bs=1M count=16 && \
    mkfs.vfat -F 16 -n "EFIBOOT" /iso/boot/grub/efi.img && \
    mmd -i /iso/boot/grub/efi.img ::/EFI ::/EFI/BOOT && \
    mcopy -i /iso/boot/grub/efi.img /iso/EFI/BOOT/* ::/EFI/BOOT/ && \
    if [ "${TARGETARCH}" = "arm64" ]; then \
        xorriso -as mkisofs \
            -r -V "HW_DISCOVERY" \
            -J -joliet-long \
            -e boot/grub/efi.img \
            -no-emul-boot \
            -append_partition 2 0xef /iso/boot/grub/efi.img \
            -appended_part_as_gpt \
            -o "/out/${ISO_NAME}" /iso; \
    else \
        grub-mkimage -O i386-pc -o /tmp/core.img -p /boot/grub \
            biosdisk iso9660 part_msdos part_gpt search search_fs_file normal configfile linux ls echo serial terminfo at_keyboard && \
        cat /usr/lib/grub/i386-pc/cdboot.img /tmp/core.img > /iso/boot/grub/bios.img && \
        xorriso -as mkisofs \
            -r -V "HW_DISCOVERY" \
            -J -joliet-long \
            -isohybrid-mbr /usr/lib/grub/i386-pc/boot_hybrid.img \
            -b boot/grub/bios.img \
            -no-emul-boot -boot-load-size 4 -boot-info-table \
            --grub2-boot-info \
            -eltorito-alt-boot \
            -e boot/grub/efi.img \
            -no-emul-boot \
            -isohybrid-gpt-basdat \
            -o "/out/${ISO_NAME}" /iso; \
    fi && \
    cp /iso/boot/vmlinuz "/out/hardware-discovery-vmlinuz-linux-${TARGETARCH}" && \
    cp /iso/boot/initramfs.cpio.gz "/out/hardware-discovery-initramfs-linux-${TARGETARCH}.cpio.gz"

FROM scratch AS export
COPY --from=iso-builder /out/ /
