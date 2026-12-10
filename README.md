# hardware-discovery

A single-binary, zero-CGO, zero-`exec` Go hardware discovery agent that collects a unified, normalized hardware manifest (`schema_version: "3.0"`) and raw firmware/OS telemetry bundle from **Linux**, **macOS**, and **Windows** to drive unattended provisioning of any target operating system.

## Features

- **Unified Canonical Manifest**: Normalized hardware inventory (system/firmware, CPU/ISA level, memory/DIMMs, SMBIOS, NUMA, PCI, USB, GPUs, block devices + raw GPT/MBR/FS probing, mounts, NVMe, FC, NICs + network context, RDMA, IPMI/BMC, power supplies, thermal zones, sensors).
- **Offline PCI/USB Enrichment**: Embeds `data/pci.ids.gz` and `data/usb.ids.gz` via `go:embed`, synthesizing Linux `modalias` and Windows PnP Hardware IDs (`PCI\VEN_...`, `USB\VID_...`).
- **Four Delivery Modes**: `local`, `registry`, `direct`, and `serve` (ephemeral pull HTTP server with Bearer authentication and `POST /done` shutdown).
- **Bare-Metal / PXE Friendly**: Configurable via environment variables or Linux `/proc/cmdline` kernel parameters.

## Configuration

| Environment Variable | `/proc/cmdline` Key | Default | Description |
|---|---|---|---|
| `DISCOVERY_MODE` | `discovery.mode` | `auto` | `auto`, `local`, `registry`, `direct`, or `serve` |
| `DISCOVERY_URL` | `discovery.url` | *(empty)* | Target endpoint for `registry` or `direct` mode |
| `DISCOVERY_METHOD` | `discovery.method` | `PUT` | HTTP method for `direct` mode (`PUT` or `POST`) |
| `DISCOVERY_TOKEN` | `discovery.token` | *(empty)* | Bearer token for push uploads and `serve` mode auth |
| `DISCOVERY_CA_CERT` | `discovery.ca_cert` | *(empty)* | Path to PEM CA certificate bundle for TLS verification |
| `DISCOVERY_INSECURE` | `discovery.insecure` | `false` | Skip TLS certificate verification (`1` or `true`) |
| `DISCOVERY_OUTPUT` | `discovery.output` | `<tmp>/hw-discovery` (in `local` mode) | Local output directory for manifest, bundle, and `.sha256` |
| `DISCOVERY_LISTEN` | `discovery.listen` | `:8080` (in `serve` mode) | Listen address for `serve` mode |

## Usage

```bash
# Local mode (writes <host>-manifest.json, <host>-bundle.tar.gz, .sha256)
DISCOVERY_MODE=local DISCOVERY_OUTPUT=./out ./hardware-discovery

# Serve mode (ephemeral pull server with Bearer auth)
DISCOVERY_MODE=serve DISCOVERY_TOKEN=secret DISCOVERY_LISTEN=127.0.0.1:8080 ./hardware-discovery

# Registry mode (POST manifest -> PUT bundle)
DISCOVERY_MODE=registry DISCOVERY_URL=https://provisioner.local/api/discover DISCOVERY_TOKEN=secret ./hardware-discovery
```

## Build & Test

```bash
make test
make build
make build-all
make iso       # builds dist/hardware-discovery-linux-amd64.iso (hybrid BIOS + UEFI)
make iso-arm64 # builds dist/hardware-discovery-linux-arm64.iso (UEFI)
make iso-all   # builds both amd64 and arm64 ISOs
```

## Live Discovery ISO

`make iso` and `make iso-arm64` build tiny, RAM-only live ISOs (`dist/hardware-discovery-linux-amd64.iso` for hybrid BIOS + UEFI `x86_64`, and `dist/hardware-discovery-linux-arm64.iso` for UEFI `arm64`) embedding `hardware-discovery`, Debian signed kernel & hardware/NIC/storage/TPM/IPMI modules, `shim-signed` + signed GRUB, and DHCP networking. Because they run entirely from initramfs, all local disks remain unmounted and ready for discovery or subsequent unattended provisioning.

- **Default behavior**: Obtains DHCP (preferring the PXE `BOOTIF=` interface when present) and starts `hardware-discovery` in `serve` mode on `:8080` with an auto-generated one-time Bearer token printed to the console (exposing `/manifest.json`, `/bundle.tar.gz`, `/bundle.tar.gz.sha256`, and `POST /done`).
- **Security notes**:
  - Sensitive parameters (`discovery.token`, `token`, `password`, `secret`, `apikey`) are automatically redacted before archiving `raw/proc/cmdline` and `raw/kmsg.txt`.
  - After discovery completes, the ISO idles safely without dropping to a root shell unless `discovery.shell=1` is passed.
  - The ISO boots out-of-the-box with UEFI Secure Boot enabled using a Microsoft-signed `shim` (`shim-signed`), Debian-signed GRUB (`gcdx64.efi.signed` / `gcdaa64.efi.signed`), and Debian-signed kernel & kernel modules.
- **Kernel boot parameters** (editable in GRUB or passed via PXE/iPXE):
  - All `discovery.*` parameters from the table above (`discovery.mode=registry`, `discovery.url=...`, `discovery.token=...`, etc.)
  - `discovery.no_auth=1` — disable auto-generated Bearer token in default `serve` mode (lab/QEMU convenience only)
  - `discovery.poweroff=1` — power off cleanly after discovery completes
  - `discovery.reboot=1` — reboot after discovery completes
  - `discovery.shell=1` — drop to an interactive rescue shell after discovery

### Direct PXE / iPXE Netboot

`make iso` and `make iso-arm64` also export standalone `hardware-discovery-vmlinuz-linux-<arch>` and `hardware-discovery-initramfs-linux-<arch>.cpio.gz` into `dist/` (and GitHub Releases) for direct HTTP/iPXE booting without mounting an ISO:

```ipxe
#!ipxe
set base https://provisioner.local/discovery
kernel ${base}/hardware-discovery-vmlinuz-linux-amd64 \
  console=tty0 console=ttyS0,115200n8 \
  BOOTIF=01-${net0/mac:hexhyp} \
  discovery.mode=registry \
  discovery.url=https://provisioner.local/api/discover \
  discovery.token=${discovery_token} \
  discovery.poweroff=1
initrd ${base}/hardware-discovery-initramfs-linux-amd64.cpio.gz
boot
```

### Optional Custom-Key UEFI Secure Boot Signing

For environments enrolling custom MOK/DB keys (without the Microsoft UEFI CA), sign the standalone PXE/iPXE kernel with [scripts/sign-efi.sh](scripts/sign-efi.sh) (`sbsign`), or pass BuildKit secrets when building the ISO to also sign `vmlinuz` and the ISO EFI bootloaders (`BOOTX64.EFI`/`BOOTAA64.EFI` and `grubx64.efi`/`grubaa64.efi`):

```bash
# Sign standalone PXE/iPXE kernel
scripts/sign-efi.sh dist/hardware-discovery-vmlinuz-linux-amd64 db.key db.crt

# Or sign the kernel inside the ISO at build time
docker build --platform=linux/amd64 \
  --secret id=sign_key,src=db.key --secret id=sign_cert,src=db.crt \
  --output type=local,dest=dist -f iso/Dockerfile .
```

### Quick Test in QEMU

```bash
# x86_64 (BIOS/UEFI)
qemu-system-x86_64 -m 512M -cdrom dist/hardware-discovery-linux-amd64.iso \
  -netdev user,id=net0,hostfwd=tcp::8080-:8080 -device virtio-net-pci,netdev=net0 \
  -nographic

# arm64 (UEFI, e.g. on macOS with Homebrew qemu)
qemu-system-aarch64 -M virt -cpu cortex-a57 -m 512M \
  -bios /opt/homebrew/share/qemu/edk2-aarch64-code.fd \
  -cdrom dist/hardware-discovery-linux-arm64.iso \
  -netdev user,id=net0,hostfwd=tcp::8080-:8080 -device virtio-net-pci,netdev=net0 \
  -nographic
```
