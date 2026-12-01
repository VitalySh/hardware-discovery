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
```
