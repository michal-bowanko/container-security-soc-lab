# Module 01: Air-Gapped Network Architecture & Hypervisor Isolation

![Ubuntu](https://img.shields.io/badge/OS-Ubuntu_24.04_LTS-E95420?style=flat-square&logo=ubuntu)
![VirtualBox](https://img.shields.io/badge/Hypervisor-Oracle_VirtualBox-blue?style=flat-square&logo=virtualbox)
![Isolation](https://img.shields.io/badge/Network-Air--Gapped_Internal_Bus-red?style=flat-square)
![Status](https://img.shields.io/badge/Status-Operational-brightgreen?style=flat-square)

> **Document Scope:** Hypervisor network segmentation, two-stage air-gap enforcement, out-of-band SSH jump host routing, and virtual machine hardware provisioning for the container security laboratory.

---

## 1. Network Topology & Boundary Enforcement

The laboratory enforces strict Layer 2 and Layer 3 network isolation to prevent vulnerable containers or exploit payloads from reaching external networks or the host workstation. Management traffic and attack simulation traffic are separated across two distinct virtual networks:

![Laboratory Network Architecture](network-architecture.png)

* **Management Plane (`192.168.56.0/24` — Host-Only):** Connects the Windows analyst workstation (`192.168.56.1`) exclusively to the jump host (`attacker-client`). No routing exists between this segment and the target container node.
* **Isolated Lab Plane (`10.10.20.0/24` — `intnet-lab02`):** An internal VirtualBox switch with **no default gateway and no outbound NAT**. All attack traffic and container workloads remain strictly confined inside this bus.

---

## 2. Interface Addressing Schema

| Virtual Machine | Interface | Hypervisor Adapter Mode | IP Allocation | Default Gateway | Network Role |
| :--- | :---: | :--- | :--- | :---: | :--- |
| **`attacker-client`** | `enp0s3` | Host-Only (`vboxnet0`) | `192.168.56.101/24` (DHCP) | *None* | Administrative SSH entry point from Windows Host |
| **`attacker-client`** | `enp0s8` | Internal Network (`intnet-lab02`) | `10.10.20.20/24` (Static) | *None* | Offensive simulation interface & internal SSH hop |
| **`container-soc-node`** | `enp0s3` | NAT *(Disabled post-install)* | *Disabled* | *None* | Temporary provisioning interface (detached for Air-Gap) |
| **`container-soc-node`** | `enp0s8` | Internal Network (`intnet-lab02`) | `10.10.20.10/24` (Static) | *None* | Target Docker host & Falco eBPF telemetry endpoint |

---

## 3. Virtual Machine Hardware Profiles

### 3.1 `container-soc-node` (Target & Telemetry Sensor)
| Specification Parameter | Value / Allocation | Operational Context |
| :--- | :--- | :--- |
| **Guest OS Profile** | Ubuntu Server 24.04.1 LTS (64-bit) | Native kernel support for Falco `modern-bpf` driver |
| **Compute (vCPU)** | **2 Cores** | Handles concurrent container execution and syscall ring-buffer parsing |
| **Base Memory (RAM)** | **4096 MB** | Accommodates Docker Engine daemons, container images, and eBPF maps |
| **Storage Capacity** | **25.00 GB** (VDI, Dynamically Allocated) | Stores container image layers and JSON telemetry logs |
| **Network Controller** | Intel PRO/1000 MT Desktop (`82540EM`) | Single active NIC attached to `intnet-lab02` in production lab state |

### 3.2 `attacker-client` (Jump Host & Adversary Node)
| Specification Parameter | Value / Allocation | Operational Context |
| :--- | :--- | :--- |
| **Guest OS Profile** | Ubuntu Server 24.04.1 LTS (64-bit) | Lightweight CLI environment for SSH pivoting and exploit delivery |
| **Compute (vCPU)** | **1 Core** | Sufficient for network scanning, HTTP payloads, and SSH multiplexing |
| **Base Memory (RAM)** | **1024 MB** | Minimal footprint headless server |
| **Storage Capacity** | **15.00 GB** (VDI, Dynamically Allocated) | Base OS and offensive tooling |
| **Network Controllers** | Dual Intel PRO/1000 MT Desktop | Bridges management SSH access to the isolated lab subnet |

---

## 4. Two-Stage Air-Gap Provisioning Strategy

To install upstream APT packages and container images without exposing a vulnerable runtime environment to the internet, provisioning was split into two phases:

1. **Stage 1 — Online Bootstrap:** `container-soc-node` booted with `Adapter 1` set to `NAT` (`10.0.2.15/24`) solely to fetch official Docker and Falco GPG keys, install packages, and pre-pull local base images (`alpine:latest`, `python:3.11-slim`).
2. **Stage 2 — Air-Gap Enforcement:** After clean shutdown (`sudo poweroff`), `Adapter 1 (NAT)` was unchecked in VirtualBox network settings, leaving `enp0s8` (`10.10.20.10/24`) as the sole physical network interface.

---

## 5. Verification & Connectivity Matrix

### Diagnostic 1: Verify Air-Gap Interface State (`container-soc-node`)
Confirm that no external interface or default route exists on the target server:

```bash
ip -br a
```

**Expected Output:**
```text
lo               UNKNOWN        127.0.0.1/8 ::1/128
enp0s8           UP             10.10.20.10/24 fe80::a00:27ff:feb3:d5fc/64
docker0          DOWN           172.17.0.1/16
```

### Diagnostic 2: Administrative SSH Pivot Chain
Verify end-to-end administrative access from the Windows workstation through `attacker-client` into the air-gapped node:

```bash
# Step 1: Connect from Windows Terminal to Jump Host
ssh michal@192.168.56.101

# Step 2: Pivot from Jump Host to Air-Gapped SOC Node
ssh michal@10.10.20.10
```

---

## 🔗 Official References & Vendor Documentation

- [Oracle VirtualBox Networking Modes Documentation](https://www.virtualbox.org/manual/ch06.html)
- [Ubuntu Server 24.04 LTS Netplan & Network Configuration](https://ubuntu.com/server/docs/configuring-networks)
