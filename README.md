# treeward-shields

Public catalog of verified defensive runtime shields for [Treeward](https://treeward.ai) and Shirudo.

Each directory under `shields/` contains only the defensive mitigation source (eBPF LSM program or Java agent), its `Beefile` packaging manifest, metadata, and documented scope/limitations. Exploit reproducers and lab harnesses are intentionally kept out of this repository.

## Verified shields

| Shield | CVE | Kind | Target | Summary |
| --- | --- | --- | --- | --- |
| [`cve-2026-114938-java-base64`](shields/cve-2026-114938-java-base64/) | `CVE-2026-114938` | `java` | OpenJDK `Base64$Decoder.decode0` | Java agent guarding `decode0` against the x86_64 AVX-512 VBMI tail-underflow shape while preserving normal Base64 decoding. |
| [`cve-2026-109618-php-apache-noexec`](shields/cve-2026-109618-php-apache-noexec/) | `CVE-2026-109618` / `CVE-2026-109619` | `bpf` | Linux `lsm/bprm_check_security` | eBPF LSM shield refusing `execve` from tasks with `comm == "apache2"` (mod_php), preventing the PHP2Shell pre-auth RCE from spawning commands while the application keeps serving. |
| [`cve-2026-123007-nginx-worker-noexec`](shields/cve-2026-123007-nginx-worker-noexec/) | `CVE-2026-123007` | `bpf` | Linux `lsm/bprm_check_security` | eBPF LSM shield refusing `execve` from tasks with `comm == "nginx"`, preventing worker RCE from spawning commands while normal HTTP/2 serving continues. |
| [`cve-2026-31431-alg-splice-block`](shields/cve-2026-31431-alg-splice-block/) | `CVE-2026-31431` | `bpf` | Linux `lsm/socket_sendmsg` | eBPF LSM shield refusing zero-copy splice (`MSG_SPLICE_PAGES`) into `AF_ALG` sockets while preserving ordinary copying `sendmsg`. |
| [`cve-2026-90436-axis-java-noexec`](shields/cve-2026-90436-axis-java-noexec/) | `CVE-2026-90436` | `bpf` | Linux `lsm/bprm_check_security` | eBPF LSM shield refusing `execve` from the Tomcat/Axis JVM (current task or forking group leader `comm == "java"`), blocking SOAP-fault gadget command execution while the servlet keeps serving. |
| [`cve-2026-135736-ffmpeg-deband-coupling`](shields/cve-2026-135736-ffmpeg-deband-coupling/) | `CVE-2026-135736` | `bpf` | uprobe on `libavfilter.so.9:avfilter_process_command` | eBPF uprobe reporting the FFmpeg `deband coupling` command on a chroma-subsampled input (detection; the process still crashes). |
| [`cve-2026-82303-elasticsearch-lz4-bounded`](shields/cve-2026-82303-elasticsearch-lz4-bounded/) | `CVE-2026-82303` | `java` | Elasticsearch `Lz4TransportDecompressor.decodeBlock` | Java agent bounding LZ4 transport block decompression to the block's declared `compressedLength`, so a pre-auth transport frame cannot over-read adjacent heap bytes. |
| [`cve-2026-98432-tcp-ipv4-options-drop`](shields/cve-2026-98432-tcp-ipv4-options-drop/) | `CVE-2026-98432` | `bpf` | XDP `xdp/8` (VM NIC class) | XDP shield dropping inbound IPv4 TCP SYNs that carry IPv4 header options, so the retransmitted-SYN path never reads a freed request-socket options block. |
| [`cve-2026-111497-brotli`](shields/cve-2026-111497-brotli/) | `CVE-2026-111497` | `bpf` | uprobe on `libbrotlidec.so.1.1.0:BrotliDecoderDecompressStream` | eBPF uprobe reporting the invalid literal block-switch state left by the 22-byte trigger in Brotli 1.1.0 (detection; the decoder keeps its vulnerable path). |

## Structure

Each shield directory follows a consistent layout:

- `Beefile` — Shirudo upatch package manifest (`id`, `fixes`, `selector`, `source`).
- `shield.yaml` — machine-readable catalog metadata (CVE, kind, target, limitations).
- `README.md` — what the shield blocks, how it works, build steps, and stated limits.
- Source files — `*.bpf.c` for eBPF LSM shields, or `src/` + `build.sh` for Java agent shields.

## License

Individual shields carry their own SPDX license headers (`BSD-2-Clause` or `GPL-2.0 OR BSD-2-Clause` as required for eBPF).
