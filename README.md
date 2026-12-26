# treeward-shields

Public catalog of verified defensive runtime shields for [Treeward](https://treeward.ai) and Shirudo.

Each directory under `shields/` contains the defensive mitigation source (eBPF LSM, uprobe or XDP program, or Java agent), its `Beefile` packaging manifest, metadata, and documented scope/limitations. Where the before/after was validated in the lab, the entry also carries a self-contained `recipe/` — installer, reproducer, build script, signed artifact and the recorded transcripts — so the result can be reproduced without the control plane.

## Coverage labels

`Kind` is only the mechanism (`bpf`, `java`); it says nothing about how much the shield actually prevents. Read the **Coverage** column:

- **`full`** — the documented vulnerable path cannot be reached while the shield is loaded (for the stated target).
- **`mitigation`** — the trigger or the follow-on action is removed, but the underlying bug remains; the vendor fix is still required.
- **`detection`** — the shield observes the attack (alert + pinned counter) but does not change what the vulnerable code does. The fix is what stops it.

## Verified shields

| Shield | CVE | Kind | Coverage | Target | Summary |
| --- | --- | --- | --- | --- | --- |
| [`cve-2026-114938-java-base64`](shields/cve-2026-114938-java-base64/) | `CVE-2026-114938` | `java` | `full` | OpenJDK `Base64$Decoder.decode0` | Java agent guarding `decode0` against the x86_64 AVX-512 VBMI tail-underflow shape while preserving normal Base64 decoding. |
| [`cve-2026-109618-php-apache-noexec`](shields/cve-2026-109618-php-apache-noexec/) | `CVE-2026-109618` / `CVE-2026-109619` | `bpf` | `mitigation` | Linux `lsm/bprm_check_security` | eBPF LSM shield refusing `execve` from tasks with `comm == "apache2"` (mod_php), preventing the PHP2Shell pre-auth RCE from spawning commands while the application keeps serving. |
| [`cve-2026-123007-nginx-worker-noexec`](shields/cve-2026-123007-nginx-worker-noexec/) | `CVE-2026-123007` | `bpf` | `mitigation` | Linux `lsm/bprm_check_security` | eBPF LSM shield refusing `execve` from tasks with `comm == "nginx"`, preventing worker RCE from spawning commands while normal HTTP/2 serving continues. |
| [`cve-2026-31431-alg-splice-block`](shields/cve-2026-31431-alg-splice-block/) | `CVE-2026-31431` | `bpf` | `mitigation` | Linux `lsm/socket_sendmsg` | eBPF LSM shield refusing zero-copy splice (`MSG_SPLICE_PAGES`) into `AF_ALG` sockets while preserving ordinary copying `sendmsg`. |
| [`cve-2026-90436-axis-java-noexec`](shields/cve-2026-90436-axis-java-noexec/) | `CVE-2026-90436` | `bpf` | `mitigation` | Linux `lsm/bprm_check_security` | eBPF LSM shield refusing `execve` from the Tomcat/Axis JVM (current task or forking group leader `comm == "java"`), blocking SOAP-fault gadget command execution while the servlet keeps serving. |
| [`cve-2026-135736-ffmpeg-deband-coupling`](shields/cve-2026-135736-ffmpeg-deband-coupling/) | `CVE-2026-135736` | `bpf` | `detection` | uprobe on `libavfilter.so.9:avfilter_process_command` | eBPF uprobe reporting the FFmpeg `deband coupling` command on a chroma-subsampled input (detection; the process still crashes). |
| [`cve-2026-82303-elasticsearch-lz4-bounded`](shields/cve-2026-82303-elasticsearch-lz4-bounded/) | `CVE-2026-82303` | `java` | `full` | Elasticsearch `Lz4TransportDecompressor.decodeBlock` | Java agent bounding LZ4 transport block decompression to the block's declared `compressedLength`, so a pre-auth transport frame cannot over-read adjacent heap bytes. |
| [`cve-2026-98432-tcp-ipv4-options-drop`](shields/cve-2026-98432-tcp-ipv4-options-drop/) | `CVE-2026-98432` | `bpf` | `mitigation` | XDP `xdp/8` (VM NIC class) | XDP shield dropping inbound IPv4 TCP SYNs that carry IPv4 header options, so the retransmitted-SYN path never reads a freed request-socket options block. |
| [`cve-2026-111497-brotli`](shields/cve-2026-111497-brotli/) | `CVE-2026-111497` | `bpf` | `detection` | uprobe on `libbrotlidec.so.1.1.0:BrotliDecoderDecompressStream` | eBPF uprobe reporting the invalid literal block-switch state left by the 22-byte trigger in Brotli 1.1.0. The decoder keeps its vulnerable path; the library patch is what stops the livelock and the 16 MiB amplification. |
| [`cve-2026-140097-vite-devmode`](shields/cve-2026-140097-vite-devmode/) | `CVE-2026-140097` | `bpf` | `mitigation` | `cgroup_skb/ingress` | Request filter dropping the Vite dev-server virtual-module id when it carries a template-literal backtick, so the crafted request never reaches the unescaped interpolation: no `/@fs` file disclosure and no `evalValue()` command. |
| [`cve-2026-125615-mt-wizard-noexec`](shields/cve-2026-125615-mt-wizard-noexec/) | `CVE-2026-125615` | `bpf` | `full` | Linux `lsm/bprm_check_security` | eBPF LSM shield refusing `execve` of Movable Type's `mt-wizard.cgi`, so the unauthenticated `sendmail_path`/From command execution cannot run; the rest of Movable Type keeps serving. |
| [`cve-2026-99362-nfs2root`](shields/cve-2026-99362-nfs2root/) | `CVE-2026-99362` | `bpf` | `mitigation` | Linux `lsm/bprm_check_security` | eBPF LSM shield refusing `execve` from mm-less kernel threads except `/sbin/modprobe`, `/sbin/nfsdcltrack` and `/sbin/request-key`, removing the `call_usermodehelper()` root-execution endgame of the pre-auth NFSv4 `nfsd` reply-cache overflow while the NFS server keeps serving. |
| [`cve-2026-87902-wordpress`](shields/cve-2026-87902-wordpress/) | `CVE-2026-87902` | `bpf` | `mitigation` | Linux `lsm.s/file_open` | eBPF LSM shield denying the Apache/mod_php worker the open of `*.php` under `/tmp`, cutting the PEAR `config-create` -> `include` execution endgame of the WordPress page-template LFI while pages keep rendering. |
| [`cve-2026-141591-mcp-fetch-ssrf`](shields/cve-2026-141591-mcp-fetch-ssrf/) | `CVE-2026-141591` | `bpf` | `mitigation` | Linux `lsm/socket_connect` | eBPF LSM shield canonicalising IPv4-mapped IPv6 and refusing loopback, RFC1918/ULA and link-local/metadata `connect()` from the scoped `mcp-fetch-server` process, closing the SSRF validator bypass in 1.1.0 while public fetches keep working. |
| [`cve-2026-142005-wrenam`](shields/cve-2026-142005-wrenam/) | `CVE-2026-142005` | `java` | `full` | Wren:AM `com.iplanet.jato.util.Encoder.deserialize` | Java agent routing the legacy JATO `jato.clientSession` decode through the vendor 15.3.1 class whitelist, so a non-whitelisted gadget is rejected on every `/ui/` page (needs a JVM restart). |
| [`cve-2026-142005-wrenam`](shields/cve-2026-142005-wrenam/) | `CVE-2026-142005` | `bpf` | `mitigation` | Linux `lsm/bprm_check_security` | eBPF LSM shield refusing `execve` from the Wren:AM JVM (`wrenam.slice` + `mm->exe_file` `java`), removing the deserialization RCE's command-execution endgame while the app keeps serving. No restart. |
| [`cve-2026-142487-joinly`](shields/cve-2026-142487-joinly/) | `CVE-2026-142487` | `bpf` | `mitigation` | Linux `lsm/bprm_check_security` | eBPF LSM shield refusing `execve` from the Joinly MCP server (`comm == "joinly"`) except its own runtime helpers, so the `joinly-settings` unsafe-reflection `Popen` no longer turns an MCP initialize into a host command while normal sessions keep working. |
| [`cve-2026-142488-weborf`](shields/cve-2026-142488-weborf/) | `CVE-2026-142488` | `bpf` | `mitigation` | Linux `lsm.s/file_open` + `lsm/inode_rename` | eBPF LSM shield denying Weborf's WebDAV COPY destination write and MOVE rename when the client `Destination` resolves outside `/srv/weborf-share`, removing the unauthenticated escaped-destination primitive while reads and in-share COPY/MOVE keep working. |
| [`cve-2026-142489-weborf`](shields/cve-2026-142489-weborf/) | `CVE-2026-142489` | `bpf` | `mitigation` | Linux `lsm.s/file_open` | eBPF LSM shield refusing Weborf's write open when the percent-decoded URI carries CR/LF, so a `%0D%0A`-injected URI can no longer shift the auth-provider frame and a credential-less forged PUT is refused while reads and credentialed writes keep working. |
| [`cve-2026-145650-pnpm`](shields/cve-2026-145650-pnpm/) | `CVE-2026-145650` | `bpf` | `mitigation` | Linux `lsm/inode_mkdir` + `lsm/inode_link` + `lsm/inode_create` | eBPF LSM shield denying pnpm 12's global-virtual-store slot mkdir/link/create when the 64-hex slot directory has no `links` ancestor, so a manifest version containing `../` cannot hardlink the package outside `storeDir/links` while normal install, `pnpm add` and frozen-lockfile installs keep working. |
| [`cve-2026-120705-geoserver-xxe`](shields/cve-2026-120705-geoserver-xxe/) | `CVE-2026-120705` | `bpf` | `mitigation` | `cgroup_skb/ingress` | Request filter dropping a plaintext WFS 2.0 `GetFeatureById` request whose `ID` carries XML markup, so `StoredQuery.compile()`'s unescaped `${ID}` substitution never reaches the parser as injected FES markup while ordinary WFS queries keep working. |
| [`cve-2026-137827-apache-http2`](shields/cve-2026-137827-apache-http2/) | `CVE-2026-137827` | `bpf` | `mitigation` | Linux `lsm/bprm_check_security` | eBPF LSM shield refusing `execve` from tasks with `comm == "httpd"`, removing the command-execution step of the `mod_http2` host-name-lookup race endgame while HTTP/1.1 and HTTP/2 serving continues. |
| [`cve-2026-151113-modphp-redirect`](shields/cve-2026-151113-modphp-redirect/) | `CVE-2026-151113` | `bpf` | `mitigation` | `cgroup_skb/ingress` | Request filter dropping a plaintext chunked multipart `POST` whose chunk-size line has no hex digits before Apache 400s it, so the `ErrorDocument 400` reentry into `mod_php` and the nested shutdown that frees the SAPI state never run while normal traffic keeps serving. |
| [`cve-2026-143945-node26-jsonparse`](shields/cve-2026-143945-node26-jsonparse/) | `CVE-2026-143945` | `bpf` | `mitigation` | `cgroup_skb/ingress` | Request filter dropping a plaintext JSON `POST` whose body prefix already shows deep nesting, so V8 14.6's `JSON.parse()` never runs the syntax-error path that unwinds its continuation stack out of order and frees a live handle block, while ordinary JSON round-trips keep working. |
| [`cve-2026-34486-tomcat-tribes`](shields/cve-2026-34486-tomcat-tribes/) | `CVE-2026-34486` | `bpf` | `mitigation` | `cgroup_skb/ingress` | Receiver filter dropping a plaintext `ChannelData` message whose bytes at the walked message offset start with the Java serialization magic, so the Tomcat Tribes `EncryptInterceptor` fail-open never reaches `XByteBuffer.deserialize()`/`readObject()` while the AES-GCM encrypted path and ordinary traffic keep working. |
| [`cve-2026-159194-forgejo`](shields/cve-2026-159194-forgejo/) | `CVE-2026-159194` | `bpf` | `mitigation` | Linux `lsm/socket_connect` | eBPF LSM shield narrowing the egress of the Forgejo Actions runners in `forgejo-ci.slice` to loopback API ports and DNS, so an attacker-supplied `pull_request_target` workflow that reaches a non-branch pull request base runs but cannot ship repository secrets out while Forgejo keeps serving. |
| [`cve-2026-159651-anacron`](shields/cve-2026-159651-anacron/) | `CVE-2026-159651` | `bpf` | `mitigation` | Linux `lsm.s/file_open` | eBPF LSM shield denying root `anacron` the open of `/tmp/anacron-*` payload files not owned by root, so the supply-chain backdoor's hidden root-exec job never fires while ordinary `anacrontab` jobs keep running. |

Entries that ship a public reproducer: [`cve-2026-87902-wordpress`](shields/cve-2026-87902-wordpress/recipe/README.md),
[`cve-2026-142487-joinly`](shields/cve-2026-142487-joinly/recipe/README.md),
[`cve-2026-142488-weborf`](shields/cve-2026-142488-weborf/recipe/README.md),
[`cve-2026-142489-weborf`](shields/cve-2026-142489-weborf/recipe/README.md),
[`cve-2026-145650-pnpm`](shields/cve-2026-145650-pnpm/recipe/README.md),
[`cve-2026-137827-apache-http2`](shields/cve-2026-137827-apache-http2/recipe/README.md),
[`cve-2026-151113-modphp-redirect`](shields/cve-2026-151113-modphp-redirect/recipe/README.md),
[`cve-2026-143945-node26-jsonparse`](shields/cve-2026-143945-node26-jsonparse/recipe/README.md),
[`cve-2026-34486-tomcat-tribes`](shields/cve-2026-34486-tomcat-tribes/recipe/README.md),
[`cve-2026-159194-forgejo`](shields/cve-2026-159194-forgejo/recipe/README.md),
[`cve-2026-159651-anacron`](shields/cve-2026-159651-anacron/recipe/README.md).

## Structure

Each shield directory follows a consistent layout:

- `Beefile` — Shirudo upatch package manifest (`id`, `fixes`, `selector`, `source`).
- `shield.yaml` — machine-readable catalog metadata (CVE, kind, target, limitations).
- `README.md` — what the shield blocks, how it works, build steps, and stated limits.
- Source files — `*.bpf.c` for eBPF LSM/uprobe/XDP shields, or `src/` + `build.sh` for Java agent shields.
- `recipe/` — present when a shield has a published reproduction: `setup.sh` builds the vulnerable target, `exploit.sh` is the deterministic before/after probe, `build-test.sh` compiles the shield against the running kernel, and `signed/` + `evidence/` hold the recorded artifact and transcripts.

## License

Individual shields carry their own SPDX license headers (`BSD-2-Clause` or `GPL-2.0 OR BSD-2-Clause` as required for eBPF).
