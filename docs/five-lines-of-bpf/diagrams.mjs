// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
// Mermaid sources for the post. build.mjs renders each with beautiful-mermaid.
// Colors are CSS variables, so the page's light and dark tokens apply to them.

const deny = 'classDef deny fill:var(--d-deny-fill),stroke:var(--d-deny),stroke-width:1.5px';
const signed = 'classDef signed fill:var(--d-ok-fill),stroke:var(--d-accent),stroke-width:1.5px';

export const diagrams = {
	bug: `sequenceDiagram
  participant R as reproducer
  participant PC as page cache
  participant P as pipe
  participant S as AF_ALG socket
  participant A as algif_aead
  R->>PC: open(file, O_RDONLY), pread()
  Note over R,PC: the file's page is now cached
  R->>P: splice(file to pipe)
  Note over P: holds a reference to the cached page
  R->>S: sendmsg(AAD with "AAAA", decrypt)
  R->>S: splice(pipe to socket)
  Note over S,A: the socket now points at the cached page itself
  R->>A: recv() runs the decrypt
  A-->>PC: decrypt fails, writes into the source page
  R->>PC: pread()
  PC-->>R: "AAAA" is in the file: BROKEN`,

	hook: `graph TD
  U1["splice(pipe, AF_ALG socket)"] --> S1["splice_to_socket()<br/>sets MSG_SPLICE_PAGES"]
  U2["sendmsg() from userspace"] --> S2["____sys_sendmsg()<br/>clears internal flags"]
  S1 --> SS["sock_sendmsg()"]
  S2 --> SS
  SS --> H["security_socket_sendmsg()<br/>the LSM hook"]
  H --> P{"shield: AF_ALG and<br/>MSG_SPLICE_PAGES?"}
  P -->|yes| X["return -EACCES<br/>splice() fails"]
  P -->|no| A["the socket's own sendmsg<br/>runs as before"]
  ${deny}
  ${signed}
  class X deny
  class P signed
  linkStyle 6 stroke:var(--d-deny),stroke-width:2px`,

	stock: `graph LR
  R["any root process"] -->|"bpf(BPF_PROG_LOAD)"| V{"verifier<br/>is it safe to run?"}
  V -->|yes| S["your shield"]
  V -->|yes| K["a BPF rootkit"]
  R -->|"unpin the link"| S
  Q["is the shield loaded?"] -->|"ask the host"| H["the host answers<br/>about itself"]
  ${deny}
  class K deny
  linkStyle 2,3 stroke:var(--d-deny),stroke-width:2px`,

	boot: `graph LR
  subgraph IR["initrd, before any root file system process"]
    direction TB
    I1["map runtime image<br/>check dm-verity root hash"] --> I2["verify signed config"]
    I2 --> I3["enroll certificates<br/>seal .bpf keyring"]
    I3 --> I4["attach guards"]
    I4 --> I5["restore signed upatches"]
    I5 --> I6["bind TPM register<br/>anchor in PCR 9"]
  end
  I6 --> L["leave-initrd<br/>PCR 11 moves on"]
  L --> RF["switch to the root<br/>file system"]
  ${signed}
  class I3,I4,I6 signed`,

	load: `graph TD
  subgraph OP["operator machine"]
    B["shirudo build<br/>source to loader program"] --> SG["sign loader and data<br/>ML-DSA-87 private key"]
  end
  SG --> REG[("OCI registry<br/>signed package and tree")]
  subgraph TG["target kernel"]
    T["tree sync<br/>checks the tree's signature"] --> L1["bpf(BPF_PROG_LOAD)<br/>signed loader"]
    L1 --> V["verifier<br/>bpf_prog_verify_signature()"]
    RT["root: bpf(BPF_PROG_LOAD)<br/>unsigned program"] --> V
    V --> G{"lsm/bpf_prog_load<br/>verified against .bpf?"}
    G -->|yes| RUN["loader runs in the kernel<br/>loads and attaches the shield"]
    G -->|no| NO["refused<br/>LoadNotLoader + 1"]
  end
  REG --> T
  ${deny}
  ${signed}
  class SG,RUN signed
  class RT,NO deny
  linkStyle 4,7 stroke:var(--d-deny),stroke-width:2px`,

	authority: `graph LR
  A["root shell, uid 0"] -->|"open a shirudo pin"| G{"task mark?"}
  B["shirudo runtime command<br/>exec'd from the dm-verity image"] -->|"open a shirudo pin"| G
  G -->|no| D["Permission denied"]
  G -->|yes| OK["allowed"]
  B -.->|"fork()"| F["child process<br/>inherits the mark"]
  ${deny}
  ${signed}
  class D deny
  class OK,B signed
  linkStyle 2 stroke:var(--d-deny),stroke-width:2px`,

	attest: `sequenceDiagram
  participant O as operator
  participant T as target
  participant M as TPM
  O->>O: NONCE=$(openssl rand -hex 32)
  O->>T: shirudo attest --nonce=NONCE
  T->>M: quote PCRs, certify register
  M-->>T: signed with the attestation key
  T-->>O: ev.json: quote, certification, eventlog
  O->>O: attest predict: expected register from certs and artifacts
  O->>O: attest verify: replay the eventlog
  Note over O: verdict: ok, event after boot: upatch_load basic`,
};
