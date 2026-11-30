..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Explanation
:audience: shirudo contributors

Proofs
======

A test checks the inputs someone thought of, and a fuzz target the ones it
happens to find. shirudo's proofs check all of them, in two ways that
complement each other:

- `CBMC <https://www.cprover.org/cbmc/>`_ proves properties of the C
  itself. The proofs under :src:`testing/proofs/cbmc/` turn shirudo's C
  and a harness into a formula and ask a SAT solver for an input that
  breaks a property; when none exists, the property holds for every input
  within the harness's bounds.
- `Lean 4 <https://lean-lang.org/>`_ proves properties of a model of an
  algorithm. The proofs under :src:`testing/proofs/lean4/` state the
  algorithm in Lean and prove it meets its specification for every input,
  of any length, without a bound. Lean does not read shirudo's C: a CBMC
  proof checks the C against the model within its bounds, where one does.

A CBMC proof states two kinds of property. CBMC adds the first to every
proof: no read or write outside an object, no null or dangling pointer,
no signed overflow, no shift past the width of a type, no division by
zero, no conversion that changes a value, and no loop that runs longer
than the harness allows. The harness states the second: what the code
must do, such as that a parser accepts exactly the well-formed inputs and
that every offset it returns lies inside the input. The
:ref:`specifications <existing-proof-specifications>` explain where these
requirements come from and how developers can validate them. A CBMC
proof covers every input up to the bound its harness names. Where the
format itself bounds what the code reads, as a fixed-size header does,
the proof covers every input of any size; elsewhere it covers every
input up to the stated length, and :doc:`proof-coverage` says which is
which.

.. _existing-proof-specifications:

Specifications
--------------

CBMC harnesses and Lean theorems state the properties under proof.
To validate a specification, developers
need to compare the stated property with the standard or requirement
it represents and check that its assumptions allow the inputs and
failures the requirement is meant to handle. A passing example shows
that a check can accept an input. A counterexample to a variant shows
that the property catches a specific failure.

:doc:`proof-coverage` lists the properties, input bounds, and assumptions
for each proof. Its :ref:`Lean 4 proofs <lean-proof-coverage>` section
lists the theorems and records where review compared a model with
the C implementation.

.. note::

   Language models helped derive the formal specifications. They have
   not yet been validated, unless otherwise noted.

The groups below explain where those properties come from, including
standards, shirudo format rules, function contracts, and protocol
requirements. A local function contract may be stated
directly in the harness assertion. A model assumption limits the claim
a theorem makes.

.. _specifications-strings:

Strings, hex, paths, and file I/O
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ CBMC proof coverage <cbmc-coverage-strings>` :ref:`→ Lean 4 proof coverage <lean-coverage-strings>`

`Unicode Table 3-7 <https://www.unicode.org/versions/Unicode16.0.0/core-spec/chapter-3/>`__
defines the valid UTF-8 sequences. Local function contracts define
number parsing and range checks, text sanitizing, string and token
operations, reversible hex and pin-name encodings, and bounded path
construction. The :doc:`/reference/formats/beefile` defines what ``*``
and ``?`` match in the last component of a policy path. The file I/O
contract preserves complete lines and restores that boundary on modeled
append failures.

The UTF-8 specification encodes each table row as byte-range tests,
the wildcard specification evaluates that definition for every position
of the pattern and the name and compares the matcher with it, and the
conversion and I/O specifications use equations and assertions about
the bytes that remain after each outcome.

.. _specifications-json:

JSON
~~~~

.. rst-class:: section-link

:ref:`→ CBMC proof coverage <cbmc-coverage-json>` :ref:`→ Lean 4 proof coverage <lean-coverage-json>`

`ECMA-404 <https://ecma-international.org/publications-and-standards/standards/ecma-404/>`__
supplies the grammar. shirudo's reader and writer
contracts define UTF-8 handling, NUL rejection, field types,
duplicate keys, and size and depth limits. The round-trip contract
requires agreement on decoded text. Local writer contracts govern
lossy replacement, buffer growth, errors, and container nesting.

The specifications express JSON syntax as recognizers over bytes and
state in Lean that decoding the writer's output yields the original
text.

.. _specifications-packages:

Packages, archives, and Beefiles
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ CBMC proof coverage <cbmc-coverage-packages>` :ref:`→ Lean 4 proof coverage <lean-coverage-packages>`

`SemVer 2.0.0 <https://semver.org/spec/v2.0.0.html>`__ defines valid
versions and their precedence. The
`tar format <https://www.gnu.org/software/tar/manual/html_node/Standard.html>`__
supplies field encoding, checksums, and padding. shirudo requires
extracted members to stay
within their destination. The :doc:`/reference/formats/bpm-formats`
and :doc:`/reference/formats/beefile` rules define names, values,
tables, targets, and how build targets and paired upatch files
correspond to archive members.

The specifications use recognizers and comparison functions for version
grammar and precedence, a property of path components for archive
containment, and assertions for tar fields and Beefile paths.

.. _specifications-registry:

Registry, index, and package state
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ CBMC proof coverage <cbmc-coverage-registry>`

`HTTP authentication <https://www.rfc-editor.org/rfc/rfc9110.html#section-11>`__
defines the authentication challenge. The
`OCI Distribution Specification <https://github.com/opencontainers/distribution-spec/blob/v1.1.1/spec.md>`__
describes registry requests and responses. The
`OCI descriptor specification <https://github.com/opencontainers/image-spec/blob/v1.1.1/descriptor.md>`__
defines descriptor fields.
Local contracts govern which values shirudo accepts, response buffer
limits and errors, and package-state entries. The
:doc:`signed index format </reference/formats/bpm-formats>`
requires the writer and reader to agree on entries and rejects
replacing an existing version with different content.

Harness assertions specify which fields and sizes to accept, and an
index round-trip check reads back the emitted entries.

.. _specifications-package-tree:

Package tree
~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ CBMC proof coverage <cbmc-coverage-package-tree>` :ref:`→ Lean 4 proof coverage <lean-coverage-package-tree>`

The :doc:`/reference/formats/upatch-tree` defines
publication formats, selectors, and ordering across generations.
Signer selection and segment traversal follow shirudo's protocol
rules. Selector properties relate
the publisher's disjointness and coverage checks to node matching.
Sync and recovery govern how the pending record, measurement,
logs, and cursor change across interruptions. Treating a TPM extend
and its eventlog append as one write is a Lean model assumption.

The Lean models define selectors as predicates on nodes and sync as
state transitions, and the CBMC harness compares the command's writes
and refusals with a C version of the sync model.

.. _specifications-attestation:

Attestation, event logs, and TPM
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ CBMC proof coverage <cbmc-coverage-attestation>` :ref:`→ Lean 4 proof coverage <lean-coverage-attestation>`

The `TPM wire formats <https://www.trustedcomputinggroup.org/resources/documents/tpm-library-specification>`__
govern accepted structures and field bounds. TPM and shirudo protocol
rules govern the inputs to hashing, key derivation, and signature
checking. Certificate vouching and attestation record parsing
follow shirudo's formats. Its replay requirements relate
:doc:`event records </reference/eventlog>` to the measured set and
the :doc:`certified register </internals/measurement-register>`.
The replay theorems depend on their stated hash assumptions.
``passes_witness`` in
:src:`testing/proofs/lean4/Shirudo/AttestReplay.lean` gives a case
that passes the modeled checks.

Harness assertions specify wire fields and byte bounds, and the Lean
models represent events as typed records and register replay as
repeated hash extension over their encodings.

.. _specifications-config:

Config activation and system inputs
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ CBMC proof coverage <cbmc-coverage-config>` :ref:`→ Lean 4 proof coverage <lean-coverage-config>`

Linux interfaces supply the
`dm-verity <https://docs.kernel.org/admin-guide/device-mapper/verity.html>`__,
kernel, and device input formats, including
`devlink netlink attributes <https://docs.kernel.org/netlink/specs/devlink.html>`__.
shirudo's :doc:`config and bootstrap rules </internals/config-images>`
govern boot paths, certificates, authentication
values, and which hostnames it accepts. Its evidence protocol
requires agreement with the activation journal and the measured
register. The :doc:`/security/threat-model` explains when a pending
activation blocks commands. ``retry_extends_twice`` in
:src:`testing/proofs/lean4/Shirudo/ConfigActivation.lean` gives
a failure trace for a variant that retries an extension.

Harness assertions specify fields, lengths, and values for system
formats, and the Lean model defines activation as transitions over
the journal, selected config, and TPM state.

.. _specifications-upatch:

Upatch format, metadata, and writers
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ CBMC proof coverage <cbmc-coverage-upatch>` :ref:`→ Lean 4 proof coverage <lean-coverage-upatch>`

shirudo's
:doc:`/reference/formats/upatch-format` defines which
header, section, decoder, policy, and attach metadata fields are
accepted and what the writers and readers must agree on. The
`BPF instruction set <https://www.rfc-editor.org/rfc/rfc9669.html>`__
and `BTF format <https://docs.kernel.org/bpf/btf.html>`__ supply rules
for loader inspection and type decoding. Local contracts bound reads
and results, including serializer chunks. shirudo's lifecycle
requirements relate pinned
links, archived payloads, boot restore, and recorded measurements.
``undo_pass_needs_lock`` in
:src:`testing/proofs/lean4/Shirudo/UpatchLoad.lean` gives a
counterexample for cleanup without the lock.

Harness assertions specify offsets, counts, and round-trip behavior
for the binary layouts, and the Lean model defines lifecycle
transitions over pins, archives, and measurement records.

.. _specifications-cli:

CLI, status, logging, and telemetry
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ CBMC proof coverage <cbmc-coverage-cli>`

Local function contracts define
option parsing and command suggestions, verdict and condition
precedence, log escaping, and how keepalive snapshots are collected.
The :doc:`/reference/formats/keepalive` format governs report fields
and packing. `RFC 9110 <https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.2>`__
supplies the HTTP header token rules. shirudo sets the retry delay cap.

Harness assertions specify how arguments are parsed, which verdict
takes precedence, and which characters and fields appear in the output.

Related
-------

.. toctree::
   :titlesonly:

   proof-coverage
   proofs
