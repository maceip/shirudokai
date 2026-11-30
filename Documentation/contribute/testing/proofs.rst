..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: How-to
:audience: shirudo contributors

Prove code with CBMC and Lean 4
===============================

:doc:`proofs-overview` describes what CBMC and Lean 4 prove.
The steps below show how to run those proofs and how to add a harness
or model when the code changes.
A CBMC harness calls the C code with symbolic inputs and asserts the
expected behavior, and a Lean model defines the algorithm or protocol
whose properties the theorems prove.

Before you begin
----------------

- CBMC 5.95 or newer, packaged as ``cbmc`` by Debian and Ubuntu. CI
  uses 5.95.1, as `Run the proofs as CI does`_ shows.
- For the Lean 4 proofs, elan, packaged as ``elan``, and the toolchain
  :src:`testing/proofs/lean4/lean-toolchain` names:

  .. code-block:: console

     $ elan toolchain install "$(cat testing/proofs/lean4/lean-toolchain)"

- Memory: most CBMC proofs need little, but a large one can take several
  gigabytes.

Run the proofs
--------------

1. Run all of them from the checkout:

   .. code-block:: console

      $ make proofs

   Each CBMC line names a proof, the number of checks CBMC made and the
   time it took, and ``proofs: <n> hold`` ends a run in which all of them
   held. ``proofs: <n> Lean 4 modules hold, checked again by two
   kernels`` ends the Lean 4 run. The
   proofs take hours of CPU, a few of them minutes and gigabytes each,
   and CI runs them only once a change is on main. Before you send a
   change, run the ones that cover the code you change, as the next step
   shows, and all of them after a change to ``proof.h`` or ``run.sh``.

2. Run one kind, some CBMC proofs by name, or the CBMC proofs that read
   a file you changed:

   .. code-block:: console

      $ make proofs-lean4
      $ make proofs-cbmc PROOFS="string-number upatch-header"
      $ make proofs-cbmc CHANGED=origin/main..HEAD

   ``CHANGED`` takes what ``git diff`` takes, a range of commits or one
   commit to compare the working tree with. The compiler lists the files
   each harness includes, and a proof runs when one of them changed; a
   change to ``run.sh`` or ``proofs.list`` runs every proof. A run that
   finds none prints ``proofs: none reads a file changed in <range>``.
   No run checks a Lean 4 model against the C it follows by review: read
   the model against the change.

3. Read why a CBMC proof failed:

   .. code-block:: console

      $ testing/proofs/cbmc/run.sh -v string-number

   ``-v`` prints CBMC's whole output, with the trace of each failed
   check: the input that breaks it and the steps that lead there. Lean
   prints the theorem and the goal it could not close.

4. See whether some input reaches each assertion of a harness:

   .. code-block:: console

      $ testing/proofs/cbmc/run.sh -r upatch-prog-uprobes

   An assertion that no input reaches holds whatever the code does, as
   when a harness runs only at a length at which the code refuses every
   input. ``-r`` proves nothing: it has CBMC look for an input that
   reaches each assertion the harness files state, and prints
   ``UNREACHED`` with the file, the line, the function and the assertion
   for one that has none. It leaves out an assertion whose condition is
   ``false``, which says that nothing gets there, and the ones
   :src:`testing/proofs/cbmc/unreached.list` names, each with why; an
   entry of that list that is reached after all fails the run too. A
   proof you name brings along every proof that compiles one of its
   harness files, as an assertion of such a file counts as reached when
   one of them reaches it. ``proofs: <n> assertions reached, <m>
   unreachable as stated`` ends a run that found none. Without a name
   ``-r`` runs every proof, which takes hours of CPU; CI does not run it.

Run the proofs as CI does
-------------------------

The ``Proofs`` workflow, :src:`.github/workflows/proofs.yml`, runs every
night on main, never on a pull request, so the run before you send a
change is the only one it gets before it lands. Its ``Lean4`` job runs
``make proofs-lean4`` with the toolchain ``lean-toolchain`` names. Its
``CBMC`` job runs in eight shards: shard ``<k>`` takes every eighth proof
of :src:`testing/proofs/cbmc/proofs.list` from the ``<k>``-th and runs
each alone, under a cap of 6 GB and 60 minutes, so a proof you add has
to fit both on a runner. CI pins CBMC 5.95.1 and elan in
:src:`.github/scripts/proofs.sh`, and installs the headers of libcurl,
OpenSSL and zlib that the harnesses include with its
``install-headers``, which a host that builds shirudo already has.

1. Install the same CBMC into ``build/cbmc``, without root, and put it
   on your ``PATH``:

   .. code-block:: console

      $ export PATH="$(.github/scripts/proofs.sh install-cbmc):$PATH"

2. List the proofs of a shard, or run them:

   .. code-block:: console

      $ .github/scripts/proofs.sh list 3 8
      $ .github/scripts/proofs.sh run 3 8

   A proof that holds prints its ``ok`` line. One that fails prints
   ``FAILED  <proof>:`` and why, then CBMC's whole output with the trace,
   which ``run`` keeps in ``build/proofs/<proof>.log``. In CI that output
   is in the shard's job log and in its ``cbmc-logs-<k>`` artifact.

CI leaves out the proofs :src:`testing/proofs/cbmc/ci-skip.list` names,
each with why: a proof that needs more memory or time than CI gives one.
No run checks them but one you start. After a change to a file one of
them reads, which ``CHANGED`` finds, run it by hand with its memory
capped:

.. code-block:: console

   $ ulimit -v 24000000
   $ make proofs-cbmc PROOFS=<proof>

Write a CBMC proof
------------------

1. Write ``testing/proofs/cbmc/<name>.c``. It includes ``proof.h`` and
   the source file it proves, so that it reaches static functions too, and
   defines ``harness()``, which CBMC runs with every input at once.
   ``any_bytes(n)`` gives ``n`` bytes of any contents, ``any_input(len,
   max)`` an input of any length for code that reads at most ``max``
   bytes of it, and a variable left uninitialized takes any value;
   ``__CPROVER_assume()`` narrows the inputs to the bound, and
   ``__CPROVER_assert()`` states each property with a message that says
   what holds.

2. State what the code must do from its contract, not from its code: an
   accepted string is a number of the right digits, an accepted file has
   every section inside it. A check that restates the implementation
   proves nothing about it.

3. Add the proof to :src:`testing/proofs/cbmc/proofs.list` with its CBMC
   options:

   - ``--unwind <n>`` for loops, ``--unwindset <loop>:<n>`` for one loop,
     with ``goto-instrument --show-loops`` naming them. The unwinding
     assertions ``run.sh`` adds fail when an input needs more iterations,
     so a bound too low fails the proof rather than weakening it.
   - ``LEN=<a>-<b>``, or a list of lengths and ranges such as
     ``LEN=0-24,28,32``, runs the proof once for each length, with
     ``LEN`` defined: CBMC takes far longer over an input whose length it
     has to keep symbolic.
   - ``--object-bits <n>`` when CBMC reports too many addressed objects.

4. Check that the proof can fail: break the code it proves, for instance
   a loop that reads one byte too many, run it and see it fail, then
   restore the code. Then run it with ``-r``, as above: some input has
   to reach each of its assertions, at one of the lengths it runs at.

5. Add a row to :doc:`proof-coverage`, and take a file the harness is
   the first to read off that page's list of files without a proof.

A function without a body in the proof, a libc one CBMC does not model or
a system call, returns any value, and ``run.sh`` fails a proof that calls
one. Give the function a model in ``proof.h``, or keep the proof away from
the code that calls it. CBMC 5.95's own ``memcpy()`` reads wrong bytes from
a string literal that symbolic data picks among several, and fails a proof
the code meets; a harness that copies from such a pointer defines
``PROOF_MEMCPY_BYTEWISE`` before it includes ``proof.h``. A harness whose
code searches thousands of bytes with ``memchr()`` only to learn whether
a byte is there defines ``PROOF_MEMCHR_QUANTIFIED`` for a model that
answers without a loop. ``PROOF_FILE`` models a file of that many bytes
that ``getline()`` and ``pread()`` read, and an ``errno`` that keeps what
was stored, where CBMC's own takes any value and lets a loop that
retries on ``EINTR`` run for ever; ``PROOF_DEVICE_NUMBERS`` gives
``makedev()``, ``major()`` and ``minor()`` bodies.

Write a Lean 4 proof
--------------------

1. Write the model in ``testing/proofs/lean4/Shirudo/<Name>.lean`` as
   close to the C as Lean allows: the same steps, the same checks, the
   values the C can hold. State each theorem as the specification the
   algorithm must meet for every input, and assume what the C cannot
   prove, such as a hash being collision resistant, as an explicit
   hypothesis of the theorem.

2. Import the module in :src:`testing/proofs/lean4/Shirudo.lean`. The
   build checks every module under ``Shirudo/`` whether imported or not,
   and a ``sorry`` or any other warning fails it, so every theorem is
   proved in full. :src:`testing/proofs/lean4/run.sh` then checks each
   proof again, with Lean's kernel and with nanoda, a second kernel
   written apart from Lean. Neither trusts the tactics that built the
   proof or a build CI restored from its cache, and nanoda admits only
   the axioms :src:`testing/proofs/lean4/nanoda.json` permits:
   ``propext``, ``Classical.choice`` and ``Quot.sound``. A
   ``native_decide``, which rests on the compiler, or an ``axiom`` of
   the model's own stops nanoda with ``declaration not found`` and its
   name; prove the step with ``decide``, ``omega`` or ``simp``.

3. Where CBMC can, add a CBMC proof that the C computes what the model
   computes, for every input up to a bound, as
   :src:`testing/proofs/cbmc/string-number-model.c` does for the number
   parser; elsewhere the model follows the C by review, and the coverage
   page says so.

4. Add a row to :doc:`proof-coverage`.

Limits
------

A CBMC proof is about the code CBMC sees: the C of the files the harness
includes, with ``-funsigned-char`` as the build sets it, against a model
of the libc functions it calls. It says nothing about the kernel, the
compiler's code generation, time, or other threads, and it holds only
within its bounds. A Lean 4 proof holds for every input, but of the model:
it carries over to the C as far as the model matches the C, and its
assumptions hold.

Related
-------

- :doc:`proof-coverage`
- :doc:`testing`
- :doc:`test-coverage`
