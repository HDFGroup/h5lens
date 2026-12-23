# HDF5 Policy RFC: Decoupling Validation from Authorization (draft)

> **Draft for review.** This covers the Introduction and Sections 1–5 — Use
> cases, Scope and controls inventory, Proposed interface, Implementation and test
> plan, and Further considerations — followed by an appendix of worked examples.

## Introduction

An HDF5 file can do more than hold data. By design, a well-formed file can
instruct the library — during an ordinary read — to **open other files**,
**reach arbitrary filesystem paths**, or **load and run external code**. These
are intentional, long-standing features: external datasets and external raw
storage, virtual datasets (VDS), external links, references to objects in other
files, member files that a multi-driver file names in its superblock, and
dynamically loaded filter / VOL / VFD plugins.

Today the library treats **validity and authorization as the same thing.** If a
file is well-formed, it is automatically authorized to trigger these actions.
So an application that merely *reads a dataset* from an untrusted file can be
made to read `/proc/self/environ`, open `/etc/passwd`, or execute third-party
code — with nothing signalling that a trust boundary was crossed.

That conflation is the root problem. As long as validity implies authorization,
every "should the library do this?" question collapses into "is it a bug or a
feature?" — a debate that cannot be won, because the action is, by design, a
feature. This RFC proposes to **break the link between validation and
authorization.** Validation answers *"is this a well-formed HDF5 file?"*;
authorization — a separate, application-controlled decision — answers *"may this
file cause the library to cross a trust boundary?"* **By default, validity must
authorize nothing.** The first release that has the controls keeps today's
behavior unless the application selects a policy; the default moves to deny in
stages (Section 5.1).

The need is not hypothetical: in July 2026 a crafted HDF5 file was the opening
vector of a real intrusion (Section 1). This RFC originates in a maintainer
request to add controls for these cross-file features —
[HDFGroup/hdf5 issue #6618](https://github.com/HDFGroup/hdf5/issues/6618), which
enumerates them and points to that incident. The scope of this RFC is **every
trust-boundary-crossing action a file can induce** — external file access,
filesystem reach, and external code loading.

## 1. Use cases

### 1.1 Risk scenarios — where validity-equals-authorization bites

**Scenario A — Untrusted dataset in an ingest pipeline (the [Hugging Face
incident](https://huggingface.co/blog/agent-intrusion-technical-timeline#vector-1-hdf5-external-raw-storage-file-read),
July 2026).** An attacker committed a dataset to Hugging Face whose
configuration pointed each data "split" at a small, *valid* `.h5` file. Each
file used HDF5 **external raw storage** to declare that its dataset's bytes
lived at a **local filesystem path** on the worker — among them
`/proc/self/environ` and the worker's own source files. When the production
data-loader opened these files and read the datasets, the library transparently
read those local paths and returned their contents as dataset data. The result:
the worker's full environment (the environment variables of its Kubernetes
*pod*) — including secrets and credentials — plus internal source code,
disclosed to the attacker. **No code was executed**; this
was pure file disclosure through a normal read. The platform's URL allowlist,
which governed *network* fetches, never saw it, because external-reference reads
are *local* filesystem operations. This disclosure was the quiet first foothold
of a multi-stage intrusion: the leaked credentials and reconnaissance enabled
the escalation that followed.

**Scenario B — Untrusted file uploaded to a service (the archetype).** A
published proof-of-concept ([h5py issue #2891](https://github.com/h5py/h5py/issues/2891))
crafts an HDF5 file with an
external dataset pointing at `/etc/passwd`. A victim web application accepts the
upload, reads the dataset with default settings, and returns the contents in its
response — disclosing a local file to the attacker. This is the general shape for
any service that parses untrusted HDF5: external datasets, VDS, and external
links each let an uploaded file name a path the server then reads. The h5py
maintainers declined to add enforcement in the binding, noting the fix belongs
in the library.

**Why this is escalating.** These features have existed for years, but the
exposure is growing. Machine-learning (ML) and AI pipelines now routinely ingest
third-party datasets and models, and automated agents probe them at machine
scale — in the Hugging Face case the agent took roughly 17,600 actions, trying
many failing paths and repeatedly returning to leads, turning an ordinary
architectural weakness into a critical one faster than a human attacker could.
Detection-based defenses are the wrong tool for this: parser hardening and fetch
allowlists must anticipate every malformed input or attack path and fail on the
one case they miss — the Hugging Face URL allowlist watched *network* fetches but
not *local* reads, so it never saw the attack. An authorization boundary that
denies *by default* works differently: it needs to recognize nothing, because the
trust-boundary action is simply unavailable to untrusted input unless the
application turns it on. Such a boundary holds no matter how the attack is shaped
or how many probes are thrown at it — so its safety does not depend on the library
catching every parser bug or on defenders foreseeing every probe.

**The common pattern.** Scenarios A and B are not unrelated bugs. They are one
structural shape:

> untrusted file → ordinary read → trust-boundary crossing (external open /
> path reach / code load) → disclosure or code execution

with no authorization checkpoint between "the file is valid" and "the library
acts." Inserting that checkpoint — an authorization decision the application
controls — is what this RFC addresses.

### 1.2 Legitimate-use scenarios — what must keep working

These features exist because real applications use them deliberately. Any
control must let **authorized** callers keep using them; the goal is to deny
them *by default to untrusted input*, not to remove them. Each scenario below
states the feature's **documented intent** — what the format provides it for.

**L1 — External / raw storage wrapping large existing data.** External datasets
and external raw storage (`H5Pset_external`) let a dataset's raw bytes live in
one or more files *outside* the HDF5 container, at application-chosen offsets, so
an application can expose pre-existing large binary arrays — or data still being
produced by another process or instrument — as HDF5 datasets without copying
them in.

**L2 — Virtual datasets stitching many files.** A virtual dataset
(`H5Pset_virtual`) maps regions of several source datasets — typically one file
each — into a single logical dataset through a stored mapping, so many
separately produced files appear as one array without duplicating their bytes.
Its documented purpose includes assembling per-process or time-sequenced output
into one view.

**L3 — External links across a related file set.** An external link
(`H5Lcreate_external`) names an object — a group or dataset — in another HDF5
file by path, so one file can organize or navigate a collection of related
files as a single hierarchy.

**L4 — Splitting one file across members (multi / family VFD).** The family
driver (`H5Pset_fapl_family`) stores one logical HDF5 file as a series of
fixed-size member files, and the multi driver (`H5Pset_fapl_multi`) maps
different kinds of data to separate files — used to keep a file under a
filesystem's size limit, or to transport it in parts.

**L5 — Reading data compressed with third-party codecs (dynamically loaded
filters).** Registered filter plugins (`H5PL`) let the library read and write
data compressed with community codecs — Blosc, Zstd, LZ4, bitshuffle, and
others — distributed as plugins rather than built into the library, so files
using them are readable wherever the plugin is installed.

**L6 — References to objects in other files.** A reference (`H5Rcreate_object`,
`H5Rcreate_region`, `H5Rcreate_attr`) stored with the `H5T_STD_REF` datatype can
point to an object, a region of a dataset, or an attribute in another HDF5 file,
so data in one file can index or annotate data in related files.

**What this means for the design.** The design cannot be built around an
allowlist of known-good uses. It must instead **deny by default and fail loudly
and recoverably**, so that an unanticipated legitimate use surfaces as a clear,
fixable error — a denied action with a documented opt-in — rather than as either
a silent security hole or a silent breakage.

### 1.3 Derived requirements — what the design must provide

The scenarios translate into the requirements below, which the rest of the RFC
must satisfy:

1. **Application-declared, per-file trust.** Trust is not a property of the file
   and cannot be inferred from its bytes; the application declares it per file
   (an untrusted upload vs. a trusted internal file) and the library enforces
   that declaration. The control must be per-file and must hold for concurrent
   files of differing trust open in one process.
2. **File-reference family — per-action granularity + path confinement.**
   Controls must gate each file-reference action distinctly — external datasets,
   external raw storage, virtual datasets, external links, references to objects
   in other files, and member files named by a multi-driver file — and, for
   these, confine *where* a reference may resolve (an allowed prefix; denying
   `/proc`, `/sys`, `/dev`), with care for absolute paths, `..` escapes, and
   symlinks.
3. **Code-execution family — allow/deny of dynamic plugin loading.**
   Dynamically loaded filter / VOL / VFD plugins are the code-execution family:
   the risk is running untrusted *code*. The control must be a per-file
   **allow/deny decision** on whether such a plugin may be loaded or run — gated
   distinctly from the file-reference actions. For filters, this covers every
   filter the library did not build in, whatever its origin: loaded from a plugin
   directory, cached from an earlier load, or registered by the application
   itself. Path confinement does not apply here. The deeper question of *which* code is trustworthy — its **provenance**
   (origin and integrity) — is a complementary control, out of scope for this
   RFC and the natural meeting point with HDF5's existing plugin signing
   feature (shipped as a build-time option; see Section 5.2).
4. **Practical defaults, and a safe default.** The controls must group into a
   few practical policy defaults (profiles). The default when an application
   declares nothing should move toward "authorize nothing," with a migration
   path that does not break the legitimate uses above.
5. **Fail-safe and visible.** Because the legitimate-use set can never be
   enumerated completely, a denied action must fail *loudly and recoverably* — a
   clear error and a documented opt-in — rather than silently, so an unforeseen
   legitimate use is a fixable breakage, not a silent security hole.
6. **Detectability.** An application should be able to determine whether a file
   would cross a trust boundary — and where — *without* triggering it. This
   echoes a concrete ask from the h5py discussion
   ([h5py issue #2891](https://github.com/h5py/h5py/issues/2891)), where
   maintainers floated a tri-state `obj.internal` property (internal / external /
   unknown) so a caller can check before reading. Detectability here is a
   *complement* to enforcement, not a substitute for it: detection *instead of*
   enforcement — "detect-only," leaving each application to check and act — is a
   weaker alternative, because it protects only applications that remember to
   check, which the motivating incidents did not. Detect-only is therefore set
   aside; detectability itself — detection alongside enforcement — is required
   here (Section 3.5).

## 2. Scope and controls inventory

Section 1 established *why* the library must separate validation from
authorization, and *what* the design must provide. This section is the
**supply** side to Section 1's demand: it enumerates, action by action, exactly
what the library controls. For each trust-boundary-crossing action it records
the action, its risk family, the control that gates it, the behavior today, and
the behavior this RFC proposes. The result is an auditable map — a reviewer can
confirm that every action Section 1 raised has a defined control, and that none
is left implicit.

### 2.1 In scope and out of scope

**In scope.** Every action by which a *well-formed* HDF5 file, read with default
settings, causes the library to cross a trust boundary — open another file,
reach a filesystem path, or load and run external code — during normal
operation. It also covers one action the file does not choose but the policy
still controls: opening the file through a VOL connector or VFD loaded as a
plugin. The application or its environment selects such a plugin; the policy
decides whether this file may be opened through it. These are the actions
inventoried in Section 2.2.

**Out of scope** (deliberately excluded; several recur in Further
considerations):

- **Plugin provenance / signature verification.** The plugin-load *action* is in
  scope (Section 2.2); the provenance *control* on it is not — it is a separate,
  already-shipped mechanism, not a later phase of this one. This RFC gates plugin
  loading *on or off* — *may any plugin load for this file?* Verifying the
  origin and integrity of the plugin code (signing) — *which* code is trustworthy
  to run — is a separate, complementary control, already provided by HDF5's
  plugin signature-verification feature (a build-time option introduced in HDF5
  2.2.0; see Section 5.2). Provenance layers on top of this on/off authorization
  gate rather than replacing it: a validly signed plugin can still be malicious.
- **Validation and parser hardening.** Detecting malformed or corrupt metadata
  is a separate concern; this RFC governs authorization of *valid* files and
  does not change how invalid files are rejected.
- **Application-selected drivers** — the read-only `ros3` (`H5Pset_fapl_ros3`,
  Amazon S3 and S3-compatible stores) and `hdfs` (`H5Pset_fapl_hdfs`) VFDs, and
  the multi-file `family`, `splitter`, `onion`, `subfiling`, and `multi` VFDs
  (with `split`, which uses `multi`). These are built into the library and
  selected by the application through the FAPL or the environment, and they name
  the files they use from the application's own input — its file name, its FAPL,
  or an environment variable — so using them runs no third-party code and
  crosses no trust boundary the file controls. A VOL connector or VFD loaded as
  a plugin is also selected by the application or its environment, but it is in
  scope because it is third-party code that handles the file's bytes (Section
  2.2). One action of the `multi` driver is in scope: opening a member file
  under a name template stored in the file's superblock, which the file chooses
  (Section 2.2).
- **Resource-exhaustion and decompression-bomb defenses.** A valid file can be
  crafted to exhaust memory, CPU, or time on read — for example a metadata count
  that drives a huge allocation, or a small compressed chunk that inflates to
  many gigabytes when decompressed (a decompression bomb). Guarding against this
  is a distinct axis — resource budgets and quotas — from authorizing
  trust-boundary actions, and belongs to a separate mechanism.
- **Creating files.** An application's own deliberate use of these features when
  it creates a file — external storage, VDS mappings, or links it sets itself —
  is its own choice, and this RFC does not restrict it. What this RFC governs is
  the file's influence: when an application reads *or writes* a file whose
  references it did not create, the gates of Section 3.4 apply to both
  (Example [A.2.8](#ex-a28)). The application expresses its own choice through the policy
  it selects: under `strict`, even its own external storage is denied.

### 2.2 The controls inventory

The inventory sorts the actions into two families. A **file-reference action**
is one where the file names another file or path and the library opens it:
external storage, a VDS source, an external-link target, an external reference's
target, or a member file a multi-driver file names. A **code-execution action**
is one where the library runs code that is not part of it: a non-core filter or
a user-defined link class, which the file invokes, or a VOL connector or VFD
loaded as a plugin, which the application or its environment selects and which
then handles the file's bytes.
The two families need different controls, as the table's Control column and the
notes below it show.

| Action | Family | Control | Current behavior | First release with the controls (nothing declared) | Target default, after migration (nothing declared) |
|---|---|---|---|---|---|
| External storage read or write (a dataset's raw bytes in a separate file) | file-reference | allow / deny + path confinement | allow — because valid | allow, as today (`legacy`) | deny; opt-in within a confined path |
| Virtual dataset (VDS) source open | file-reference | allow / deny + path confinement | allow — because valid | allow, as today (`legacy`) | deny; opt-in within a confined path |
| External link traversal | file-reference | allow / deny + path confinement | allow — because valid | allow, as today (`legacy`) | deny; opt-in within a confined path |
| External reference dereference (an object, region, or attribute reference that names another file) | file-reference | allow / deny + path confinement | allow — because valid | allow, as today (`legacy`) | deny; opt-in within a confined path |
| Multi-driver member opened under a name stored in the file | file-reference | allow / deny + path confinement | allow — because valid | allow, as today (`legacy`) | deny; opt-in within a confined path |
| Dynamic filter plugin load (any non-core filter, including one the application registered) | code-execution | allow / deny (on/off gate) | allow — because valid | allow, as today (`legacy`) | deny; opt-in |
| Link of a user-defined class (any link class but the library's built-in ones, including one that replaces the built-in external-link class) | code-execution | allow / deny (on/off gate) | allow — because valid | allow, as today (`legacy`) | deny; opt-in |
| Use of a VOL connector loaded as a plugin | code-execution | allow / deny (on/off gate) | allow — because the application or its environment selected it | allow, as today (`legacy`) | deny; opt-in |
| Use of a VFD loaded as a plugin | code-execution | allow / deny (on/off gate) | allow — because the application or its environment selected it | allow, as today (`legacy`) | deny; opt-in |

Three things the table makes explicit:

- **The current behavior is the same on every row the file triggers** — *allow,
  because the file is valid.* That column is exactly the
  validity-equals-authorization conflation Section 1 identifies.
- **The VOL connector and VFD plugin rows differ:** the file never chooses these
  plugins; the application or its environment does, for example through
  `HDF5_VOL_CONNECTOR` or `HDF5_DRIVER` (Section 4.1). They are in the inventory
  because that choice applies to every file the program opens, untrusted ones
  included, and the plugin then handles the file's bytes; a non-native VOL
  connector even replaces the layer the other gates live in. The policy lets an
  application keep an untrusted file off third-party connector and driver code,
  whatever the environment selected.
- **The external-reference row covers references read from a file.** A reference
  names another file when it points to an object in a file other than the one it
  is stored in; that file's name is then stored in the reference's bytes.
  Reading such references with `H5Dread` or `H5Aread` is inspection; following
  one with `H5Ropen_object`, `H5Ropen_region`, `H5Ropen_attr`,
  `H5Rget_obj_type3`, or `H5Rget_obj_name` opens the named file, and that open
  is the crossing. A reference the application builds itself, or passes in
  through `H5Rdecode`, names a file the application chose, as the names it gives
  `H5Pset_fapl_multi` do (Section 2.1).
- **The user-defined link class row covers code the application registered and
  the file invokes.** `H5Lregister` lets an application add a link class, or
  replace a registered one, including the built-in external-link class. A file
  then runs that class's code, with data from the file, just by storing a link
  of that type. That is the same case as a filter registered with `H5Zregister`,
  so the row is gated the same way (Section 3.4).
- **The last two columns separate the first release from the destination.** Both
  describe the behavior when the application declares nothing. The first release
  that has the controls keeps today's behavior, because a FAPL with no policy
  set resolves to `legacy` (Section 3.3); deny is the target default, reached by
  the staged migration of Section 5.1, so existing files do not break overnight.
  An application that wants deny now selects `confined` or `strict` (Section
  3.3). Under any profile, a denied action fails safe and visibly (Section 1.3,
  requirements 4–5).
- **The control differs by family.**
  - **File-reference actions** get allow/deny plus *path confinement*: an
    allowed prefix, the deny list (`/proc`, `/sys`, `/dev`), and care for `..`
    and symlinks (Section 3.4).
  - **Code-execution actions** get only the allow/deny gate. Their other axis,
    *provenance* — which code is trustworthy (Section 1.3, requirement 3) — is a
    complementary control, out of scope here (Section 2.1).
  - **Plugins other than filters.** VOL connector and VFD plugins also have
    legitimate uses — storage drivers such as GPUDirect Storage, and connectors
    that add asynchronous I/O, caching, or remote access — so, like filters
    (Section 1.2, L5), `confined` and `strict` deny them, as will the target
    default, but they can be allowed when an application needs them, rather than
    banned outright. Section 1.2 describes only the filter case, the most common
    one.
  - **VOL connector and VFD plugins are separate actions**, each with its own
    allow/deny gate, because they differ in risk: a VFD plugin sits beneath the
    native connector, so the gates still run above every file the library opens
    through it, while a non-native VOL connector replaces the layer the gates
    live in. A file a VFD plugin opens on its own, outside the library's
    request, is the plugin's own code at work: allowing VFD plugins trusts that
    code, as allowing a VOL connector plugin trusts the connector (Section 4.1).
    An application may need to allow one without the other:
    - a site whose storage driver ships as a VFD plugin (for example, GPUDirect
      Storage) can allow VFD plugins while still denying third-party VOL
      connectors; and
    - a site that uses the asynchronous I/O connector, a pass-through VOL
      connector loaded as a plugin, can allow VOL plugins while denying outside
      drivers.

### 2.3 Actors

Only three parties take part in an authorization decision:

- **The application** declares the per-file trust and policy, through the FAPL,
  at or before open. It is the only party that can know whether a given file is
  trusted.
- **The file** is the subject the policy is applied to — never a trusted source
  of its own authorization. Nothing in its bytes may raise its own privilege.
- **The library** enforces the declared policy at each action's chokepoint and
  reports a denial as a distinct, recoverable error.

This is the concrete form of Section 1.3, requirement 1: trust is *declared by
the application and enforced by the library, never inferred from the file.*

## 3. Proposed interface

Appendix A works through the rules of this section and Section 4 on concrete
cases; each subsection below names the examples that illustrate it.

### 3.1 Design basis

Section 1 established the requirements and Section 2 the actions to be governed.
This section proposes the interface that carries them: how an application
declares a per-file policy, what that policy contains, how the library enforces
it, and how an application can detect a trust-boundary crossing without
triggering it.

The interface must satisfy the six Section 1.3 requirements directly:

1. **Application-declared, per-file (req 1):** the policy is set by the
   application on a file access property list (FAPL) and applies per file.
2. **Per-action gating + path confinement (req 2):** each file-reference action
   is gated distinctly, and where a reference may resolve is confined.
3. **Plugin allow/deny (req 3):** dynamic plugin loading is gated by a per-file
   on/off decision; the code's provenance is left to complementary work.
4. **Profiles and a safe default (req 4):** the controls group into a few named
   profiles, with a safe default.
5. **Fail-safe and visible (req 5):** a denied action fails loudly and
   recoverably, with a clear error.
6. **Detectable (req 6):** an application can determine whether a file would
   cross a trust boundary without triggering it.

Two stances shape everything that follows. First, the interface **reuses the
mechanism** worked out in a prior proposal to add a policy profile to H5PL: a
policy value set on a FAPL and snapshotted into shared file state at open. That mechanism already solves the hard part — a
per-file decision that survives concurrent files of differing trust in one
process — so this RFC adopts it rather than reinventing it. Second, the interface
**does not house the policy inside the plugin module.** The policy spans actions
well beyond plugin loading — external storage, virtual datasets, external links,
multi-driver member files — so this RFC proposes a **dedicated, library-wide
policy interface** that owns the policy value, with each subsystem (the plugin
loader included) merely *consuming* the part that bears on it. Section 3.6
weighs this choice against the alternative of extending H5PL, and recommends the
dedicated interface.

### 3.2 Declaration and scope

An application declares the policy **before it opens the file**, by setting it on
a file access property list (FAPL) — the same list it already uses to choose a
driver or cache settings — and passing that FAPL to `H5Fopen` (or `H5Fcreate`).
The shape is (names are illustrative; the API shape is settled in Section 3.6):

```c
hid_t fapl = H5Pcreate(H5P_FILE_ACCESS);
H5Pset_policy_profile(fapl, H5_POLICY_STRICT, NULL);      /* declare the policy */
hid_t file = H5Fopen(path, H5F_ACC_RDONLY, fapl);         /* policy in force from here */
```

**The policy is fixed at the start of the open and snapshotted into the file's
shared state.** `H5Fopen` resolves the policy from the FAPL once, on entry. That
value governs every action taken during the open, and when the file's shared
state is created the same value is copied into it (Section 4.1). From then on it
is fixed for the lifetime of the open file: changing or closing the source FAPL
afterward has no effect, and nothing in the file's own bytes can alter it. This is the concrete realization of requirement 1 — the library
enforces a decision the application made, and the file cannot influence it.

**The snapshot is per-file, so trust does not leak between files.** Two files
opened in the same process under different policies — an untrusted upload and a
trusted internal file — each carry their own snapshot and are enforced
independently. Because the decision lives in each file's state rather than in a
process-global switch, there is no set-open-restore race and no way for one
file's policy to affect another. This is the central advantage the mechanism
was designed for, and the reason this RFC reuses it.
Example [A.2.3](#ex-a23) shows two files of different trust in one process.

**Every object opened from the file inherits the snapshot.** Datasets, groups,
and attributes reached through the file identifier are governed by the same
policy, including deferred or asynchronous work that outlives the call that
started it. An application cannot open a file under a strict policy and then
reach a more permissive state through one of its objects.
Example [A.2.7](#ex-a27) shows a dataset reached through a group, an asynchronous read,
and auditing the open file.

**The policy is runtime state, never written to the file.** It is not HDF5
format metadata and does not travel with the file — it is the reader's
declaration about *this* open, not a property of the bytes. `H5Fget_access_plist`
returns a FAPL carrying the resolved policy, so an application can audit the live
configuration of an open file.

**Opening the same file more than once.** When a process opens a file that is
already open, HDF5 may share one underlying file state between the opens, and the
policy lives in that shared state. The rule is fail-safe and simple: a reopen
must declare the **same policy** as the one already in force, and a conflicting
request **fails with a clear error** before the reopen joins the shared state
(Section 4.1).
This prevents a later, more permissive
open from bypassing the policy already applied, and avoids a later open silently
changing the rules for an earlier one. `H5Fget_access_plist` reports the policy
in force. (Two opens count as "the same file" exactly when the library already
shares one file state between them; the rule applies whenever that sharing
happens.) Two policies are the same when their values are equal field by field,
compared after each is resolved at open, so a reopen with no policy set matches
a file opened under the library default (Section 3.3). An allowed prefix is the
one field compared differently: the two opens must resolve it to the same
directory, whatever the prefix text (Section 3.4).
Example [A.5.1](#ex-a51) shows the rule, and Example [A.2.5](#ex-a25) shows how to inspect a file
under one policy and then reopen it under another.

### 3.3 The policy value

The policy an application declares has two levels: pick a **named profile** for
the common case, or supply a **custom value** for finer control. Both are the
same underlying value — a profile is just a named preset of it.

**Named profiles.** Three profiles cover the common cases:

- **`legacy`** — allow every action, unconfined. The library's historical
  behavior; the backward-compatible default.
- **`confined`** — allow the file-reference actions, but only under a root
  directory the application supplies when it selects the profile (Section 3.4);
  deny every plugin — non-core filters (such as Zstd, or one the application
  registered), VOL connector plugins, and VFD plugins — and every user-defined
  link class. A middle ground for data trusted to live in a known location but
  not to run external code. An application that also needs compressed data
  starts from `confined` and allows dynamic filters (Example [A.1.2](#ex-a12)).
- **`strict`** — deny every action. For untrusted input.

```c
typedef enum {
    H5_POLICY_LEGACY   = 0,  /* allow all, unconfined (the default today) */
    H5_POLICY_CONFINED = 1,  /* file-reference allowed under an app-supplied root; plugins denied */
    H5_POLICY_STRICT   = 2,  /* deny all */
    H5_POLICY_CUSTOM   = 3,  /* a custom value set via H5Pset_policy_value */
    H5_POLICY_UNSET    = 4   /* not set: opens with legacy's values today */
} H5_policy_profile_t;
```

A freshly created FAPL has **no policy set**: `H5Pget_policy_profile` reports
`H5_POLICY_UNSET`, and at open the policy resolves to the library default, today
`legacy`, preserving current behavior.

For such a FAPL, `H5Pget_policy_value` returns the library default's value,
today `legacy`'s: all nine `allow_*` fields set to 1 and `allowed_path_prefix`
`NULL`. It fills in that value, rather than leaving the fields empty, because
the value getter always reports the policy that applies at open (see "Setting
and querying" below), and for an unset FAPL that is the library default. Empty
fields would also mislead: a value left at zero reads as `strict`'s, deny
everything, the opposite of what the file gets. The two getters answer different
questions: the profile getter says whether a policy was chosen, and the value
getter says what applies. If a later release changes the library default, the
value getter returns the new default's value.

"No policy set" is kept distinct from an explicit `legacy`, because the two
differ where one FAPL's policy is compared with another's, as on an
external-link FAPL (Section 3.4). `H5Pset_policy_profile(fapl, H5_POLICY_UNSET,
NULL)` clears a policy back to "not set". An open file always has a resolved
policy, so `H5Fget_access_plist` never reports `H5_POLICY_UNSET`.
`H5_POLICY_CUSTOM` is an output marker: the getter reports it after a custom
value is set, but it cannot be set by name, because it has no single value.

**Setting a profile by name.** `H5Pset_policy_profile` takes the profile and a
root. Only `confined` uses the root:

```c
H5Pset_policy_profile(fapl, H5_POLICY_STRICT,   NULL);            /* strict */
H5Pset_policy_profile(fapl, H5_POLICY_CONFINED, "/srv/jobs/17");  /* confined under /srv/jobs/17 */
```

For `confined` the root is required: the call fails if the root is `NULL`, empty,
or not an absolute path, because a name alone cannot say where to confine. It
also fails if the root lies on the deny list (`/proc`, `/sys`, `/dev`;
Section 3.4), because no reference under such a root could ever be read. For
`legacy`, `strict`, and `H5_POLICY_UNSET` the root must be `NULL`.
`H5_POLICY_CUSTOM` is rejected, because a custom policy is set by value. The
root is checked again when the policy is resolved at open (Section 4.1). A
`confined` policy therefore always has a root: the library never treats a
missing root as unconfined. The setter accepts the three presets today; a
profile added in a later release is set the same way, without a new function.
Example [A.1.2](#ex-a12) shows each call that succeeds or fails.

**The invariant.** Profiles differ only in *authorization* policy. None of them
changes whether corrupt or truncated metadata is rejected — a malformed file is
rejected under every profile.
Example [A.2.6](#ex-a26) shows a corrupt file rejected the same way under `legacy` and
`strict`.

**What a profile expands to — the value.** Each profile is a preset of a single
policy value, which an application can also set directly. That value carries
exactly the controls this RFC governs, and nothing else:

- a per-action **allow/deny** for each inventoried action — external storage,
  virtual datasets, external links, external references, multi-driver member
  files, dynamic filter plugins, user-defined link classes, VOL connector
  plugins, and VFD plugins; and
- an **allowed prefix** for the file-reference actions — the one
  path-confinement setting the application controls. The rest of path
  confinement (the built-in deny list for paths such as `/proc`,
  canonicalization, and symlink refusal) is library behavior, described in
  Section 3.4.

Representative shape (names illustrative; the API shape is settled in
Section 3.6):

```c
typedef struct {
    unsigned    version;      /* caller sets to the layout it compiled against */
    size_t      struct_size;
    /* per-action allow/deny — 1 = allow, 0 = deny */
    uint8_t     allow_external_storage;
    uint8_t     allow_vds;
    uint8_t     allow_external_links;
    uint8_t     allow_external_references;
    uint8_t     allow_multi_members;
    uint8_t     allow_dynamic_filters;
    uint8_t     allow_user_link_classes;
    uint8_t     allow_vol_plugins;
    uint8_t     allow_vfd_plugins;
    /* path confinement for the file-reference actions (see Section 3.4) */
    const char *allowed_path_prefix;   /* absolute; NULL = no prefix; copied on set */
} H5_policy_value_t;
```

It deliberately carries only authorization controls — not resource budgets,
heuristics, or analysis settings, which are inspection concerns (Section 2.1),
not authorization. Every field it exposes is a control the library actually
enforces.

**Versioned and self-describing.** The value begins with `version` and
`struct_size`, which the caller sets to the layout it compiled against. This lets
the value gain fields in a later release without breaking binaries built against
an earlier one: the library reads that preamble, honors the fields the caller's
version defines, and defaults the rest. A value from a *newer* layout than the
library understands is rejected, because the library cannot honor fields it does
not know (Section 4.3).

**The prefix string is copied, never borrowed.** Setting a policy, with
`H5Pset_policy_profile` (for `confined`) or `H5Pset_policy_value`, copies the
prefix string into the FAPL, so the caller may free or reuse its buffer as soon
as the call returns. The FAPL owns its copy: `H5Pcopy` duplicates it and
`H5Pclose` frees it. The file's snapshot takes its own copy at open
(Section 4.1), so it never refers to FAPL memory. `H5Pget_policy_value` returns
the prefix as a newly allocated string that the caller frees with
`H5free_memory`, or `NULL` when there is none — the same convention as
`H5Pget_class_name`. Prefixes in FAPLs are compared as text: the tidied text
stored when the prefix was set (Section 3.4), never by pointer and without
following symbolic links, so `/tmp/job17` and `/private/tmp/job17` are different
prefixes in two FAPLs. For the reopen rule, what is compared is the directory
each open resolves its prefix to, and there those two are the same (Sections 3.2
and 3.4). Example [A.1.3](#ex-a13) traces each copy of the prefix.

**A prefix in a custom value.** A custom value may set `allowed_path_prefix` or
leave it `NULL`. A prefix that is empty, relative, or on the deny list is
rejected when the value is set. What `NULL` means depends on which
file-reference actions the value allows:

- **It allows none**, as `strict` does: the prefix plays no part, because no
  reference is followed at all.
- **It allows some, and restricts something else** — for example, `strict` with
  external storage allowed: an allowed reference may resolve to any path, except
  a path on the deny list or a path through a symbolic link (Section 3.4;
  Example [A.3.3](#ex-a33)). It is not limited to one directory. Only a custom value
  produces this case; an application that wants references kept inside one
  directory sets a prefix, or uses `confined`.
- **It restricts nothing**, as `legacy` does: references are unconfined, as in
  HDF5 today.

**Custom values.** An application that needs something between the presets builds
a value by **clone-and-adjust**: set a preset on a scratch FAPL, read its value
back, change the fields it needs, and set the result. The stored value is the complete, resolved
value — not a base name plus overrides (which could silently change meaning if the
base profile were later redefined) — so an open file's policy never depends on a
mutable template.

```c
hid_t tmp = H5Pcreate(H5P_FILE_ACCESS);              /* scratch FAPL */
H5Pset_policy_profile(tmp, H5_POLICY_LEGACY, NULL);  /* the preset to start from */
H5_policy_value_t policy = { .version = H5_POLICY_VERSION,
                            .struct_size = sizeof(policy) };
H5Pget_policy_value(tmp, &policy);   /* legacy's value */
policy.allow_external_storage = 0;   /* deny external storage ... */
policy.allow_external_links   = 0;   /* ... and external links   */
H5Pset_policy_value(fapl, &policy);
H5Pclose(tmp);
```

Starting from `confined` works the same way; the value read back then carries an
allocated copy of the root, which the caller frees with `H5free_memory`. A FAPL
with no policy set also works as the starting point: its value is the library
default's, today `legacy`'s. Setting `legacy` explicitly, as above, keeps the
starting point fixed if the library default ever changes. Example
[A.1.2](#ex-a12) shows the pattern step by step.

**Setting and querying.** Two calls set a policy and two read it back:

- **by name** — `H5Pset_policy_profile(fapl, profile, root)` sets `legacy`,
  `confined`, or `strict`, or clears it with `H5_POLICY_UNSET`;
  `H5Pget_policy_profile` reports how the policy was set: one of those three
  names, `H5_POLICY_CUSTOM`, or `H5_POLICY_UNSET` when none is set.
- **by value** — `H5Pset_policy_value(fapl, &value)` sets any value;
  `H5Pget_policy_value` returns the effective fields, whichever way the policy was
  set.

You never set `H5_POLICY_CUSTOM`; it is an *output* only. Setting a value makes
the policy custom, so `H5Pget_policy_profile` then reports `H5_POLICY_CUSTOM` —
**even if the value matches a preset**, because the name records *how* the policy
was set, not what it equals. The profile name is **informational**; enforcement is
driven by the **value**, never the name.
Example [A.1.1](#ex-a11) shows the reported name changing to `H5_POLICY_CUSTOM`.

### 3.4 Enforcement semantics

The policy in force — the resolved value while the file is being opened, and the
snapshot after that (Section 4.1) — is consulted at the point each action would
cross a trust boundary. This section says where that happens, when,
what a denial looks like, and how the policy composes with controls that already
exist.

**Where each action is gated.** Each inventoried action has a single enforcement
point — the site at which the library would perform the crossing — where it
consults the policy in force before proceeding:

| Action | Enforcement point | Checked when |
| --- | --- | --- |
| External storage | external-file-list read and write path | raw bytes would be read from, or written to, an external file |
| Virtual dataset (VDS) | source-dataset open | a source file would be opened to satisfy a read or a write |
| External link (the library's built-in external-link class) | link-class dispatch, before the class's traversal callback runs; the built-in external-link class is recognized by its implementation | the link would be followed to open its target |
| External reference | reference dereference: the library's reopen of the referenced file, reached from `H5Ropen_object`, `H5Ropen_region`, `H5Ropen_attr`, `H5Rget_obj_type3`, and `H5Rget_obj_name` | a file named in a reference read from the file would be opened |
| Multi-driver member | the multi driver's member open while it decodes the superblock | a member file would be opened under a name stored in the file |
| Dynamic filter plugin | filter pipeline / plugin loader | a non-core filter (dynamically loaded, cached, or application-registered) would be loaded or invoked |
| User-defined link class (any other link class, including one registered in place of the built-in external-link class) | link-class dispatch, before each callback that receives link data stored in the file | the class's traversal, query, delete, copy, or move callback would run |
| VOL connector plugin | connector selection at open | the open would use a VOL connector that was loaded as a plugin, by this open or earlier |
| VFD plugin | driver selection at open | the open would use a VFD that was loaded as a plugin, by this open or earlier |

**The gate fires at the crossing, not on inspection.** Enforcement triggers when
the library would *perform* the action — open the external file, follow the link,
load the plugin — not when an application merely reads metadata that *describes*
it. Reading a dataset's shape, datatype, or filter list, an external link's
stored target, or the references a dataset holds, including the file names in
them, is inspection and stays available under every profile; only the crossing
itself is gated. This keeps a denying profile compatible with safe inspection
(Section 3.5) and makes the denial deterministic — it occurs exactly when, and
only when, the boundary would be crossed.
Example [A.2.1](#ex-a21) shows which calls succeed and which one is denied.

**Path confinement (file-reference actions).** For the file-reference
family, a permitted action is additionally constrained in *where* it may resolve.
Confinement covers **local filesystem** references:

- an **allowed prefix** — the root supplied with `confined`, or a custom value's
  `allowed_path_prefix` (Section 3.3) — under which the resolved target must
  lie, matched by whole path component (a prefix of `/srv/jobs/17` does not
  admit `/srv/jobs/170`). The prefix is absolute, and its text is tidied when it
  is set the same way as a reference's (below): made absolute and `..` segments
  collapsed, as text, without following symbolic links, so `/tmp/job17` stays
  `/tmp/job17`. It is the application's own declaration and is taken as given.
  At open, the library turns it into a **held directory** (below);
- a **deny list** of always-refused paths: `/proc`, `/sys`, and `/dev`. It
  applies under every policy that restricts anything, including a custom value
  with no prefix, but not under `legacy`, which keeps historical behavior. It is
  checked on the canonical path, matched by whole path component, and takes
  precedence over the allowed prefix. It is a backstop for the most sensitive
  system paths, not a substitute for a prefix: only a prefix confines a reference
  to the application's own data;
- each reference is **canonicalized** — made absolute and `..` segments
  collapsed, as text, without resolving symbolic links — so it cannot escape the
  prefix through `..` (the prefix's own symbolic links are followed once, when
  the prefix directory is opened, below). What is canonicalized is each path
  libhdf5 would actually open — each *candidate* (below) — not only the name
  stored in the file; a candidate still relative after its prefix is added is
  made absolute with the current directory (`getcwd()`); and
- a confined reference **does not follow symbolic links**: a symlink in the path
  beneath the allowed prefix — or anywhere in the path when there is no prefix —
  is refused (Example [A.3.5](#ex-a35)); a symlink within the prefix itself is
  the application's own choice and is followed. The refusal is made while the
  reference is opened, by the walk below, not by a check before the open, so
  there is no gap in which a link can be swapped in.

**Candidate paths.** libhdf5 does not always open the name stored in the file.
External storage opens a relative name under the external-file prefix
(`H5Pset_efile_prefix` or `HDF5_EXTFILE_PREFIX`, which may start with
`${ORIGIN}`, the file's own directory). External links and VDS sources try
several candidates in turn and use the first that opens: the stored name, if
absolute; then its last component under each directory in `HDF5_EXT_PREFIX` or
`HDF5_VDS_PREFIX`, under the property prefix (`H5Pset_elink_prefix`,
`H5Pset_virtual_prefix`), under the parent file's directory, from the current
directory, and under the parent's resolved directory. That is how a file moved
to another machine still finds its links. Under a policy that restricts
anything:

- **every candidate is checked before it is tried**, and before the external
  file cache is consulted for it, by the rules above;
- **a denied candidate is skipped without being opened or looked up** — the
  filesystem is not asked about it at all — and the next is tried, so a link
  that stored `/old/host/data/b.h5` still finds `/srv/jobs/17/b.h5` when the
  external-link prefix is `/srv/jobs/17` (Example [A.3.7](#ex-a37)); and
- if no allowed candidate opens and at least one was skipped, the action fails
  with the **policy-denial error**. It fails as "not found" — or, for a VDS
  source, gives fill values — only when every candidate was allowed and none
  exists.

Example [A.3.7](#ex-a37) follows an external link through its candidates.

**Opening a confined reference: the walk.** The text of a path does not show
which components are symbolic links, and checking each component (`lstat`) and
then opening the path leaves a gap in which one can be replaced by a link. So
every confined reference is opened by one mechanism, *the walk*. It starts from
a directory handle the library trusts — the held prefix directory (below) when
there is a prefix, `/` when there is none — and opens each component relative to
the directory opened just before it, refusing a symbolic link at every step (on
POSIX, `openat` with `O_NOFOLLOW`, and `O_DIRECTORY` for a directory). Each step
checks and opens in one call, from a directory that is already open, so nothing
can be swapped in between. Where the platform offers it, a single call does the
same (`openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` on Linux,
`O_NOFOLLOW_ANY` on macOS); the walk is the portable form. Example
[A.3.5](#ex-a35) follows it step by step.

- **Creating a file.** A write to external storage creates the file if it does
  not exist, as libhdf5 does today (`O_CREAT`). The walk opens the directories,
  then opens or creates only the last component, still refusing a symbolic link
  (`O_CREAT | O_NOFOLLOW`), so a link planted under the file's name is refused,
  not followed. The walk never creates a directory.
- **Who does the final open.** libhdf5 opens an external-storage file itself,
  and the walk replaces that open. Every other confined reference — a
  multi-driver member opened under a stored name, an external-link target, a VDS
  source, an external-reference target — is opened by a file driver, whose open
  callback takes only a path string; opening the path again there would undo the
  walk. So the driver interface gains an optional callback that opens a file
  relative to a directory handle (illustratively `open_at`), which the library's
  drivers for local files, `sec2` among them, provide. The library walks to the
  last directory and passes the driver that directory and the last component.
  Under a policy that restricts anything, a reference whose driver lacks the
  callback is refused; with no policy, drivers open by path as today.
- **Platforms.** The walk needs a directory-relative open (`openat` on POSIX).
  On a platform without one — Windows today, where libhdf5 opens files by path —
  the library cannot open a confined reference safely, so it rejects, with the
  unsupported-policy error, any policy that restricts anything while allowing a
  file reference, rather than accepting it and refusing every reference it
  allows (Sections 4.3 and 5.3).

**The held prefix directory.** When the policy is resolved at open (Section
4.1), the library opens the prefix directory once and holds it for the file's
lifetime:

- **Opening it.** Symbolic links within the prefix are followed, once; they are
  the application's own choice. If the directory cannot be opened, or resolves
  to a path on the deny list (as a prefix that is itself a symbolic link into
  `/dev` would), every reference that needs it is refused.
- **Two names.** The prefix then has two names: the text as written and the path
  it resolved to (on macOS, `/tmp/job17` and `/private/tmp/job17`). Both are
  needed because a reference is tidied without following links, so one spelled
  through the resolved path, or made absolute through `getcwd()`, would not
  match the written name alone (Example [A.3.2](#ex-a32)).
- **Checking a reference.** A reference is handled in two steps. Its text is
  checked against the two names, which decides whether it is inside the root.
  Then the part after the root is opened by the walk, starting from the held
  directory, which decides what is read. For `/private/tmp/job17/data/a.bin`,
  the check finds it under the resolved name, and the walk opens `data`, then
  `a.bin`, beneath the held directory. `/etc/passwd` is under neither name and
  is refused without being opened.
- **When a link changes.** Because the directory is held, a later change to a
  symbolic link within the prefix does not affect a file already open; the next
  open resolves the prefix again.
- **Reopening the file.** A reopen resolves its prefix too, and matches the open
  file's policy only if that is the same directory (device and inode on POSIX).
  So the same prefix text pointing somewhere new fails, and a different prefix
  text that names the same directory succeeds (Section 3.2). On a match, the
  reopen uses the held directory already in the shared state and closes the one
  it opened for the comparison.
- **Ownership.** The held directory is a handle the library owns — on POSIX, a
  read-only directory descriptor opened close-on-exec — and is never exposed. A
  FAPL, including one from `H5Fget_access_plist` or `H5Pcopy`, holds only the
  prefix text. The handle is reference-counted: the file's shared state holds
  one reference, and each file opened through the file (an external-link target,
  VDS source, or external-reference target) takes its own rather than resolving
  the prefix again. The shared state releases its reference when the last open
  of the file closes, or when the open fails; the directory is closed when the
  last reference is released, so it stays valid for a child still in use after
  the parent closes.

Only the allowed prefix is the application's to set; the deny list,
canonicalization, and symlink refusal are library behavior. Three extensions are
**out of scope, left to Section 5.3**: following symbolic links
race-safely, Windows-specific path rules (device names, UNC paths,
case-insensitivity), and object-store / non-POSIX namespaces.
Examples [A.3.1](#ex-a31)–[A.3.7](#ex-a37) work through these rules: `..` and
symlinks, a root that contains a symlink, the deny list with no prefix, the deny
list overriding the prefix, a symlink pointing into the deny list, multi-driver
member files, and an external link's candidate paths.

**The plugin gate.** Denying a plugin takes more than refusing a fresh load,
because a non-core filter may already be registered or cached. The gate
therefore:

- identifies **core** filters by the library's own **built-in implementations**,
  not by filter ID or the mutable registration table, so a non-core filter
  cannot be disguised as core;
- checks the policy when the pipeline would **engage** a non-core filter for a
  read or write, again immediately **before the filter callback runs**, and
  **before any plugin search or load** — so a denial causes no filesystem
  search, no library load, and no plugin code to run; and
- keeps cached plugins identifiable by origin, so a denying file cannot reach
  **cached** external code through the registry.
  Example [A.4.3](#ex-a43) shows a cached plugin being denied.

Every filter that is not one of the library's built-in implementations is
non-core, whatever its origin — including one the application registered itself
with `H5Zregister` — and a denying policy denies it. For example, a dataset
compressed with h5py's LZF filter, which h5py registers this way, cannot be read
under `strict`. An application that needs such a filter for a file must allow
dynamic filters for that file, or build the codec into the library so that it
becomes core (Section 5.1).
Example [A.4.4](#ex-a44) works through h5py's LZF filter.

**The link-class gate.** libhdf5 handles every link other than a hard or soft
link by looking up a **link class** by the type stored in the link and calling
that class's callbacks; following an external link is a call to the built-in
external-link class's traversal callback. `H5Lregister` can add a class or
replace a registered one, including the built-in external-link class (type 64),
and the table keeps only the latest. A check inside the external-link code would
therefore be skipped by a replacement class. The gate sits at link-class
dispatch instead:

- it identifies the **built-in external-link class by its implementation** — the
  library's own traversal function — not by link type or the registration table,
  so a class registered under type 64 is not an external link. A link of the
  built-in class is checked as an external link, by the rules above, before its
  traversal begins;
- every other class is a **user-defined link class**, whatever its type and
  whoever registered it, and a denying policy denies it, as it denies a filter
  registered with `H5Zregister`: the application supplied the code, but the file
  chooses when it runs and with what data. The check runs before each callback
  that receives link data stored in the file — traversal, query, delete, copy,
  and move. The create callback, whose data comes from the application, is not
  gated; and
- a denied query is handled as libhdf5 already handles a class that is not
  registered: `H5Literate`, `H5Lget_info`, and `H5Lget_val` succeed, reporting a
  value size of 0 and an empty value, so listing a group stays inspection.
  Following, deleting, copying, or moving the link fails with the policy-denial
  error.

Example [A.4.5](#ex-a45) works through a replaced external-link class.

**Composition with existing controls.** The policy composes with the library's
existing plugin controls as an **intersection**, never an override: the effective
permission is the policy *and* the H5PL loading-state mask *and*
`HDF5_PLUGIN_PRELOAD` *and* any build-time signature requirement. Each of the
policy's three plugin controls meets the mask bit for the same kind of plugin:
filters with `H5PL_FILTER_PLUGIN`, VOL connectors with `H5PL_VOL_PLUGIN`, and
VFDs with `H5PL_VFD_PLUGIN`. A policy can only *tighten* an existing
restriction, never relax it — in particular, no profile can re-enable loading
that `HDF5_PLUGIN_PRELOAD` has disabled.
(`HDF5_PLUGIN_PRELOAD` is the existing, coarse, process-global deny that this
per-file, per-action policy refines.)
For VOL connector and VFD plugins the controls act at different moments. Such a
plugin is loaded before any file is opened — when the application registers it
or sets it on a FAPL by name or value, or when the library reads
`HDF5_VOL_CONNECTOR` or `HDF5_DRIVER` at startup — so the loading-state mask and
`HDF5_PLUGIN_PRELOAD` decide whether it loads, and the policy decides, when a
file is opened, whether that file may use it (Section 4.1).
Examples [A.4.1](#ex-a41) and [A.4.2](#ex-a42) show the intersection.

**Failure is safe and visible.** A denied action fails with a **distinct,
documented error** — distinguishable from "file corrupt," "not found," or
"filter unavailable" — that identifies the action, the target as the file stores
it (a file name, member template, filter ID, or plugin name), and the policy in
force, so an application can tell a policy denial from any other failure and
point a user at the opt-in. The error is also how an application learns what a
refused open asked for, because such an open returns no file to inspect (Section
3.5). For a virtual dataset, a source file the policy refuses makes the
read fail with this error; it is never replaced by fill values, as a missing
source file is, because then a denial would look like data not yet written.
libhdf5 opens VDS sources in a mode that treats a failed open as a missing file,
so a denial is kept as its own status through the whole lookup and never falls
through to the next candidate's "not found" or to fill values. Each candidate is
checked before it is tried, and a denied candidate is never opened or looked up,
so the outcome never depends on whether a denied path exists. Evaluation is
**fail-closed**: if the policy cannot be evaluated, the action is denied. This
is requirement 5.
Example [A.2.2](#ex-a22) shows how an application tells a denial from an unsupported
policy.

**Propagation to files opened through a file.** When a permitted action opens
another HDF5 file — an external link's target, a VDS source, or the target of an
external reference — the parent file's policy must flow into that child open, so
trust cannot be escaped in one hop. The parent's policy is placed in the FAPL
used for the child open before that open begins, so it governs the child's own
early opens as well (Section 4.1). Multi-driver member files are not child files
in this sense: they are parts of the same file, opened during its open under its
own resolved policy. Where the application has also set an external-link access
FAPL, the parent's policy still governs the linked file. If the elink FAPL has a
policy set — any profile, `legacy` included, or a custom value — that differs
from the parent's, following the link fails with a clear error, as for a
conflicting reopen (Section 3.2), rather than silently using the parent's
policy. An elink FAPL with no policy set (`H5_POLICY_UNSET`, Section 3.3) is
unaffected, so one used only to choose a driver or cache settings for linked
files keeps working.
An application can also set an external-link callback (`H5Pset_elink_cb`).
libhdf5 calls it just before the target is opened, and it may change both the
FAPL and the access flags. A link the policy denies is refused before the
callback runs, and the FAPL is checked again after it returns, by the rule
above: a policy the callback set that differs from the parent's makes following
the link fail. The access mode is different: it is the application's choice —
the parent's by default, or another through `H5Pset_elink_acc_flags` or the
callback — and the policy does not change it, because a file cannot make that
choice; only the application's code can.
Letting the elink FAPL *tighten* a linked file is a possible later refinement,
not proposed here.
Examples [A.5.2](#ex-a52), [A.5.3](#ex-a53), and [A.5.6](#ex-a56) show propagation, the external-link FAPL, and
a virtual dataset.

An external reference is followed after it has been read, possibly after the
file it came from has closed, so the library records the source file's policy
and access mode in each external reference when `H5Dread` or `H5Aread` decodes
it. Following the reference opens the target under that recorded policy. libhdf5
opens the target with the reference access property list passed to
`H5Ropen_object` and the related calls; that list is treated like an
external-link FAPL: a list with no policy set changes nothing, and one whose
policy differs from the recorded one makes following the reference fail. If the
target file is already open, the reopen rule applies (Section 3.2).

libhdf5 today opens a reference's target read-write, whatever the source file's
access mode. When the source file's policy denies or confines any action,
following an external reference instead opens the target read-only if the source
file was opened read-only, and read-write if it was opened read-write, as
external-link targets and VDS sources are by default. If the target is already
open, the reference joins that open when it asks for no more access than the
open has, and the target keeps the access mode it already has; a read-write
request on a file already open read-only fails, as any such reopen does in
libhdf5 today. Under `legacy`, or with no policy set, the target is opened
read-write, as today. Example [A.5.7](#ex-a57) follows an external reference
under `confined`.

### 3.5 Detectability

**What it provides.** An application can ask, for a file or an object within it,
**which trust-boundary crossings the file declares — which action, and what
target the file names — without performing any of them.** For a dataset: does it
use external or virtual storage, and which file names does it store? For a group
or link: is there an external link, and to what stored file name, or a link of a
user-defined class? For a dataset or attribute: does its datatype hold
references? A reference may name another file, but which file is stored in the
data, not the metadata, so the query reports only that the object holds
references; an application that wants to know where they point reads them and
asks each one with `H5Rget_file_name`, which opens nothing. The lightweight
check reports `UNDETERMINED` for such an object. For the file: does it use the
multi driver, and which member names does its superblock store; and does a
pipeline use a non-core filter? Every answer is drawn from metadata alone — no
external file is opened, no plugin is loaded, and no link-class callback runs.

**Declared, not resolved.** A query gives each target as the file stores it, and
says whether a stored name is relative. That is not necessarily the path libhdf5
would open: the path depends on the external-file prefix, the external-link and
VDS prefixes and environment variables, the current directory, and which
candidates exist when the read happens (Section 3.4), none of which is in the
file. A declared crossing is also only a potential one: a VDS source is opened
only if a read's selection reaches it, a filter runs only when a chunk is read,
and an external link only when it is followed. A query therefore says where a
file *may* reach; the gate still checks every actual path when it is used.

**Files that cannot be opened.** The queries take an open file or object. An
open the policy refuses before it returns — a multi-driver file whose member
needs a stored name the policy denies, or an open through a denied VOL connector
or VFD plugin — gives no handle to query. Its policy-denial error reports
instead what was refused: the action and the target the file stored, such as the
member template (Section 3.4; Example [A.3.6](#ex-a36)).

**It is inspection, so it works under any policy.** Because detection reads only
metadata — the same inspection §3.4 leaves ungated — it succeeds even under
`strict`, where the crossings themselves would be denied. This is what lets a
cautious application, or a security analyst, **examine an untrusted file and see
exactly where it would reach, without ever letting it reach there.** Detection
does not require a policy to be set.
Examples [A.2.4](#ex-a24) and [A.2.5](#ex-a25) show the queries in use.

**Representative shape** (names illustrative; the API shape is settled in
Section 3.6). The detectable facts are offered at two scopes — a
single object or the whole file — and two levels of detail — a full list of
crossings, or a lightweight tri-state summary:

| | Lightweight (tri-state) | Full (each crossing, by callback) |
| --- | --- | --- |
| Per-object | `H5Oget_crossing_status` | `H5Oiterate_crossings` |
| Per-file | `H5Fget_crossing_status` | `H5Fiterate_crossings` |

The **full** query calls an application callback once for each declared
crossing, without performing any of them — no other file is opened, no plugin is
loaded, and no link is followed:

```c
static herr_t
on_crossing(const H5_crossing_t *c, void *op_data)
{
    /* c->action:      which action (external storage, VDS source, ...)
       c->object_path: the object that declares it
       c->target:      the target as stored: a file name or member template;
                       for a filter, its id; for a user-defined link, its type
       c->is_relative: whether a stored name is relative (Section 3.4) */
    return 0;                                    /* nonzero stops the walk */
}

H5Oiterate_crossings(obj_id, on_crossing, op_data);    /* one object */
H5Fiterate_crossings(file_id, on_crossing, op_data);   /* the whole file */
```

The library owns everything the callback receives, and it is valid only during
the call; an application that keeps a target copies it. Nothing is allocated for
the caller, so there is nothing to free. As with `H5Literate` and `H5Ovisit`, a
positive return stops the walk and is returned, and a negative one stops it with
failure.

**What each query visits.** The per-object query examines that object alone: its
storage, filter pipeline, datatype, and attributes, and for a group its own
links. The per-file query visits every object reachable from the root group
once, by address, following hard links only, as `H5Ovisit` does, so a group that
hard-links back to an ancestor is visited once and the walk ends. Soft,
external, and user-defined links are reported, never followed; no other file is
opened, so a cycle across files cannot arise. The walk's cost grows with the
number of objects and links in the file, and the callback can stop it at any
point.

The **lightweight** check answers, as a tri-state, whether an object or the
whole file declares any crossing — `SELF_CONTAINED` (none), `CROSSES_BOUNDARY`
(at least one), or `UNDETERMINED` (cannot classify) — for a single object
(`H5Oget_crossing_status`) or the whole file (`H5Fget_crossing_status`),
visiting what the full query visits. It serves the common "just tell me whether
this is safe to read plainly" triage, in the spirit of the tri-state
detectability property raised in the h5py discussion (requirement 6).

**A complement to enforcement, not a substitute.** Detectability lets an
application make an *informed* decision and supports inspection-only tools, but it
does not replace the gate: an application that merely *can* detect a crossing is
not protected unless it also *acts* on what it finds. Enforcement protects an
application that selects a denying policy — and, once the default migrates to
deny (Section 5.1), also one that does nothing; detection serves the one that
chooses to look first. Detection *instead of* enforcement — "detect-only" — is
the weaker alternative set aside in requirement 6.

### 3.6 API shape: a dedicated interface vs. extending H5PL

The preceding subsections used illustrative names; this subsection settles the one
genuinely open structural question — **where the policy interface lives.** Two
options were considered.

**Option A — extend H5PL (the plugin layer).** Extending H5PL is the direction a
prior proposal took, and the choice the issue explicitly posed, so it is weighed
here. The approach adds the policy to the existing plugin module: a profile or
value set on a FAPL, snapshotted at open, consulted when a filter would load. Its
strength is reuse — it builds on the module that already owns plugin loading, the
mechanism is already worked out, and the change is additive. Its weakness is scope: the
policy also governs external storage, VDS, external links, external references,
and multi-driver member files — actions with no connection to plugin loading —
so housing a library-wide policy in the plugin module is a poor fit. The
functions would carry an `H5PL` prefix while governing things that are not
plugins, and the plugin module would hold a policy of which it uses only one
part.

**Option B — a dedicated, library-wide policy interface (recommended).** Give the
policy its own interface: the property lives on the file access property list
(`H5Pset_policy_profile` and `H5Pset_policy_value`, and their getters), and the
detectability queries on the object and file layers (`H5Oiterate_crossings`,
`H5Fget_crossing_status`, and the rest). This interface **owns** the policy value;
each subsystem **consumes** the part that bears on it — the external-storage,
VDS, external-link, external-reference, and multi-driver member sites consume
the file-reference controls, link-class dispatch consumes the user-defined link
class control, and the plugin layer (H5PL) consumes the three plugin controls at
its own chokepoints. The result is honest naming, the right architectural home
for a whole-file concern, a plugin module left focused on plugins, and all nine
actions covered uniformly. The cost is a new public surface to design and
maintain.

**This RFC recommends Option B.** The deciding reason is scope: the policy is a
property of *the whole open file*, spanning actions across several subsystems —
storage, VDS, external links, references, multi-driver members, and plugins —
not a plugin-loading setting. Housing it in the plugin module would make the
naming misleading and leave the plugin layer holding controls it never uses. The
prior H5PL proposal reaches the same doubt in its own open questions, asking
whether a cross-module policy should sit in H5PL at all, or in a dedicated
interface that H5PL merely consumes from. The names used throughout Sections
3.2–3.5 are the Option-B forms.

**The proposed interface.** Option B adds nine functions to the public API. All
names are illustrative.

| Function | What it does | Section |
| --- | --- | --- |
| `H5Pset_policy_profile(fapl, profile, root)` | sets a named profile on a FAPL: `legacy`, `strict`, or `confined`, which requires `root` | 3.3 |
| `H5Pget_policy_profile(fapl, &profile)` | reports how the FAPL's policy was set: a preset's name, `H5_POLICY_CUSTOM`, or `H5_POLICY_UNSET` when none is set | 3.3 |
| `H5Pset_policy_value(fapl, &value)` | sets a custom value on a FAPL | 3.3 |
| `H5Pget_policy_value(fapl, &value)` | returns the FAPL's effective value, whichever way it was set | 3.3 |
| `H5get_policy_support(&support)` | reports which increments of this RFC the running library provides; a library-level call, since it takes no FAPL | 4.3 |
| `H5Oget_crossing_status`, `H5Fget_crossing_status` | answer, for an object or the whole file, whether it declares any trust-boundary crossing (tri-state) | 3.5 |
| `H5Oiterate_crossings`, `H5Fiterate_crossings` | call an application callback for each crossing an object or the whole file declares, with its target as stored | 3.5 |

It also adds these types, flag, and errors:

| Addition | What it is | Section |
| --- | --- | --- |
| `H5_policy_profile_t` | the profile enum: `LEGACY`, `CONFINED`, `STRICT`, the output marker `CUSTOM`, and `UNSET` for no policy set | 3.3 |
| `H5_policy_value_t` | the policy value: nine allow/deny fields and an allowed prefix | 3.3 |
| `H5_policy_support_t` | what the support query returns: one flag per increment | 4.3 |
| `H5_crossing_t`, and the tri-state result | what the crossing callback receives, and what the lightweight queries return | 3.5 |
| `H5VL_CAP_FLAG_POLICY_ENFORCEMENT` | a VOL capability flag: the connector enforces the policy it receives | 4.1 |
| the policy-denial error | raised when a crossing is denied | 3.4 |
| the unsupported-policy error | raised when a policy asks for a control the release does not provide | 4.3 |

No existing function changes signature. `H5Fget_access_plist` returns a FAPL that
carries the policy in force, so the two getters also work on an open file
(Section 3.2).

**Prior art, and what stays in place.** Two existing pieces inform this interface
and remain beneath it:

- The **prior H5PL policy-profile proposal** is the source of the reused
  mechanism — a policy value set on a FAPL and snapshotted into shared file state
  at open (Section 3.2). Under Option B the mechanism is kept; only its *home*
  moves from the plugin module to the dedicated interface.
- **`HDF5_PLUGIN_PRELOAD`** and **`H5PLset_loading_state`** are the existing,
  coarse, process-global plugin controls. They are unchanged: the new per-file
  policy composes with them as an intersection (Section 3.4) and can only tighten,
  never relax, what they allow. H5PL remains the enforcement site for the plugin
  controls; the dedicated interface decides *whether* each is set for a given
  file, and H5PL enforces it.

## 4. Implementation and test plan

### 4.1 Implementation approach

The design reduces to a thin seam over code paths the library already has. The
policy touches the library at four kinds of point, each an existing seam rather
than new infrastructure:

- **one declaration point** — the policy is set on the FAPL (Section 3.2), through
  the same property-list machinery that already carries driver and cache settings;
- **one resolution point** — on entry to `H5Fopen` / `H5Fcreate`, the policy is
  resolved from the incoming FAPL and validated, once; this resolved value
  governs every gate that fires during the open;
- **one snapshot point** — when the file's shared state is created, that same
  resolved value is copied into it, where it is immutable for the file's lifetime
  (Section 3.2);
- **one consultation pattern** — at each action's chokepoint (the sites in the
  Section 3.4 table), the library reads the policy in force and allows or denies
  before proceeding.

**The policy governs from the start of the open, not from the snapshot.** Some
gates fire while the file is being opened, before its shared state exists. In
the library's open sequence — `H5Fopen`, the VOL connector's file-open callback,
`H5F_open`, `H5FD_open`, the search for an already-open file, creation of the
shared state, then the superblock read — they are:

- the **VOL connector** — before its file-open callback runs, the open fails if
  the connector was loaded as a plugin and the policy denies VOL connector
  plugins; and
- the **VFD** — before `H5FD_open`, the open fails if the driver was loaded as a
  plugin and the policy denies VFD plugins.

These gates decide whether this file may *use* a connector or driver, not
whether it is loaded. A VOL connector or VFD plugin is loaded earlier, before
any file or policy is involved: when the application registers it
(`H5VLregister_connector_by_name`), sets it on a FAPL (`H5Pset_driver_by_name`),
or names it in `HDF5_VOL_CONNECTOR` or `HDF5_DRIVER`, which the library reads at
startup. Whether it may load at all is decided then, by the loading-state mask
and `HDF5_PLUGIN_PRELOAD` (Section 3.4). Any code the plugin runs when it is
loaded and registered has therefore already run before a policy exists; a policy
limits what the plugin does with a file, and only the loading controls keep its
code out of the process. The file never chooses these plugins; the policy keeps
a file's I/O off a third-party connector or driver that the application's
environment selected but the policy does not allow. So that the open can tell,
the library records, when it registers a connector or driver, whether it came
from a plugin. The record belongs to the registered connector or driver, not to
the open that loaded it, so the gates apply however and whenever it was loaded:
while setting up this open's FAPL, when an earlier FAPL was set up, or from the
environment at startup. A plugin that is already registered is reused without
being loaded again — `H5Pset_driver_by_name` finds it and returns it — and the
gate refuses it just the same, as it does a cached filter (Section 3.4).

The member files of a multi-driver file are opened in two phases. During
`H5FD_open`, the driver opens a member for each entry in the application's map,
under the templates the application gave in `H5Pset_fapl_multi`; with the
`relax` flag, a member that does not exist is skipped. Those names are the
application's own choice (Section 2.1). After the shared state exists, the
superblock is read from the superblock member, which the first phase opened
under the application's name, so the file cannot choose where its own superblock
comes from. The driver then adopts the map and the name templates stored in the
file and opens each member that is still missing: one the file's map uses but
the application's did not, or one the first phase skipped. Only those opens use
a name the file chose. Each is checked then, like any other file reference,
against the snapshot (Section 3.4), before the member is opened; a refused
member fails the open, which has not yet returned. A file whose members were all
opened under the application's names crosses nothing, so it opens even under
`strict`. Every member opened in the second phase is checked, even when its
stored name equals the application's template, because the file caused that
open.

The multi driver is written against the public API and opens its members with
`H5FDopen`, so it has no handle on the policy. The check therefore runs in the
library's driver-open path rather than in the driver: an open made while the
driver decodes the superblock of a file being opened is recognized as a member
open under a stored name and checked against that file's snapshot and held
directory. A member that is allowed is opened by the walk, through the member
driver's directory-relative open (Section 3.4). A policy denial is recorded on
the open in progress and fails it, even with `relax`, which otherwise skips a
member that cannot be opened: a denied member is not a missing one.

There is no snapshot yet for the early gates to consult. Enforcement therefore
runs in two phases over **one resolved value**:

1. **Pre-snapshot phase.** The policy is resolved from the incoming FAPL once,
   at entry to `H5Fopen` / `H5Fcreate`. The VOL connector and VFD gates consult
   that resolved value. A policy that is malformed or cannot be evaluated is
   rejected here, before any connector or driver code runs for this file
   (fail-closed, requirement 5).
2. **Snapshot phase.** When the shared state is created, the **same resolved
   value** is copied into it. The FAPL is not read again. From then on every
   gate consults the snapshot, which is immutable for the file's lifetime.

Because both phases use a single resolution, the policy that governed the early
gates is exactly the policy that governs the rest of the file's life. Nothing
can change it in between: not the FAPL, and not the file's own bytes, since none
have been read when the policy is resolved.
Example [A.5.4](#ex-a54) shows two opens denied before the snapshot exists.

Two consequences follow for opens that are not a simple first open:

- **Reopening an already-open file.** The library finds that a file is already
  open only after `H5FD_open`, when it searches for an existing shared state.
  The match-or-fail rule (Section 3.2) is applied then: the incoming resolved
  policy is compared with the one in the shared state before the reopen joins
  it, and on a mismatch the new driver handle is closed and the open fails. This
  is safe because everything opened before the comparison was named by the
  application and passed the incoming policy's own gates, and a reopen does not
  read the superblock again, so nothing the file chose has run.
- **Files opened through a file.** When a permitted action opens a child file
  (an external-link target or a VDS source), the child's own early gates — its
  VOL connector and its VFD — also fire before the child's snapshot exists.
  Propagation (Section 4.2, item 6) therefore delivers the parent's policy
  **through the FAPL used for the child open**, set before that open begins. The
  child then resolves it in its own pre-snapshot phase like any other open.
  Copying the policy into the child's shared state after it is created would
  come too late, because the child's connector and driver gates would already
  have run under whatever policy the child's FAPL carried.

**Non-native VOL connectors.** A VOL connector other than the native one replaces
the library's own file handling, so the native shared state, the snapshot, and the
Section 3.4 chokepoints may never be reached. Two rules keep the policy's
guarantees true for such connectors:

- **Using a connector that was loaded as a plugin is the VOL-connector-plugin
  action** and is gated in the pre-snapshot phase, by the origin recorded when
  the connector was registered, which runs no connector code. Under any policy
  that denies that action (`confined`, `strict`, or a custom value with
  `allow_vol_plugins = 0`), the open fails before any of the connector's code
  runs for it — its capability query (below) and its file-open callback.
  Allowing VFD plugins carries no such condition, because a VFD plugin sits
  beneath the native connector and every gate still runs above the files the
  library opens through it. A file the driver opens on its own is its own code
  at work, which allowing VFD plugins trusts, as allowing a VOL connector plugin
  trusts the connector.
- **A connector that is permitted to run must declare that it enforces the
  policy.** This applies to an allowed plugin connector and to one the
  application registered itself, which is not a plugin load. The declaration uses
  the library's existing VOL capability flags, through a new flag (illustratively
  `H5VL_CAP_FLAG_POLICY_ENFORCEMENT`) meaning "this connector enforces the policy
  it receives on the FAPL for every action in the Section 3.4 table." If the
  policy restricts anything — it denies at least one action or sets an allowed
  prefix — the open fails with the policy-denial error unless the connector
  reports the flag. A policy that restricts nothing, such as `legacy`, requires no
  flag. The check happens in the pre-snapshot phase, before the connector's
  file-open callback runs.

The native connector reports the flag. A pass-through connector (for example,
the asynchronous or caching connectors) reports it only when it forwards the
FAPL and the connector beneath it reports it, which the existing dynamic
capability query already supports. That query calls the connector's own code, so
the library makes it only for a connector the plugin gate has allowed, or one
the application registered itself. Under `legacy`, which restricts nothing, no
flag is required, so existing applications using any connector are unaffected.

The flag is a declaration by the connector, which the library cannot verify. A
connector that reports it but does not enforce the policy would still weaken the
guarantee. Accepting the flag places in the connector the same trust the
application already places in a connector it chose to use, and the reference
documentation states this limit explicitly.
Example [A.5.5](#ex-a55) walks through each case.

Each of those points already exists in the library, which is why this is a
bounded change rather than a rewrite. The library itself performs every gated
action: it loads connectors and drivers, opens external files and VFD members,
follows links, and loads plugins through its own code. Enforcement is therefore a
check added at an existing seam, not a new subsystem. The
FAPL-property-plus-snapshot mechanism is a well-established property-list
pattern, and the prior H5PL proposal already worked out snapshotting a policy value into shared file
state and consulting it at the filter site; this section extends that mechanism
to the steps that run before the snapshot exists, and reuses the VOL capability
flags that already describe what a connector supports. Detectability
(Section 3.5) reuses the metadata the library already parses to understand a
file, reporting it instead of acting on it. The subsections that follow enumerate
the concrete work (Section 4.2), sequence it (Section 4.3), and set out how it is
verified (Section 4.4).

### 4.2 Required implementation work

The change comprises the concrete pieces below. Most are additive and
self-contained; the two genuinely hard items — path confinement and trust
propagation — are noted as such and sequenced accordingly in Section 4.3.

1. **The dedicated API surface.** The profile enum and policy-value struct
   (Section 3.3), the FAPL property that carries them, the set/get functions (by
   name, where `confined` requires its root, and by value),
   and the detectability queries (Section 3.5) — plus validation of a custom
   value, so a malformed value is rejected before any file I/O, and ownership of
   the prefix string: copied on set, duplicated by `H5Pcopy`, freed by
   `H5Pclose`, and copied again into the snapshot (Section 3.3).
2. **Resolution and snapshot.** On entry to `H5Fopen` / `H5Fcreate`, resolve and
   validate the policy from the incoming FAPL once, and use that value for every
   gate that fires during the open. When the file's shared state is created, copy
   the same value into it (Section 4.1); make it immutable for the file's lifetime
   and reported by `H5Fget_access_plist` for audit. Every object opened
   from the file is governed by it; and because the snapshot persists in shared
   state and is consulted at the action site, an **asynchronous operation is
   governed when it runs — even if the call that queued it has already returned.**
   Apply the match-or-fail rule when the same file is opened more than once:
   after the driver open, when the library finds the existing shared state, and
   before the reopen joins it (Sections 3.2 and 4.1).
3. **The per-action chokepoints.** Insert the "consult the policy in force, then
   allow or deny" check at each of the nine action sites in the Section 3.4
   table — external storage, VDS, external links, external references,
   multi-driver members, dynamic filter plugins, user-defined link classes, VOL
   connector plugins, and VFD plugins. The VOL connector and VFD sites run
   during the open, before the snapshot exists, and consult the resolved value;
   the others, including member files opened under names stored in the file,
   consult the snapshot (Section 4.1). Record, when a VOL connector or VFD is
   registered, whether it was loaded as a plugin, and keep that record with the
   registered entry, so that an open that reuses it, without loading it again,
   is gated too. Check a multi-driver member in the library's driver-open path,
   which the driver reaches through `H5FDopen`, and keep a denial from being
   skipped by `relax` (Section 4.1).
4. **Path confinement (file-reference family).** Canonicalize the target (`..`
   collapsed, made absolute), enforce the allowed prefix and the deny list on
   every candidate path libhdf5 would try — under the external-file prefix for
   external storage, and each candidate of the external-link and VDS lookup —
   before it is tried or found in the external file cache, skip a denied
   candidate without opening it, and open the target by the walk, which refuses
   a symbolic link at every component and creates only a missing last component,
   never a directory (Section 3.4).
   Add the optional directory-relative open callback to the driver interface,
   provide it in the library's drivers for local files, and refuse a confined
   reference whose driver lacks it. Open the prefix directory when the policy is
   resolved at open, hold it in the resolved value and the snapshot for the
   file's lifetime, match a reference against the prefix both as written and as
   resolved, start the walk for every confined reference from the held
   directory, and have files opened through the file take their own reference
   count on it. Release the shared state's reference when it is destroyed or the
   open fails, close the directory when the last reference is released, and
   compare held directories by identity, not path text, for the reopen rule. The
   deferred extensions (following symlinks, Windows path rules, object-store
   namespaces) are out of scope here (Section 5.3).
5. **The plugin gate.** Identify core filters by the library's own built-in
   implementations (not by filter ID or the registration table); keep cached
   plugins identifiable by origin; and gate at each point a non-core filter could
   be loaded or invoked (Section 3.4), so a denial runs no plugin code. This is the
   self-contained piece the prior H5PL proposal already works out.
   Gate links at link-class dispatch: recognize the built-in external-link class
   by its implementation, not by link type, and check it as an external link
   before its traversal; check any other class as a user-defined link class
   before each callback that receives link data stored in the file, and treat a
   denied query as an unregistered class (Section 3.4).
6. **Trust propagation into internal opens.** Carry the parent's policy into the
   HDF5 files the library opens itself — external-link targets and VDS sources —
   by placing it in the FAPL used for the child open before that open begins, so
   the child's own early gates (its VOL connector and VFD) are governed by it
   (Section 4.1). The child's policy is the parent's, unchanged. If the child
   file is already open under a different policy, the Section 3.2 match-or-fail
   rule applies and the open fails. This is the load-bearing hard part: *every*
   internal-open site must propagate, and a missed site silently reopens the
   hole. An external-link access FAPL that carries a different policy makes
   following the link fail (Section 3.4). Refuse a denied external link before
   the external-link callback runs, and check the FAPL's policy again after it
   returns. External references need one more piece: when `H5Dread` or `H5Aread`
   decodes an external reference, record in it the source file's policy and
   access mode, and when the reference is followed, open the target under that
   policy, with that access mode when the policy restricts anything, failing if
   the reference access property list sets a different policy (Section 3.4).
7. **A distinct, fail-closed error.** Return a documented error for a policy
   denial — distinguishable from corruption, not-found, and filter-unavailable —
   that names the action, the target as stored, and the policy in force; keep it
   distinct through the external-link and VDS lookup, including the VDS mode
   that treats a failed open as a missing file, so it never becomes "not found"
   or fill values; and deny if the policy cannot be evaluated (Section 3.4,
   requirement 5).
8. **Composition with existing plugin controls.** Compute the effective plugin
   permission as the intersection of the policy with `HDF5_PLUGIN_PRELOAD` and
   `H5PLset_loading_state`, so the policy can only tighten, never relax, what those
   already allow (Section 3.4).
9. **Detectability queries.** Implement the per-object and per-file, lightweight
   and full crossing queries (Section 3.5) over the metadata the library already
   parses, performing no crossing and running no link-class callback. Report
   each target as stored; walk the file as `H5Ovisit` does, each object once,
   following only hard links; and let the policy-denial error carry the refused
   target, so a refused open still reports what it refused.
10. **The VOL policy-enforcement capability flag.** Add a new flag to the
    existing VOL capability flags (illustratively
    `H5VL_CAP_FLAG_POLICY_ENFORCEMENT`), set it in the native connector, and
    specify that a pass-through connector reports it only when it forwards the
    FAPL and the connector beneath it reports it. In the pre-snapshot phase, fail
    the open with the policy-denial error when the policy restricts anything and
    the selected non-native connector does not report the flag, before the
    connector's file-open callback runs. Query the flag only after the VOL
    connector plugin gate has allowed the connector, because the capability
    query runs the connector's code (Section 4.1).
11. **Unsupported-policy rejection and the support query.** Reject, when it is
    set and again when it is resolved at open, any policy the release cannot
    enforce in full (Section 4.3), with a distinct, documented unsupported-policy
    error; and provide the support query, `H5get_policy_support`, that reports
    which increments the running library provides.

### 4.3 Phased delivery

The work in Section 4.2 need not land as a single change. It is delivered in
**three increments**, each self-contained enough to design, review, test, and ship
on its own. (This is the delivery of the *controls*; moving a control's
**default** from allow toward deny is a separate, backward-compatibility concern
— see Section 5.1.)

**Partial delivery fails closed.** In a release that contains only some of the
increments, the library accepts a policy only if it can enforce all of it. A
policy that asks for more than the release provides is **rejected** with a
distinct, documented *unsupported-policy* error. The check runs when the policy is
set on the FAPL, and again when it is resolved at open (Section 4.1). The library
never accepts a policy and then enforces less than it states. A policy is
rejected if it:

- denies an action whose gate the release does not provide;
- sets an allowed prefix before the release provides path confinement;
- restricts anything while allowing external links, VDS, or external references
  before the release provides trust propagation, because the child file would be
  opened without the parent's policy and every restriction could be escaped in
  one hop;
- restricts anything while allowing multi-driver members before the release
  provides path confinement, because a member is opened by its driver, and the
  driver can open it by the walk only through the directory-relative open of
  increment 2 (Section 3.4);
- restricts anything while allowing external storage, multi-driver members,
  external links, VDS, or external references on a platform without the
  directory-relative open the walk needs (Section 3.4), such as Windows today;
  or
- uses a policy-value layout (`version`) newer than the release understands,
  because the library cannot honor fields it does not know (Section 3.3).

`legacy` restricts nothing and is always accepted. A query, `H5get_policy_support`,
reports which increments the running library provides, so an application can
choose a policy the library will accept. It is a library-level call rather than a
property-list one, because the answer describes the library, not any FAPL:

```c
typedef struct {
    unsigned version;          /* caller sets to the layout it compiled against */
    size_t   struct_size;
    bool     deny_gates;       /* increment 1: every action can be denied; the deny
                                  list applies */
    bool     path_confinement; /* increment 2: an allowed prefix can be set, and
                                  multi-driver members allowed under a
                                  restrictive policy */
    bool     propagation;      /* increment 3: the policy carried into external-link
                                  targets, VDS sources, and external-reference
                                  targets */
    bool     confined_open;    /* the platform has the directory-relative open
                                  the walk needs (Section 3.4) */
} H5_policy_support_t;

H5_policy_support_t support = { .version = H5_POLICY_VERSION,
                                .struct_size = sizeof(support) };
H5get_policy_support(&support);
```

The first three fields are true when the release contains that increment (the
table below). `confined_open` is true when the platform provides the
directory-relative open, as detected when the library is built; where it is
false (Windows today), no policy that allows a file reference under restriction
is accepted, so `path_confinement` and `propagation` are false too, whatever the
release contains. In a release with increment 1 only, on Linux or macOS, the
result is `true`, `false`, `false`, `true`, so an application wanting `confined`
can fall back to `strict` instead of handling the unsupported-policy error.
`version` and `struct_size` work as in the policy value (Section 3.3), so a
later release can add fields.
Example [A.6.1](#ex-a61) shows what an increment-1 release accepts and rejects.

**Deny first, then allow under restriction.** Denying an action is the simple
case: the gate refuses the crossing and nothing beyond it is opened, so neither
path confinement nor trust propagation is involved. Those two hard capabilities
are needed only to *allow* an action under a restrictive policy — confinement to
limit where it may resolve, and propagation to carry the policy into the files it
opens. The checks that apply when an action is allowed with no prefix — the deny
list and the refusal of symbolic links anywhere in the path (Section 3.4) — ship
with the deny gates, so a policy accepted in increment 1 is held to Section 3.4
in full. The deny list is a check on the text; the symlink refusal is not, since
the text does not show which components are links. It needs the walk of Section
3.4, starting at `/`, so the walk ships in increment 1, and increment 2 reuses
it from the held directory. In increment 1 the walk serves external storage,
which libhdf5 opens itself; a multi-driver member is opened by its driver, which
needs the directory-relative open, so allowing members under a restrictive
policy waits for increment 2. The increments follow that split:

| Increment | Adds | Policies the library then accepts |
| --- | --- | --- |
| 1 | the end-to-end seam (FAPL → resolution → snapshot → chokepoint → error → composition); a **deny gate** for each of the nine actions; the **deny list**, and **the walk** from `/` for external storage with no allowed prefix; the VOL policy-enforcement capability flag; the unsupported-policy check and the support query | `legacy`, `strict`, and custom values that allow or deny each action outright — provided external links, VDS, external references, and multi-driver members are denied whenever anything is restricted, and no allowed prefix is set |
| 2 | **the allowed prefix** for external storage and multi-driver member files: matching, the held prefix directory, and the walk from it; the driver's **directory-relative open** | adds custom values with an allowed prefix, and multi-driver members allowed with or without one (external links, VDS, and external references still denied whenever anything is restricted) |
| 3 | **trust propagation** into external-link targets, VDS sources, and external-reference targets, with path confinement of those targets, and the source file's access mode for reference targets | adds `confined` and every remaining custom value — the full policy space |

Three considerations shape this order:

- **`strict` holds from the first release.** Every action can be denied from
  increment 1, so the strongest profile is available from the start and enforced
  in full. That includes the demonstrated exploit vector (the Hugging Face
  external read of Section 1.1), which `strict` denies.
- **The first increment is still a low-risk walking skeleton.** It proves the
  whole architecture end to end. Its subtlest piece, the plugin gate, is the one
  the prior H5PL proposal already works out, and the other seven deny gates are
plain refusals at their crossing sites. The capability-flag check ships here
because a non-native connector could otherwise bypass every gate, including this
increment's.
- **Each later increment adds one hard capability and widens the accepted
  policies** without weakening any earlier one: confinement in increment 2, then
  propagation in increment 3.

Each increment ships with its controls **available but not yet denied by
default** (the default-flip is a separate migration, Section 5.1), together with
the tests that cover them (Section 4.4). Correctness is therefore established per
increment, and the deny-by-default migration can later proceed action by action
over a proven mechanism.

### 4.4 Test plan

Correctness is established per increment (Section 4.3): each control's tests
ship with the increment that adds the control. The suite covers:

- **Per-action enforcement fixtures.** For each inventoried action and each
  profile, a fixture asserts the crossing is **denied** under a denying policy
  and **allowed** under the matching opt-in. Specific cases:
  - external storage pointing at `/etc/passwd`: denied under `strict`, read
    under `legacy` (Example [A.2.1](#ex-a21));
  - a write, into a file opened read-write, to a dataset whose external storage
    points outside the allowed prefix: denied, with the target file unchanged
    (Example [A.2.8](#ex-a28));
  - a reference escaping its allowed prefix via `..` or a symlink: denied by
    path confinement (Example [A.3.1](#ex-a31));
  - with no prefix, a symlink in a middle component (`/data/in/sub/passwd`,
    where `sub` → `/etc`): denied, and `/etc/passwd` is not opened, which a
    check of the last component alone would miss (Example [A.3.5](#ex-a35));
  - a component replaced by a symbolic link after the name check, through a test
    hook: denied by the walk;
  - a write that creates external storage: a missing file is created in its
    directory; a symbolic link planted under its name is refused, and the link's
    target is unchanged;
  - a multi-driver member or child file opened, under a restrictive policy,
    through a driver without the directory-relative open: refused;
  - the one-hop-escape case: a restricted action moved into a linked or VDS
    source file is still denied, by propagation (Example [A.5.2](#ex-a52));
  - an external-link FAPL with a policy set that differs from the parent's,
    `legacy` included: following the link fails, and the linked file is not
    opened; one with no policy set is followed under the parent's policy
    (Example [A.5.3](#ex-a53));
  - a link storing an absolute name outside the root, under `confined` with an
    external-link prefix inside it: the outside candidate is neither opened nor
    looked up (the counters), and the target under the prefix opens (Example
    [A.3.7](#ex-a37)); with no allowed candidate present, following it fails
    with the policy-denial error, not "not found";
  - a VDS source with a candidate outside the root and none present inside it:
    the read fails with the policy-denial error rather than returning fill
    values, whether or not the outside file exists;
  - an external link the policy denies: the external-link callback is not
    called; a callback that sets a different policy on the FAPL: following the
    link fails; a callback that asks for read-write: honored;
  - a relative external-storage name under an external-file prefix, including
    one starting with `${ORIGIN}`: checked as the prefixed path;
  - an external reference read from a file: following it is denied under
    `strict`, and the target is not opened; under `confined` a target outside
    the root is denied, one inside it opens under the source file's policy and,
    when the source was opened read-only, read-only, also after the source file
    has closed; and a reference access property list with a different policy set
    makes following it fail (Example [A.5.7](#ex-a57));
  - the cached-plugin back door: a denying file cannot reuse a plugin that an
    earlier file loaded (Example [A.4.3](#ex-a43)); and
  - a non-core filter: denied under a denying profile, loaded under an allowing
    one (Example [A.4.1](#ex-a41)); and
  - a link of a user-defined class, and a link of type 64 after `H5Lregister`
    replaced the external-link class: under `strict`, following, deleting,
    copying, or moving it fails with the policy-denial error before the class's
    callback runs, and `H5Literate` over its group succeeds without calling the
    query callback (Example [A.4.5](#ex-a45)).
- **Positive (no-false-denial) tests.** Legitimate uses keep working where the
  policy allows them:
  - external storage, VDS, external links, external references, multi-driver
    members, non-core filters, and user-defined link classes all succeed under
    permissive and opt-in profiles;
  - a multi-driver file whose members all open under the application's names
    opens under `strict`, as do files opened with the `family`, `splitter`,
    `onion`, and `subfiling` drivers; and
  - a VDS source file that is missing, rather than denied — every candidate
    allowed and none present — still gives fill values, as today (Section 3.4).
- **Fail-safe tests.** For every denial:
  - the target is never opened, and no plugin is searched for or loaded. A
    denial decided from the name — the action denied, or a reference outside the
    prefix or on the deny list — touches the filesystem not at all; one found by
    the walk, a symbolic link, opens only directories along the path, up to the
    link;
  - the distinct, documented error is raised (Section 3.4; Example [A.2.2](#ex-a22));
  - the library denies when the policy cannot be evaluated (fail-closed); and
  - the absence of a search or target open is checked by test-only counters — at
    the start of the plugin search, and at each open of an external-storage
    file, VDS source, external-link target, external-reference target, or member
    opened under a stored name — which must not change across a denied
    operation, and, independently on Linux, by tracing the process's file system
    calls.
- **Snapshot and lifetime tests.** The policy stays the same for as long as a
  file is open:
  - it is fixed at the start of the open: changing or closing the FAPL
    afterwards changes nothing (Example [A.1.3](#ex-a13));
  - objects reached through the file, and asynchronous operations when they run,
    are governed by it (Example [A.2.7](#ex-a27));
  - `H5Fget_access_plist` reports it (Example [A.2.7](#ex-a27));
  - a reopen whose prefix resolves to a different directory from the one held
    fails, and one whose prefix text differs but names the same directory
    succeeds (Example [A.3.2](#ex-a32));
  - a confined file keeps the prefix directory it opened: after a symbolic link
    within the prefix is changed, that file, and any file opened through it,
    still resolve beneath the original directory, while a file opened afterwards
    with the same FAPL resolves beneath the new one; and a reference written
    through either form of the prefix is read (Example [A.3.2](#ex-a32)); and
  - the held directory is reference-counted: the file's shared state holds one
    reference and each file opened through it (an external-link target or VDS
    source) holds its own, and the directory is closed when the last is
    released, or when the open fails. A test opens a dataset through an external
    link, closes the parent, reads the dataset, then closes it; afterwards the
    process has the same number of open file descriptors as before the test, so
    none was leaked.
- **Policy-value contract tests.** The setters and getters behave as Section 3.3
  states:
  - `H5Pset_policy_profile` with `H5_POLICY_CONFINED` and a `NULL`, empty, or
    relative root fails, as do `legacy` or `strict` with a root, and
    `H5_POLICY_CUSTOM` with any root (Example [A.1.2](#ex-a12));
  - a root or prefix on the deny list is rejected by either setter (Example
    [A.3.4](#ex-a34));
  - a `confined` policy is never enforced as unconfined;
  - a fresh FAPL reports `H5_POLICY_UNSET` and opens as `legacy`; setting
    `H5_POLICY_UNSET` clears a policy; and `H5Fget_access_plist` never reports
    it (Example [A.1.1](#ex-a11));
  - freeing or overwriting the caller's prefix buffer after set, and closing the
    FAPL after open, changes nothing; `H5Pcopy` yields an independent copy; and
    the string from `H5Pget_policy_value` is freed with `H5free_memory` (Example
    [A.1.3](#ex-a13)); and
  - none of this leaks or reads freed memory under a memory checker.
- **Open-time enforcement tests.** During the open (Section 4.1):
  - before any shared state exists, a policy that denies the action refuses a
    VOL connector or VFD that was loaded as a plugin, before the connector's
    file-open callback or the driver's open runs (Example [A.5.4](#ex-a54));
  - a VOL connector or VFD plugin registered before this open, by an earlier
    `H5Pset_driver_by_name` or registration call or from the environment, is
    refused under `strict` although no plugin is loaded for this open (Example
    [A.5.4](#ex-a54));
  - denying VOL connector plugins does not deny VFD plugins, and the reverse;
  - a malformed policy is rejected before any of them;
  - after the shared state exists, a member opened under a name stored in a
    multi-driver file — because the file's map uses more members than the
    application's, or because `relax` skipped one — is checked: one the policy
    refuses fails the open before that member is opened, also with `relax`
    (Example [A.3.6](#ex-a36));
  - a reopen under a different policy fails before it joins the shared state,
    and its new driver handle is closed (Example [A.5.1](#ex-a51)); and
  - for a child opened through an external link or a VDS, the child's own
    connector and VFD gates are governed by the parent's policy.
- **VOL capability-flag tests.** For a non-native connector (Section 4.1;
  Example [A.5.5](#ex-a55)):
  - under a policy that restricts anything, a connector that does not report the
    flag is refused with the policy-denial error before its file-open callback
    runs, and one that reports it opens;
  - a VOL connector plugin the policy denies is refused without its capability
    callback (`get_cap_flags`) being called;
  - a pass-through connector reports the flag only when the connector beneath it
    does; and
  - under `legacy`, or a custom value equal to it, no flag is required.
- **Partial-delivery tests.** In each increment (Section 4.3; Example [A.6.1](#ex-a61)):
  - a policy that asks for a control the release does not provide is rejected
    with the unsupported-policy error, both when set and at open;
  - a restrictive policy that allows external links, VDS, or external references
    is rejected until propagation ships;
  - a value from a newer layout is rejected;
  - from increment 1, a restrictive value that allows a file-reference action
    with no prefix refuses paths on the deny list and symbolic links;
  - the support query agrees with what the library accepts; and
  - every policy the library does accept is fully enforced, including across
    external links and VDS.
- **Detectability tests.** The crossing queries (Section 3.5; Example [A.2.4](#ex-a24)):
  - report the right crossings and tri-state, each target as stored in the file,
    with a relative name reported unresolved (Example [A.2.4](#ex-a24));
  - perform no crossing and run no link-class callback;
  - visit an object reached by several hard links, or through a hard-link cycle,
    once, and follow no soft, external, or user-defined link;
  - stop the walk when the callback returns nonzero;
  - for an open refused before it returns — a multi-driver member under `strict`
    — carry the stored member template in the policy-denial error (Example
    [A.3.6](#ex-a36)); and
  - agree with what enforcement would do.
- **Composition tests.** With the existing plugin controls (Section 3.4;
  Examples [A.4.1](#ex-a41) and [A.4.2](#ex-a42)):
  - the policy intersects correctly with `HDF5_PLUGIN_PRELOAD` and
    `H5PLset_loading_state`; and
  - a permissive profile cannot re-enable what those disable.
- **Differential testing against libhdf5.** Comparing policy-on with policy-off
  behavior confirms that:
  - the policy changes only authorization: a valid file's data is unchanged
    where it is allowed; and
  - it never relaxes corruption rejection (Example [A.2.6](#ex-a26)).
- **Structure-aware fuzzing.** Mutating the gated metadata (external paths, link
  targets, filter IDs, driver info) confirms that:
  - the gates hold; and
  - they fail safe on malformed input.
- **Independent oracle.** Verdicts are cross-checked against h5policy, which
  parses the same files independently of libhdf5:
  - as a feasibility check; and
  - as a guard against the two drifting.

### 4.5 Documentation

Each new public function and type requires a **reference-manual entry**:

- **Policy types** — the profile enum (`H5_policy_profile_t`) and the policy value
  struct (`H5_policy_value_t`).
- **FAPL policy calls** — `H5Pset_policy_profile` / `H5Pget_policy_profile` (by
  name) and `H5Pset_policy_value` / `H5Pget_policy_value` (by value). The entries
  state that `H5Pset_policy_profile` takes a root for `confined` only and rejects
  `H5_POLICY_CUSTOM`, that `H5_POLICY_UNSET` means no policy is set, and the
  prefix string's ownership: copied on set, and returned as an allocated copy
  the caller frees with `H5free_memory`.
- **Detectability queries** — `H5Oiterate_crossings` and `H5Fiterate_crossings`
  (full, by callback), and `H5Oget_crossing_status` and `H5Fget_crossing_status`
  (tri-state). The entries state that targets are reported as stored, not
  resolved; that what the callback receives is valid only during the call; and
  what the per-file walk visits.
- **The policy-denial error** — the distinct, documented error a denied action
  raises (Section 3.4), so a caller can recognize and handle it, and what it
  names: the action, the target as stored, and the policy.
- **The VOL policy-enforcement capability flag** — what it means (the connector
  enforces the policy it receives on the FAPL for every action in the Section 3.4
  table), when the library requires it (any policy that denies an action or sets
  an allowed prefix), how a pass-through connector reports it, and that it is the
  connector's own declaration, which the library cannot verify (Section 4.1).
- **The unsupported-policy error** — raised when a policy asks for a control the
  running library does not provide (Section 4.3); distinct from the policy-denial
  error, so an application can tell "this release cannot enforce that" from "that
  action was denied."
- **The support query** — `H5get_policy_support` and `H5_policy_support_t`:
  which increments the running library provides, so an application can choose a
  policy it will accept.
- **The external-link interaction** — document that a linked file is governed by
  the parent's policy, and that a policy set on an external-link access FAPL
  (`H5Pset_elink_fapl`) that differs from it makes following the link fail
  (Section 3.4). An application might expect its elink policy to take effect, so
  the error message and the documentation must say why the link was refused.
- **The external-reference interaction** — document that following an external
  reference read from a file is governed by that file's policy, recorded when
  the reference was read; that a reference access property list with a different
  policy makes it fail; and that under a restricting policy the target is opened
  with the source file's access mode (Section 3.4).

Each entry gives the call's signature, parameters, return value, and the errors it
can raise.

## 5. Further considerations

### 5.1 Migration and defaults

The controls can be built and shipped without changing any behavior (Section 4.3
delivers them default-allow). The hard, and genuinely open, question is **when and
how to move the default from allow toward deny** — a backward-incompatible change
that will break applications relying on the gated features. It is therefore a
security-versus-compatibility decision for the maintainers, not an engineering one.

**A staged migration, not a flag day.** Rather than flip the default in one
release, move each control's default through stages, advancing only once the
previous stage shows no undue breakage:

1. **allow (opt-in deny)** — the control exists; the default preserves today's
   behavior; security-conscious applications opt in.
2. **warn** — the default is still allow, but the library emits a deprecation
   warning whenever an action occurs that *would* be denied under the future
   default, so applications discover their reliance and adapt.
3. **deny, at a major version** — the default becomes deny for untrusted input,
   where a breaking change is expected and announced.

The flip can also proceed **per action, ordered by blast radius** (how much
legitimate usage a flip would disrupt) — denying `/proc`, `/sys`, `/dev` early
(near-zero legitimate use), while flipping
dynamic-filter deny later (reading Zstd/Blosc-compressed files is common).

**Supporting mechanisms.** A **global escape hatch** — an environment variable or
a single call — restores legacy behavior process-wide for an application caught out
by a flip, so breakage is immediately recoverable. A denied action **fails loudly
and recoverably** (Section 3.4) — a clear error and a documented opt-in — so an
unforeseen legitimate use surfaces as a fixable error, not a silent hole. The
default itself may be a named `legacy` value or a configurable default that
resolves to a library- or deployment-chosen policy (the getter reporting both the
requested and the effective value).

**A mitigation for the filter case.** A deployment that relies on a third-party
codec can **statically build that codec into libhdf5**, making it a core filter:
deny-dynamic-filters then costs it nothing, because its codec is no longer
dynamically loaded. "Build in the codecs you need" converts a runtime
trust-boundary crossing into a build-time trusted component.

**Recommendation.** Keep the default at `legacy` (allow) initially, make deny
opt-in, add deprecation warnings, then flip the default to deny only at a major
version, with an escape hatch — advancing per action by blast radius. How
aggressively to move is ultimately the maintainers' call; this RFC's thesis sets
the destination (deny by default), and this section sets out a path that reaches it
without a cliff.

### 5.2 Relationship to plugin signing

HDF5 already ships a complementary provenance control: optional digital-signature
verification for plugins, introduced in HDF5 2.2.0. The `h5sign` tool appends an
RSA signature to a plugin binary (the loader ignores the trailing bytes, so signed
plugins still load everywhere); when the library is **built** with signature
verification enabled, the plugin loader verifies that signature against a keystore
of trusted public keys before loading, and honors a revocation list of withdrawn
signatures.

This RFC's plugin gate and the signing feature answer two different questions, and
they compose rather than compete:

- **This RFC — authorization.** *May any plugin load for this file at all?* A
  per-file on/off gate, which `confined` and `strict` deny and the target
  default will deny (Sections 3.4 and 5.1).
- **Signing — provenance.** *If a plugin does load, is its code from a trusted
  source and unmodified?* A check on *which* code is trustworthy to run.

Neither subsumes the other:

- **Signing is build-time opt-in and off by default.** A stock HDF5 build performs
  no verification and will load an *unsigned* plugin requested by an untrusted
  file. Signing alone therefore does not protect the common case (a default build
  with signing not enabled). The per-file gate closes that gap differently: it is
  part of the ordinary library, so an application can deny plugin loading at runtime
  *in any build, without recompiling HDF5*. Both controls must be turned on by
  someone — but signing can be enabled only by whoever builds the library, whereas
  the gate is in the application's hands, in the build it already has. (And once the
  default migrates toward deny (Section 5.1), the gate protects even an application
  that sets nothing.)
- **A valid signature does not make code safe.** Signing establishes origin and
  integrity, not that the code is benign — a trusted-but-vulnerable, or
  trusted-but-compromised, codec still runs. Provenance is necessary but not
  sufficient; authorization decides whether to expose the process to that code at
  all.

The two layers **intersect** rather than override (Section 3.4): the effective
permission to load a plugin is this policy *and* any build-time signature
requirement. The policy can deny a plugin that would pass signature verification;
signing can reject a plugin the policy would otherwise allow. Loading proceeds only
when both agree.

Because the signing feature is already implemented, this RFC proposes no change to
it; it only establishes that the two controls compose as above.

### 5.3 Path confinement: deferred cases

Path confinement (Section 3.4) is **in scope** and delivered by this RFC: for the
file-reference actions, the first version canonicalizes the target (making it
absolute and collapsing `..`), enforces an application-supplied allowed prefix and
a built-in deny list (`/proc`, `/sys`, `/dev`), and **refuses** symbolic links in
the path below the allowed prefix, or anywhere in it when there is no prefix.
That covers the common case — local, POSIX-style filesystem references.

Three harder cases are left to later versions. In each, the first version does not
*mishandle* the case — it **fails closed** (refuses the reference), so deferring the
work reduces functionality without opening a bypass:

- **Following symbolic links race-safely.** The first version *refuses* a
  symlink outright, at every component, as the walk opens it (Section 3.4),
  which is free of the symlink-swap race: the check and the open are one call.
  *Following* a symlink safely is the genuinely hard problem: the target must be
  re-validated and opened atomically, or an attacker can swap the link between the
  check and the open (a TOCTOU race). Until that is designed, refusal is the safe
  default — a deployment that legitimately needs symlinked references must resolve
  them itself and present the real path.
- **Windows-specific path rules.** Confinement as specified assumes POSIX path
  semantics. Windows adds UNC paths (`\\server\share`), device namespaces
  (`\\.\`, `\\?\`), drive-relative paths, and case-insensitive comparison — each a
  way a naive prefix check could be evaded. These need their own canonicalization
  and comparison rules before confinement can be claimed correct on Windows;
  until then a reference that does not reduce to a plain confined local path is
  refused. A platform without the directory-relative open the walk needs rejects
  a policy that would allow a file reference under restriction (Section 4.3).
- **Object-store and other non-POSIX namespaces.** References resolved through
  object stores (S3-style keys) or similar backends have no POSIX path structure,
  so "prefix," "`..`," and "symlink" do not map onto them. Confining such
  namespaces requires backend-specific rules and is out of scope for the first
  version. Consistent with failing closed, a policy that requires confinement
  refuses a reference it cannot confine; such a namespace is reachable only under an
  unconfined policy (`legacy`), where the allow/deny gate alone governs it.

Deferring these keeps the first version shippable and correct for the case that
matters most, while the fail-closed posture guarantees that what is postponed is
capability, never safety.

## Appendix A. Worked examples

These examples show the rules of Sections 3 and 4 applied to concrete cases, for
readers who want to check the design against a situation they know. Each gives
the setup, what the application does, what happens, and the section that decides
it. Function and type names are the illustrative Option-B forms used throughout
(Section 3.6). Error names are illustrative too: the RFC requires two distinct,
documented errors — a policy denial and an unsupported policy — but does not name
them. Every example except [A.6.1](#ex-a61) assumes a release that contains all three
increments of Section 4.3.

Paths such as `/srv/jobs/17` stand for a directory the application owns. Code is
abbreviated: error checks are omitted except where the example is about the
error, and `tmp` is a scratch FAPL used to read a preset's value, as in Example
[A.1.2](#ex-a12).

### A.1 Setting a policy

#### <a id="ex-a11"></a>A.1.1 Set by name, set by value, and what the getter reports

An application creates a FAPL, sets `strict` by name, reads its value back, and
sets that same value by value, checking what the getter reports after each step:

```c
H5_policy_profile_t p;
hid_t fapl = H5Pcreate(H5P_FILE_ACCESS);
H5Pget_policy_profile(fapl, &p);            /* p == H5_POLICY_UNSET */
H5Pset_policy_profile(fapl, H5_POLICY_STRICT, NULL);
H5Pget_policy_profile(fapl, &p);            /* p == H5_POLICY_STRICT */

H5_policy_value_t v = { .version = H5_POLICY_VERSION, .struct_size = sizeof(v) };
H5Pget_policy_value(fapl, &v);              /* strict's value: all denied */
H5Pset_policy_value(fapl, &v);              /* the FAPL now records H5_POLICY_CUSTOM */
H5Pget_policy_profile(fapl, &p);            /* p == H5_POLICY_CUSTOM */
```

**Result.** The getter reports how the policy was set, so its answer changes at
each step:

- after `H5Pcreate`: `H5_POLICY_UNSET`. No policy is set yet; a file opened with
  this FAPL gets the library default, today `legacy` (Section 3.3).
- after setting `strict` by name: `H5_POLICY_STRICT`.
- after setting strict's value by value: `H5_POLICY_CUSTOM`, even though the
  value is exactly strict's. The getter records that the policy was set by
  value, not what it equals.

The last two steps are enforced the same way, because the library enforces the
value, never the name (Section 3.3).

#### <a id="ex-a12"></a>A.1.2 Selecting `confined`

```c
H5Pset_policy_profile(fapl, H5_POLICY_CONFINED, "/srv/jobs/17");  /* ok */

H5Pset_policy_profile(fapl, H5_POLICY_CONFINED, NULL);       /* fails: no root */
H5Pset_policy_profile(fapl, H5_POLICY_CONFINED, "");         /* fails: empty root */
H5Pset_policy_profile(fapl, H5_POLICY_CONFINED, "jobs/17");  /* fails: relative root */
H5Pset_policy_profile(fapl, H5_POLICY_CONFINED, "/dev/shm"); /* fails: root on the deny list */
H5Pset_policy_profile(fapl, H5_POLICY_STRICT, "/srv/jobs/17"); /* fails: only confined takes a root */
H5Pset_policy_profile(fapl, H5_POLICY_CUSTOM, NULL);         /* fails: custom is set by value */
```

These calls fail in the setter, before any file is opened: each checks only the
root as written. The deny list is fixed in the library, so `/dev/shm` can be
rejected here. A root that reaches `/dev` only through a symbolic link passes
the setter and is caught when the file is opened (Example [A.3.4](#ex-a34)).

To start a custom value from `confined`, set it with a root on a scratch FAPL,
read the value back, and adjust it. This is the clone-and-adjust pattern of
Section 3.3, and it works the same way from any preset:

```c
hid_t tmp = H5Pcreate(H5P_FILE_ACCESS);
H5Pset_policy_profile(tmp, H5_POLICY_CONFINED, "/srv/jobs/17");

H5_policy_value_t v = { .version = H5_POLICY_VERSION, .struct_size = sizeof(v) };
H5Pget_policy_value(tmp, &v);              /* v.allowed_path_prefix is an allocated copy */
v.allow_dynamic_filters = 1;               /* also allow non-core filters */
H5Pset_policy_value(fapl, &v);             /* copies the prefix again */

H5free_memory((void *)v.allowed_path_prefix);  /* frees the caller's copy */
v.allowed_path_prefix = NULL;              /* v no longer owns a prefix: don't reuse it */
H5Pclose(tmp);
```

**Result.** A `confined` policy always has a root, so the library never enforces
`confined` as unconfined. The adjusted value is custom: `H5Pget_policy_profile`
reports `H5_POLICY_CUSTOM` (Section 3.3).

#### <a id="ex-a13"></a>A.1.3 Who owns the prefix string

```c
char *root = strdup("/srv/jobs/17");
H5Pset_policy_profile(fapl, H5_POLICY_CONFINED, root);
free(root);                                /* safe: the FAPL holds its own copy */

hid_t fapl2 = H5Pcopy(fapl);               /* fapl2 has an independent copy */
hid_t file  = H5Fopen(path, H5F_ACC_RDONLY, fapl);
H5Pclose(fapl);                            /* safe: the snapshot holds its own copy */
H5Pclose(fapl2);
```

**Result.** The file stays confined under `/srv/jobs/17` for its lifetime. No
step reads freed memory or leaks: the caller's buffer, each FAPL, and the
file's snapshot each hold their own copy. A prefix read back with
`H5Pget_policy_value` is freed with `H5free_memory` (Section 3.3).

### A.2 Enforcement at the crossing

#### <a id="ex-a21"></a>A.2.1 External storage pointing at `/etc/passwd`

An uploaded file holds a valid dataset whose raw bytes are declared to live in
external storage at `/etc/passwd` (the shape of Section 1.1, Scenario B).

```c
H5Pset_policy_profile(fapl, H5_POLICY_STRICT, NULL);
hid_t file = H5Fopen("upload.h5", H5F_ACC_RDONLY, fapl);   /* succeeds */
hid_t dset = H5Dopen2(file, "/data", H5P_DEFAULT);         /* succeeds */
H5Dget_space(dset);                                       /* succeeds */
H5Dread(dset, H5T_NATIVE_UCHAR, H5S_ALL, H5S_ALL, H5P_DEFAULT, buf);
                                                          /* fails: policy denial */
```

**Result.** Opening the file and the dataset, and reading its shape, type, and
external-file list, all succeed: they are inspection. Only `H5Dread`, which
would open `/etc/passwd`, is refused, and `/etc/passwd` is never opened. Under
`legacy` the same read returns the file's contents, as it does today
(Section 3.4).

#### <a id="ex-a22"></a>A.2.2 Telling a denial from an unsupported policy

An application that falls back to a weaker policy must know which error it got.
With illustrative error names:

```c
static herr_t
classify(unsigned n, const H5E_error2_t *e, void *out)
{
    if (e->min_num == H5E_POLICY_DENIED)      *(int *)out = 1;
    if (e->min_num == H5E_POLICY_UNSUPPORTED) *(int *)out = 2;
    return 0;
}

int kind = 0;
if (H5Pset_policy_value(fapl, &v) < 0) {
    H5Ewalk2(H5E_DEFAULT, H5E_WALK_DOWNWARD, classify, &kind);
    /* kind == 2: this release cannot enforce v (Section 4.3). Choose a
                  policy it can enforce, using the support query. */
}

kind = 0;
if (H5Dread(dset, ...) < 0) {
    H5Ewalk2(H5E_DEFAULT, H5E_WALK_DOWNWARD, classify, &kind);
    /* kind == 1: the file tried a crossing the policy denies. Report it;
                  do not retry under a weaker policy without the user's consent.
       kind == 0: an ordinary failure, such as corruption or a missing file. */
}
```

**Result.** A denial comes from a crossing during an operation. An unsupported
policy comes from setting the policy, or from opening with it. Neither looks like
"file corrupt", "not found", or "filter unavailable" (Sections 3.4 and 4.3).

#### <a id="ex-a23"></a>A.2.3 Two files of different trust in one process

A service reads its own reference file, which uses an external link and a
Zstd-compressed dataset, while it also reads a user's upload:

```c
H5Pset_policy_profile(fapl_trusted, H5_POLICY_LEGACY, NULL);
H5Pset_policy_profile(fapl_upload,  H5_POLICY_STRICT, NULL);

hid_t ref    = H5Fopen("/srv/ref/model.h5", H5F_ACC_RDONLY, fapl_trusted);
hid_t upload = H5Fopen("/srv/in/upload.h5", H5F_ACC_RDONLY, fapl_upload);
```

**Result.** Reads from `ref` follow its link and decompress its Zstd data.
The same kinds of reads from `upload` are denied. Each file carries its own
snapshot, so nothing about one file's policy affects the other, and there is no
process-wide switch to set and restore around each call (Section 3.2).

#### <a id="ex-a24"></a>A.2.4 Detecting crossings without performing them

A file has two datasets that reach outside it: `/d_ext`, a contiguous dataset
whose raw data is in external storage at `raw.bin`, and `/d_zstd`, a chunked
dataset whose pipeline uses the Zstd filter, which is not built into the
library. HDF5 does not allow both on one dataset: external storage needs
contiguous layout, and filters need chunked layout.

```c
H5Pset_policy_profile(fapl, H5_POLICY_STRICT, NULL);
hid_t file = H5Fopen("/srv/jobs/17/in.h5", H5F_ACC_RDONLY, fapl);
hid_t dset = H5Dopen2(file, "/d_ext", H5P_DEFAULT);
H5Oget_crossing_status(dset, &status);    /* status == CROSSES_BOUNDARY */

H5Fiterate_crossings(file, on_crossing, NULL);
/* on_crossing is called twice:
     /d_ext    external storage   target "raw.bin" (relative)
     /d_zstd   dynamic filter     target filter id 32015 (Zstd) */
```

**Result.** Both queries succeed under `strict`. They read only metadata: no
`raw.bin` is opened and no Zstd plugin is searched for or loaded. The target is
reported as stored. Which file a read would open depends on the external-file
prefix in force at the time: `/srv/jobs/17/raw.bin` under `${ORIGIN}`, or
`raw.bin` in the current directory with no prefix (Section 3.5).

#### <a id="ex-a25"></a>A.2.5 Inspect, then decide

A job runner receives a file it does not yet trust. It inspects the file under
`strict`, decides, and then reopens it under the policy it chose:

```c
H5Pset_policy_profile(fapl_inspect, H5_POLICY_STRICT, NULL);
hid_t f = H5Fopen("job.h5", H5F_ACC_RDONLY, fapl_inspect);
H5Fiterate_crossings(f, check_crossing, &ok);
/* every crossing is external storage with a relative name: acceptable */
H5Fclose(f);                               /* close first: see below */

H5Pset_policy_profile(fapl_run, H5_POLICY_CONFINED, "/srv/jobs/17");
f = H5Fopen("job.h5", H5F_ACC_RDONLY, fapl_run);
```

**Result.** The second open runs under `confined`. The file must be closed first:
while the `strict` open is still in force, an open under a different policy fails
by the match-or-fail rule (Section 3.2; Example [A.5.1](#ex-a51)). The second
open does not rely on what the inspection found: the file could be replaced
between the two opens, for example by one whose external storage points at
`/root/.ssh/id_rsa`. `confined` checks every reference again when it is used,
so that read is still refused. Reopening under `legacy` because the inspection
looked clean would not be safe.

#### <a id="ex-a26"></a>A.2.6 A corrupt file is rejected the same way under every profile

A file is truncated in transit, so its last object header is cut short. It is
opened twice, once under `legacy` and once under `strict`:

```c
H5Pset_policy_profile(fapl_l, H5_POLICY_LEGACY, NULL);
H5Pset_policy_profile(fapl_s, H5_POLICY_STRICT, NULL);
H5Fopen("cut.h5", H5F_ACC_RDONLY, fapl_l);   /* fails: file corrupt */
H5Fopen("cut.h5", H5F_ACC_RDONLY, fapl_s);   /* fails: file corrupt, the same error */
```

**Result.** Both opens fail with the library's usual corruption error, not the
policy-denial error. If the damage is deeper in the file, both fail at the same
later call. A profile decides only which trust-boundary crossings a *valid* file
may make. It does not make `legacy` more tolerant of corrupt metadata, and
`strict` does not turn corruption into a policy denial. Validation and
authorization stay separate questions (Sections 2.1 and 3.3).

#### <a id="ex-a27"></a>A.2.7 Objects and asynchronous work inherit the file's policy

An application opens an upload under `strict`, closes the FAPL, and then works
through the file's objects, partly asynchronously:

```c
H5Pset_policy_profile(fapl, H5_POLICY_STRICT, NULL);
hid_t f = H5Fopen("upload.h5", H5F_ACC_RDONLY, fapl);
H5Pclose(fapl);                                  /* the policy is already in f */

hid_t g = H5Gopen2(f, "/a/b", H5P_DEFAULT);
hid_t d = H5Dopen2(g, "ext", H5P_DEFAULT);       /* external storage at /etc/passwd */
H5Dread(d, H5T_NATIVE_UCHAR, H5S_ALL, H5S_ALL, H5P_DEFAULT, buf);
                                                 /* fails: policy denial */

hid_t es = H5EScreate();
H5Dread_async(d, H5T_NATIVE_UCHAR, H5S_ALL, H5S_ALL, H5P_DEFAULT, buf, es);
                                                 /* queued; returns at once */
H5ESwait(es, H5ES_WAIT_FOREVER, &n_running, &failed);
                                                 /* the read runs now and is denied:
                                                    failed == true, and the event set
                                                    holds the policy-denial error */

hid_t fa = H5Fget_access_plist(f);               /* audit the open file */
H5Pget_policy_profile(fa, &p);                   /* p == H5_POLICY_STRICT */
```

**Result.** The dataset reached through a group is governed by the file's
policy, and no object-level property list can loosen it. The asynchronous read
is checked when it runs, not when it is queued, so returning from
`H5Dread_async` early gains nothing. (The asynchronous connector is a
pass-through connector, so under `strict` it must report the policy-enforcement
flag; Example [A.5.5](#ex-a55).) `H5Fget_access_plist` reports the policy in force, here
`strict`, even though the application closed its own FAPL (Sections 3.2 and
4.2).

#### <a id="ex-a28"></a>A.2.8 Writing into a file the application did not create

A service opens an uploaded file read-write, to record that it has reviewed it.
The upload has a dataset `/notes` whose external storage the uploader set to
`/var/lib/svc/.ssh/authorized_keys`.

```c
H5Pset_policy_profile(fapl, H5_POLICY_STRICT, NULL);
hid_t f = H5Fopen("upload.h5", H5F_ACC_RDWR, fapl);
hid_t a = H5Acreate2(f, "reviewed", H5T_NATIVE_INT, space,
                     H5P_DEFAULT, H5P_DEFAULT);        /* works: written inside upload.h5 */
H5Awrite(a, H5T_NATIVE_INT, &one);                     /* works */

hid_t d = H5Dopen2(f, "/notes", H5P_DEFAULT);
H5Dwrite(d, H5T_NATIVE_UCHAR, H5S_ALL, H5S_ALL, H5P_DEFAULT, buf);
                                                       /* fails: policy denial */
```

**Result.** Writing inside the file works. Writing to `/notes` is denied, and
`authorized_keys` is not opened or changed. Under `legacy` the same write would
overwrite `authorized_keys`, a file the uploader chose, not the service. That is
the read case of Example [A.2.1](#ex-a21) with the direction reversed, and it is gated the
same way. Writing into a VDS works the same way, because a write to a virtual
dataset writes into its source files.

By contrast, an application that creates its own file and calls
`H5Pset_external(dcpl, "/data/raw.bin", 0, size)` chose that path itself, which
this RFC leaves to it (Section 2.1). It writes under `legacy`, or under a custom
value that allows external storage. Under `strict`, even that write is denied,
because the application chose to deny every action (Sections 2.1 and 3.4).

### A.3 Path confinement

These examples use the rules of Section 3.4 for file references:

- the **allowed prefix** (the root): the directory the application gives, under
  which a reference must lie;
- the **deny list**: three system directories, `/proc`, `/sys`, and `/dev`, that
  a reference may never reach. The list is built into the library, and the
  application cannot change it. It applies under every policy that restricts
  anything, with or without a prefix, but not under `legacy`. It is checked on the
  reference's whole path, and it overrides the prefix; and
- **symlink refusal**: a symbolic link beneath the prefix, or anywhere in the path
  when there is no prefix, is refused.

#### <a id="ex-a31"></a>A.3.1 Escaping the prefix with `..` or a symlink

The file is opened with `H5Pset_policy_profile(fapl, H5_POLICY_CONFINED, "/data/project")`.

| Reference in the file | What happens | Why |
| --- | --- | --- |
| `/data/project/run1/raw.bin` | read | under the prefix |
| `/data/project/../../etc/passwd` | refused | canonicalizes to `/etc/passwd`, outside the prefix |
| `/data/project2/raw.bin` | refused | prefix matched by whole component |
| `/data/project/link/passwd`, where `link` → `/etc` | refused | symlink beneath the prefix |

**Result.** The prefix is checked against the canonical path, so `..` cannot
climb out of it. A symlink beneath the prefix is refused rather than followed, so
there is no window in which the link can be swapped between the check and the
open (Section 3.4).

#### <a id="ex-a32"></a>A.3.2 A root that contains a symlink

On macOS, `/tmp` is a symlink to `/private/tmp`. An application confines a job
to its scratch directory:

```c
H5Pset_policy_profile(fapl, H5_POLICY_CONFINED, "/tmp/job17");
```

| Reference in the file | What happens | Why |
| --- | --- | --- |
| `/tmp/job17/a.bin` | read | under the root as written |
| `/private/tmp/job17/a.bin` | read | under the root as resolved at open |
| `a.bin`, made absolute through `getcwd()`, which returns `/private/tmp/job17` | read | under the root as resolved at open |
| `/tmp/job17/sub/a.bin`, where `sub` → `/etc` | refused | symlink beneath the root |

Both spellings of the root are accepted, and both lead into the one directory the
library opened when the file was opened. The root is the application's own
declaration, so a symlink within it is followed, once. Only the path beneath the
root is checked for symlinks.

Now suppose `/tmp` is changed to point somewhere else while files are in use:

| Step | What happens |
| --- | --- |
| 1 | `H5Fopen("A.h5", …, fapl)`: the library opens `/tmp/job17`, which resolves to `/private/tmp/job17`, and holds that directory in A's snapshot |
| 2 | `/tmp` is changed to point to `/other/tmp` |
| 3 | A reads `/tmp/job17/a.bin`: it is opened beneath A's held directory, so the library reads `/private/tmp/job17/a.bin` |
| 4 | `H5Fopen("B.h5", …, fapl)`: the same root text now resolves to `/other/tmp/job17`, which B holds |
| 5 | B reads `/tmp/job17/a.bin`, which is `/other/tmp/job17/a.bin` |

**Result.** The FAPL holds the root as text; each open turns it into one held
directory and keeps it for that file's lifetime, as it keeps the rest of the
policy (Section 3.2). A file already open is not affected by the change, and a
file opened through it, by an external link or a VDS, uses the same held
directory. A file opened afterwards finds the new target (Section 3.4).
Reopening `A.h5` after step 2 fails: its root now resolves to
`/other/tmp/job17`, not the directory A holds, so the two opens would disagree
about where references may go (Section 3.2). Reopening `A.h5` with the root
given as `/private/tmp/job17` instead succeeds before step 2, because both texts
name the directory A holds.

#### <a id="ex-a33"></a>A.3.3 The deny list under a custom value with no prefix

An application allows external storage but sets no prefix:

```c
H5_policy_value_t v = { .version = H5_POLICY_VERSION, .struct_size = sizeof(v) };
H5Pset_policy_profile(tmp, H5_POLICY_STRICT, NULL);
H5Pget_policy_value(tmp, &v);              /* start from strict (Example A.1.2) */
v.allow_external_storage = 1;              /* allowed, unconfined */
H5Pset_policy_value(fapl, &v);
```

| Reference in the file | What happens | Why |
| --- | --- | --- |
| `/proc/self/environ` | refused | on the deny list |
| `/sys/kernel/notes` | refused | on the deny list |
| `/var/run/secrets/kubernetes.io/serviceaccount/token` | **read** | not on the deny list |

**Result.** The deny list applies because the value restricts something. But it
is a backstop for the most sensitive system paths, not a confinement: a
Kubernetes service-account token, which a pod's process can read, is not on it.
Only a prefix keeps a reference inside the application's own data. Under
`legacy`, which restricts nothing, the deny list does not apply and all three
references are read (Section 3.4).

#### <a id="ex-a34"></a>A.3.4 The deny list overrides the prefix

An application tries to confine a job to a shared-memory scratch directory,
which on Linux lives under `/dev`:

```c
H5Pset_policy_profile(fapl, H5_POLICY_CONFINED, "/dev/shm");   /* fails */
```

**Result.** The setter fails, because the root lies on the deny list. Every path
under `/dev/shm` is also under `/dev`, and the deny list overrides the prefix, so
no reference under this root could ever be read. Rejecting the root at set time
reports the mistake where the application made it, instead of at the first read.
A custom value with `allowed_path_prefix = "/dev/shm"` is rejected the same way
(Section 3.3).

The same holds when the root only reaches `/dev` through a symbolic link. If
`/data/scratch` is a symlink to `/dev/shm`, the setter accepts `/data/scratch`,
because it checks the root as written. But when a file is opened, the root
resolves to `/dev/shm`, and every reference that needs it is refused, as for a
root that cannot be opened (Section 3.4; Example [A.3.2](#ex-a32)).

#### <a id="ex-a35"></a>A.3.5 A symlink cannot route around the deny list

The application uses the custom value of Example [A.3.3](#ex-a33): external
storage allowed, no prefix. It receives a dataset as a tarball and unpacks it,
and unpacking recreates a symbolic link the tarball contains:

```text
/data/in/job.h5
/data/in/env -> /proc/self/environ
```

A dataset `/notes` in `job.h5` names `/data/in/env` as its external storage.
`/proc/self/environ` holds the reading process's environment variables, which
often include secrets such as cloud credentials; reading it is the attack of
Section 1.1.

```c
hid_t f = H5Fopen("/data/in/job.h5", H5F_ACC_RDONLY, fapl);
hid_t d = H5Dopen2(f, "/notes", H5P_DEFAULT);
H5Dread(d, H5T_NATIVE_UCHAR, H5S_ALL, H5S_ALL, H5P_DEFAULT, buf);
                                  /* fails: policy denial */
```

The table follows the read in two versions of the library: one with only the
deny list, and this RFC's, which also refuses symlinks.

| What the library does | Deny list only | Deny list + symlink refusal (this RFC) |
| --- | --- | --- |
| the deny-list check sees | `/data/in/env`: no `/proc`, passes | the same: passes |
| the open | (none) | the walk from `/` opens `data`, then `in`; `env` is a symlink: refused |
| the operating system opens | `/proc/self/environ`, by following the link | nothing |
| the read returns | the process's environment variables | the policy-denial error |

**Result.** The read is refused, and `/proc/self/environ` is never opened. The
deny-list check sees only the path as written, not where a link leads, so with
no prefix a symlink anywhere in the path is refused. The refusal is part of the
open: the library walks the path from `/` one component at a time, refusing a
symbolic link at each step, so `env` is refused when the walk reaches it
(Section 3.4). Checking first — `lstat` on each component, then `open` the path
— would leave a gap in which `env` could be replaced by a link. Following
symlinks safely is left to Section 5.3.

The cost is that such a value also refuses references through `/tmp` on macOS,
since `/tmp` is itself a symlink. An application that needs those sets a prefix,
such as `/tmp/job17`, and gets the behavior of Example [A.3.2](#ex-a32) (Section
3.4).

#### <a id="ex-a36"></a>A.3.6 Multi-driver member files under a root

A multi-driver file stores, in its superblock, a name template for each member
file. The driver opens members under the application's templates first, and uses
the stored templates only for members still missing after that (Section 4.1). An
application opens such files from untrusted jobs, allows multi-driver members
only under its job directory, and lets missing members be skipped:

```c
H5Pset_policy_profile(tmp, H5_POLICY_STRICT, NULL);
H5Pget_policy_value(tmp, &v);               /* start from strict (Example A.1.2) */
v.allow_multi_members = 1;
v.allowed_path_prefix = "/srv/jobs/17";
H5Pset_policy_value(fapl, &v);
H5Pset_fapl_multi(fapl, NULL, NULL, NULL, NULL, true);  /* default map, relax */
H5Fopen("/srv/jobs/17/data", H5F_ACC_RDONLY, fapl);
```

| The file | What happens |
| --- | --- |
| every member exists under the application's names (`/srv/jobs/17/data-s.h5`, `data-r.h5`, …) | opens: no stored name is used, so it opens under `strict` too |
| `data-r.h5` is missing; the stored raw-data template is `%s-raw.h5` | opens: `/srv/jobs/17/data-raw.h5` lies under the root |
| `data-r.h5` is missing; the stored template is `/srv/jobs/17/../../../root/x.h5` | fails before that member is opened: canonicalizes outside the root |
| `data-r.h5` is missing; the stored template is `/dev/shm/x.h5` | fails before that member is opened: on the deny list |
| the same file as the second row, opened under plain `strict` instead (`allow_multi_members = 0`) | fails before that member is opened: the action is denied, wherever the stored name points |

**Result.** Only a member opened under a name stored in the file is checked; one
opened under the application's own template is not. A refused member fails the
whole open, because it is part of the file, and `relax` does not turn the denial
into a skipped member. The check runs while the driver decodes the superblock,
after the file's shared state exists, so it consults the snapshot; the open has
not yet returned, so the refusal fails it (Section 4.1). A member opened in the
second phase is checked even when its stored name equals the application's
template, because the file caused that open. This needs increment 2, which adds
the allowed prefix for multi-driver members (Section 4.3).
A refused open returns no file to inspect with the queries of Section 3.5. Its
policy-denial error names what was refused instead: the action and the stored
template, such as `/dev/shm/x.h5`.

With `relax` false, a missing member fails the open in the first phase, and with
the default map the second phase then opens nothing, so no stored name is used.
A stored name reaches an open only when `relax` is true and the file is opened
read-only, or when the application's map has fewer members than the file's.

#### <a id="ex-a37"></a>A.3.7 An external link's candidate paths

`a.h5` and `b.h5` were created on another machine, in `/old/host/data`, and the
external link `/link` in `a.h5` stores the path they had there,
`/old/host/data/b.h5`. The files have been copied to this machine, as
`/srv/jobs/17/in/a.h5` and `/srv/jobs/17/b.h5`, and the application points the
link lookup at `/srv/jobs/17`:

```c
H5Pset_policy_profile(fapl, H5_POLICY_CONFINED, "/srv/jobs/17");
hid_t f = H5Fopen("/srv/jobs/17/in/a.h5", H5F_ACC_RDONLY, fapl);
H5Pset_elink_prefix(dapl, "/srv/jobs/17");
hid_t d = H5Dopen2(f, "/link/data", dapl);       /* opens /srv/jobs/17/b.h5 */
```

| Candidate libhdf5 would try | Path | Check | What happens |
| --- | --- | --- | --- |
| the stored name | `/old/host/data/b.h5` | outside the root | skipped: neither opened nor looked up |
| each directory in `HDF5_EXT_PREFIX` | (not set) | — | — |
| the property prefix | `/srv/jobs/17/b.h5` | under the root | **opened**, by the walk from the held directory |

**Result.** The link is followed, as it is today without a policy. The candidate
outside the root is never touched, so whether `/old/host/data/b.h5` exists on
this machine makes no difference. Had `/srv/jobs/17/b.h5` been missing, the
lookup would go on to the remaining candidates — the parent's directory
(`/srv/jobs/17/in/b.h5`), the current directory, and the parent's resolved
directory — each checked first; if none of those opened, following the link
would fail with the policy-denial error rather than "not found", because a
candidate was skipped. Under `strict`, external links are denied, so no
candidate is tried and an external-link callback, if one is set, is not called
(Section 3.4).

### A.4 Plugins

#### <a id="ex-a41"></a>A.4.1 Allowing filters but not other plugins

A data service reads Zstd- and Blosc-compressed files from collaborators, but
does not want a file's I/O to go through a VOL connector or VFD plugin:

```c
H5_policy_value_t v = { .version = H5_POLICY_VERSION, .struct_size = sizeof(v) };
H5Pset_policy_profile(tmp, H5_POLICY_STRICT, NULL);
H5Pget_policy_value(tmp, &v);              /* start from strict (Example A.1.2) */
v.allow_dynamic_filters = 1;
H5Pset_policy_value(fapl, &v);
```

| Action | What happens | Where it is decided |
| --- | --- | --- |
| Read a Zstd-compressed dataset | the filter plugin is found, loaded, and run | filter pipeline, when the filter is engaged |
| Open with a VOL connector plugin (for example, named by `HDF5_VOL_CONNECTOR`) | the open fails before the connector's file-open callback runs; the plugin was loaded at library startup | pre-snapshot, during `H5Fopen` |
| Open with a VFD plugin | the open fails before the driver's open runs; the plugin was loaded when it was set on the FAPL | pre-snapshot, during `H5Fopen` |
| Follow an external link | refused | link traversal |

A deployment that uses a VFD plugin of its own can also set
`v.allow_vfd_plugins = 1` without allowing VOL connector plugins (Sections 2.2
and 3.4).

**Result.** The policy controls each kind of plugin separately, and each meets the
existing `H5PLset_loading_state` mask bit for the same kind. If the process has
cleared `H5PL_FILTER_PLUGIN` from that mask, the Zstd read is still refused,
because the effective permission is the intersection (Section 3.4).

#### <a id="ex-a42"></a>A.4.2 `HDF5_PLUGIN_PRELOAD` still wins

A process runs with `HDF5_PLUGIN_PRELOAD=::`, which disables plugin loading
process-wide. It opens a file under `legacy` and reads a Zstd-compressed dataset.

**Result.** The read fails as it does today, because the Zstd plugin cannot be
loaded. `legacy` allows plugins, but a policy only tightens the existing
controls: it never re-enables what they disable (Section 3.4).

#### <a id="ex-a43"></a>A.4.3 A cached plugin is not a back door

In one process, the application:

1. opens a trusted file under `legacy` and reads a Zstd-compressed dataset, so
   the Zstd plugin is loaded and stays cached in the library; then
2. opens an untrusted file under `strict` and reads a Zstd-compressed dataset
   from it.

**Result.** The second read is **denied**, even though the plugin's code is
already in memory and no load would be needed. The gate is checked when the
pipeline would use a non-core filter and again just before its callback runs,
not only at load time, and a cached plugin stays identifiable by origin. A
denying file therefore cannot reach external code that another file brought in
(Section 3.4).

#### <a id="ex-a44"></a>A.4.4 h5py's LZF filter

h5py registers its LZF filter itself with `H5Zregister`, so no plugin is loaded
from disk. A dataset compressed with LZF is read under `strict`.

**Result.** The read is **denied**. LZF is not one of the library's built-in
filters, so it is non-core whatever its origin, and `strict` denies every
non-core filter (Section 3.4). An application that needs it has two remedies:

- allow dynamic filters for the files that need it, as in Example [A.4.1](#ex-a41). To allow
  the registered LZF filter while still loading no plugin from disk, the process
  can also clear `H5PL_FILTER_PLUGIN` from the `H5PLset_loading_state` mask: the
  registered filter runs, and no new plugin is searched for; or
- build the codec into the library, which makes it core (Section 5.1).

#### <a id="ex-a45"></a>A.4.5 A replaced external-link class

An application registers its own class for link type 64, the type of every
external link, so that it can resolve external links its own way. `in.h5` holds
a group `/g` with a dataset `d` and an external link `ext`. The file is opened
under `strict`:

```c
const H5L_class_t my_elink = { H5L_LINK_CLASS_T_VERS, H5L_TYPE_EXTERNAL,
    "my external", NULL, NULL, NULL, my_traverse, NULL, my_query };
H5Lregister(&my_elink);                 /* replaces the built-in class */
H5Pset_policy_profile(fapl, H5_POLICY_STRICT, NULL);
hid_t f = H5Fopen("in.h5", H5F_ACC_RDONLY, fapl);
hid_t g = H5Gopen2(f, "/g", H5P_DEFAULT);
H5Literate2(g, H5_INDEX_NAME, H5_ITER_INC, NULL, print_name, NULL);
H5Oopen(f, "/g/ext", H5P_DEFAULT);
```

| Call | What happens |
| --- | --- |
| `H5Literate2` over `/g` | succeeds: lists `d` and `ext`; `my_query` is not called, and `ext`'s value size is reported as 0 |
| `H5Lget_val` on `/g/ext` | succeeds with an empty value; `my_query` is not called |
| `H5Oopen` on `/g/ext` | **denied** before `my_traverse` runs |

**Result.** `ext` is not treated as an external link, because the class that
would follow it is not the library's own: it is a user-defined link class, and
`strict` denies user-defined link classes, as it denies h5py's LZF filter
(Example [A.4.4](#ex-a44)). A link of type 65 or above, of any class the
application registered, is handled the same way. Under `legacy`, or any custom
value with `allow_user_link_classes = 1` — such as `strict` with that one field
set — `my_traverse` runs as it does today. The policy's external-link rules do
not apply to it, because it is the application's code, not the library's
external-link code: a file `my_traverse` opens itself, with its own `H5Fopen`
call, is opened with the FAPL it passes, not under the parent's policy. The
policy governs the opens the library makes; allowing user-defined link classes
trusts the application's link code, as allowing dynamic filters trusts filter
code (Section 3.4).

### A.5 Opens: reopening, files opened through a file, and connectors

#### <a id="ex-a51"></a>A.5.1 Opening the same file twice with different policies

```c
H5Pset_policy_profile(fapl_a, H5_POLICY_STRICT, NULL);
H5Pset_policy_profile(fapl_b, H5_POLICY_LEGACY, NULL);

hid_t f1 = H5Fopen("data.h5", H5F_ACC_RDONLY, fapl_a);
hid_t f2 = H5Fopen("data.h5", H5F_ACC_RDONLY, fapl_b);   /* fails */
```

**Result.** The second open fails with a clear error before it proceeds. The two
opens would share one file state, and the policy lives in that state. Allowing
the reopen would either let `legacy` bypass the `strict` policy already applied,
or silently change the rules for `f1`. A second open with the same policy
succeeds. The same rule applies when the library, not the application, makes the
second open. For example, if `other.h5` is opened under `legacy` and has an
external link to `data.h5`, following that link while `f1` is still open fails
the same way: the linked open carries `other.h5`'s policy, `legacy`, which does
not match the `strict` policy already in force for `data.h5` (Sections 3.2, 3.4,
and 4.1).

#### <a id="ex-a52"></a>A.5.2 A restricted action moved one hop away

A job runner receives `parent.h5` and `child.h5` from an untrusted submitter. It
opens the parent with a custom value that allows external links but denies
external storage. The parent has an external link to `/srv/jobs/17/child.h5`,
and a dataset in the child uses external storage at `/etc/passwd`.

```c
H5_policy_value_t v = { .version = H5_POLICY_VERSION, .struct_size = sizeof(v) };
H5Pset_policy_profile(tmp, H5_POLICY_STRICT, NULL);
H5Pget_policy_value(tmp, &v);              /* start from strict (Example A.1.2) */
v.allow_external_links = 1;
v.allowed_path_prefix  = "/srv/jobs/17";
H5Pset_policy_value(fapl, &v);

hid_t parent = H5Fopen("/srv/jobs/17/parent.h5", H5F_ACC_RDONLY, fapl);
hid_t dset   = H5Dopen2(parent, "/link/data", H5P_DEFAULT);  /* follows the link */
H5Dread(dset, ...);                                          /* fails: policy denial */
```

**Result.** Following the link is allowed, because the child is under the
prefix. Reading the child's dataset is denied, because the parent's policy is
placed in the FAPL used to open the child and denies external storage there too.
Without propagation, the attacker would only need to move the external-storage
dataset one file away. The same holds for a VDS source, and for the child's own
VFD and any member it opens under a name stored in its superblock (Sections 3.4
and 4.1).

#### <a id="ex-a53"></a>A.5.3 An external-link FAPL with a different policy is an error

The parent file is opened under `legacy`. The application also sets an
external-link access FAPL that carries `strict`, expecting it to restrict linked
files:

```c
H5Pset_policy_profile(elink_fapl, H5_POLICY_STRICT, NULL);
H5Pset_elink_fapl(dapl, elink_fapl);
hid_t dset = H5Dopen2(parent, "/link/data", dapl);  /* fails: policies differ */
```

**Result.** The link is not followed, and the linked file is not opened. A
linked file is governed by the parent's policy, `legacy` here, so the elink
FAPL's `strict` cannot take effect. Silently using `legacy` would read the
child's external storage although the application asked for `strict`, so the
library reports the conflict instead, as it does for a conflicting reopen
(Example [A.5.1](#ex-a51)). An application that wants linked files restricted
opens the parent under the stricter policy. An elink FAPL with no policy set
(`H5_POLICY_UNSET`) works as today, so one used only to choose a driver for
linked files is unaffected; one set explicitly to `legacy` under a `strict`
parent fails the same way as here. Letting the elink FAPL tighten a linked file
is a possible later refinement, not proposed here (Sections 3.4 and 4.5).

#### <a id="ex-a54"></a>A.5.4 Denials before the file's shared state exists

Two opens under `strict`, each with a VFD loaded as a plugin:

```c
H5Pset_driver_by_name(fapl1, "my_vfd_plugin", NULL);  /* loads the plugin now */
H5Pset_policy_profile(fapl1, H5_POLICY_STRICT, NULL);
H5Fopen("a.h5", H5F_ACC_RDONLY, fapl1);              /* fails */

H5Pset_driver_by_name(fapl0, "fast_vfd", NULL);       /* loads, registers */
H5Pset_driver_by_name(fapl2, "fast_vfd", NULL);       /* reused */
H5Pset_policy_profile(fapl2, H5_POLICY_STRICT, NULL);
H5Fopen("b.h5", H5F_ACC_RDONLY, fapl2);              /* fails at the gate */
```

**Result.** Both `strict` opens fail during `H5Fopen`, before the driver's open
runs and before the file's shared state, and so its snapshot, exists. The gates
consult the policy resolved on entry to `H5Fopen`, which is the same value the
snapshot would have held (Section 4.1). In the first, the plugin was already
loaded by `H5Pset_driver_by_name`; only the loading-state mask or
`HDF5_PLUGIN_PRELOAD` can prevent that (Section 3.4). In the second, the call on
`fapl0` — set up earlier, for example for trusted files — loads `fast_vfd` and
registers it, and the library marks the registered driver as loaded from a
plugin. The call on `fapl2` finds `fast_vfd` already registered and reuses it
without calling the plugin loader, so a check in the loader would never see it.
Setting the driver succeeds, because the policy decides use, not setup. The gate
runs inside `H5Fopen` for `b.h5`, before the driver's open: it finds the mark on
`fast_vfd`'s registered entry and, since `strict` denies VFD plugins, refuses it
like a freshly loaded one, as a cached filter is (Example [A.4.3](#ex-a43)). A
registered driver lasts only while something holds a reference to it, here
`fapl0`. Had `fapl0` been closed first, with nothing else using `fast_vfd`, the
driver would be gone; the call on `fapl2` would load it from the plugin again,
and the gate would refuse it the same way.

A `family` driver set with `H5Pset_fapl_family` is not refused: the application
chose it and names every member (Section 2.1).

#### <a id="ex-a55"></a>A.5.5 A non-native VOL connector

An application registers its own VOL connector (not loaded as a plugin) and opens
a file through it under `strict`.

**Result.**

- If the connector does not report the policy-enforcement capability flag, the
  open fails with the policy-denial error before the connector's file-open
  callback runs. The connector replaces the library's file handling, so without
  its declaration nothing would enforce the policy.
- If it reports the flag, the open proceeds, and the connector is trusted to
  enforce the policy it receives on the FAPL.
- A pass-through connector, such as the asynchronous connector stacked on the
  native one, reports the flag because it forwards the FAPL and the native
  connector beneath it reports it.
- Under `legacy`, which restricts nothing, no flag is required, so existing
  applications are unaffected (Section 4.1).
- Had the connector been loaded as a plugin, `strict` would refuse it by its
  origin first, and none of its code — neither its capability query nor its
  file-open callback — would run.

#### <a id="ex-a56"></a>A.5.6 A virtual dataset

A file has a virtual dataset `/v` whose data comes from two source files:
`/srv/jobs/17/part1.h5` and `/data/private/results.h5`.

```c
H5Pset_policy_profile(fapl, H5_POLICY_CONFINED, "/srv/jobs/17");
hid_t f = H5Fopen("/srv/jobs/17/v.h5", H5F_ACC_RDONLY, fapl);
hid_t v = H5Dopen2(f, "/v", H5P_DEFAULT);             /* succeeds: inspection */
hid_t dcpl = H5Dget_create_plist(v);
H5Pget_virtual_count(dcpl, &n);                       /* n == 2 */
H5Pget_virtual_filename(dcpl, 1, name, sizeof(name));
                                      /* name == "/data/private/results.h5" */
```

| Read | What happens |
| --- | --- |
| a selection that maps only to `part1.h5` | `part1.h5` is opened under the root and the data is read |
| a selection that maps to `results.h5` | `/data/private/results.h5` is skipped without being opened; `results.h5` is then looked for under the root's candidates, such as the file's own directory `/srv/jobs/17`; with none there, **denied** |
| any selection, under `strict` instead | **denied**, before any source file is opened |

**Result.** Opening the virtual dataset and reading its mapping are inspection,
and always succeed. Each source file is opened only when a read needs it, and is
checked then: it must be allowed, and under a root it must lie under the root. A
denied source makes the read fail with the policy-denial error. It is not
quietly filled with the dataset's fill value, as a missing source file is today,
because a denial must be visible (Section 3.4). A source file that is opened is
governed by the parent's policy, as in Example [A.5.2](#ex-a52): if `part1.h5` used
external storage, that would need to be allowed too.

A source file that is simply missing — every candidate allowed and none present
— still gives fill values, as it does today, so a virtual dataset whose later
source files are not yet written keeps working. Each candidate is checked before
it is tried, and a denied one is never opened or looked up, so whether
`/data/private/results.h5` exists makes no difference, and the error reveals
nothing about which files outside the root are present.

#### <a id="ex-a57"></a>A.5.7 Following an external reference

A file has a dataset `/refs` of object references. One points into
`/srv/jobs/17/b.h5`, the other into `/data/private/results.h5`.

```c
H5Pset_policy_profile(fapl, H5_POLICY_CONFINED, "/srv/jobs/17");
hid_t f = H5Fopen("/srv/jobs/17/upload.h5", H5F_ACC_RDONLY, fapl);
hid_t d = H5Dopen2(f, "/refs", H5P_DEFAULT);
H5R_ref_t refs[2];
H5Dread(d, H5T_STD_REF, H5S_ALL, H5S_ALL, H5P_DEFAULT, refs); /* inspection */
H5Rget_file_name(&refs[1], name, sizeof(name));
                                      /* name == "/data/private/results.h5" */
H5Fclose(f);                 /* each reference has recorded the policy */

hid_t o0 = H5Ropen_object(&refs[0], H5P_DEFAULT, H5P_DEFAULT); /* b.h5 */
hid_t o1 = H5Ropen_object(&refs[1], H5P_DEFAULT, H5P_DEFAULT); /* denied */
```

| Call | What happens | Why |
| --- | --- | --- |
| `H5Ropen_object(&refs[0], …)` | `b.h5` is opened read-only, under `confined` | it lies under the root; read-only because `upload.h5` was opened read-only |
| `H5Ropen_object(&refs[1], …)` | **denied**; `results.h5` is never opened | it lies outside the root |

The same two calls, with one thing changed:

| Variation | What happens | Why |
| --- | --- | --- |
| `upload.h5` opened under `strict` instead | both calls **denied**; no target is opened | `strict` denies following external references |
| a reference access list with a policy set, passed as the second argument (below) | **fails**, even for `refs[0]` | the list's policy, `legacy`, differs from the one recorded in the reference, `confined` |

```c
H5Pset_policy_profile(rapl, H5_POLICY_LEGACY, NULL);
hid_t o = H5Ropen_object(&refs[0], rapl, H5P_DEFAULT);   /* fails */
```

**Result.** Reading the references, and the file names in them, is inspection.
Following one opens the file it names, and is checked then, against the policy
recorded when the reference was read, so it holds after `upload.h5` has closed.
`b.h5` is opened read-only because `upload.h5` was; libhdf5 today would open it
read-write. A file opened this way is governed by the source file's policy, as
an external-link target is (Section 3.4).

### A.6 Delivery

#### <a id="ex-a61"></a>A.6.1 A release with only the first increment

In a release that contains increment 1 only (the deny gates, Section 4.3):

| Policy | Result |
| --- | --- |
| `legacy` | accepted |
| `strict` | accepted |
| custom: `strict` with dynamic filters allowed | accepted |
| custom: `strict` with external storage allowed, no prefix | accepted; the deny list and the no-prefix symlink rule already apply, the file opened by the walk from `/` (Example [A.3.3](#ex-a33)) |
| custom: `strict` with multi-driver members allowed | **unsupported-policy error**: a member is opened by its driver, which cannot use the walk until increment 2 |
| custom: any value with an allowed prefix | **unsupported-policy error**: no path confinement yet |
| `H5Pset_policy_profile(fapl, H5_POLICY_CONFINED, root)` | **unsupported-policy error**: needs propagation and confinement |
| custom: `strict` with external links allowed | **unsupported-policy error**: no propagation yet, so the linked file would escape the policy |
| custom: `version` newer than the release understands | **unsupported-policy error** |

The error is raised by the setter and again when the policy is resolved at open.
An application can ask first, and choose a policy the release accepts:

```c
H5_policy_support_t support = { .version = H5_POLICY_VERSION,
                                .struct_size = sizeof(support) };
H5get_policy_support(&support);
/* deny_gates == true, path_confinement == false, propagation == false,
   confined_open == true on Linux or macOS */

if (support.path_confinement && support.propagation)
    H5Pset_policy_profile(fapl, H5_POLICY_CONFINED, "/srv/jobs/17");
else
    H5Pset_policy_profile(fapl, H5_POLICY_STRICT, NULL);   /* this branch runs */
```

**Result.** The library never accepts a policy it would enforce only in part.
Every policy it does accept is enforced in full, including `strict`, from the
first release (Section 4.3).
