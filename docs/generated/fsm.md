# III.H. Disk Format: Level 1H - Free-space Index

<a id="subsec_fmt4_infra_freespaceindex"></a>

Upstream: [HDF5 File Format Specification 4.0, section III.H](https://support.hdfgroup.org/documentation/hdf5/latest/_f_m_t4.html#subsec_fmt4_infra_freespaceindex) · Coverage: **Partial**

The free-space manager tracks the free (unused) regions within an HDF5
file or within a fractal heap, so that space freed by deleting objects
can be reused. It has two on-disk structures: a fixed header (signature
'FSHD') recording heap-wide counters and the geometry needed to decode
sections, and a section-info block (signature 'FSSE') holding the actual
free-section records.

The header's fields determine several derived widths — the byte sizes of
section offsets, lengths, and counts — which the section-info decoder
needs; mapping `fs_hdr` sets those as globals so a subsequent `fs_sinfo`
mapping is decoded correctly. Each free section carries a client-specific
type: for the fractal-heap client (client 0) the section types are
single / first-row / normal-row / indirect; for the file client
(client 1) the format specification lists only type 0 and reserves 1 and
above. The native file client uses simple (0), small (1), and large (2);
none of these has an additional payload.

Only a subset of a client's registered types is ever SERIALIZED, and the
distinction matters: the fractal-heap client writes only single (0) and
first-row (1) into a section list, because normal-row (2) and indirect (3)
have no deserialize callback at all. libhdf5 bounds the stored type byte
against the header's class COUNT, which admits 2 and 3, and guards the
callback itself with an assert that release builds remove. A type byte above
first-row is therefore a corrupt record even though it is in range.

A first-row payload contains an indirect-block offset, starting row,
starting column and block count. Both the section and indirect-block offsets
are relative to the heap, not the file. The native heap copies its maximum
heap size in bits into `fs_hdr.max_sect_addr`, so the payload offset occupies
`(max_sect_addr + 7) / 8` bytes. Only file-client section addresses are
translated using the file base.

After mapping the header and list, iterate `list.records()` to inspect the
decoded sections. Mapping verifies both `FSHD` and `FSSE` checksums. The
latter covers any zero-filled gap after the records but excludes allocation
slack beyond `sect_size`.

All fields are stored in little-endian byte order.

## Free-space Manager Header

Pickle type: `fs_hdr`.

Free-space Manager header (signature 'FSHD'). Records total tracked space, section counts, the section classes' shrink/expand thresholds, and the address and size of the section-info block. Mapping it sets the derived section offset/length/count widths used by `fs_sinfo`.

**Layout: Free-space Manager Header**

<table class="format-layout">
  <thead><tr><th>byte</th><th>byte</th><th>byte</th><th>byte</th></tr></thead>
  <tbody>
    <tr><td colspan="4">Signature</td></tr>
    <tr><td>Version</td><td>Client ID</td><td colspan="2">Total Free Space<sup>L</sup></td></tr>
    <tr><td colspan="4">Total Free Space (continued)<sup>L</sup></td></tr>
    <tr><td colspan="4">Total Section Count<sup>L</sup></td></tr>
    <tr><td colspan="4">Serializable Section Count<sup>L</sup></td></tr>
    <tr><td colspan="4">Ghost Section Count<sup>L</sup></td></tr>
    <tr><td colspan="4">Section Class and Threshold Fields</td></tr>
    <tr><td colspan="4">Maximum Section Size<sup>L</sup></td></tr>
    <tr><td colspan="4">Section Info Address<sup>O</sup></td></tr>
    <tr><td colspan="4">Section Info Size<sup>L</sup></td></tr>
    <tr><td colspan="4">Allocated Section Info Size<sup>L</sup></td></tr>
    <tr><td colspan="4">Checksum</td></tr>
  </tbody>
</table>

Rows containing variable-width fields are schematic. `O` is the size of offsets; `L` is the size of lengths.

**Fields: Free-space Manager Header**

| Field | Pickle identifier | Description |
|-------|-------------------|-------------|
| Signature | `signature` | 4-byte signature: 'F' 'S' 'H' 'D'. Must match exactly. |
| Version | `version` | Header version. Must be 0. |
| Client ID | `client_id` | Identifies the free-space manager's client: 0 = fractal heap, 1 = file. Determines how section type codes are interpreted. |
| Tot Space Raw | `tot_space_raw` | Total amount of free space, in bytes, tracked by this manager (`sizeof_lengths` bytes). |
| Tot Sect Count Raw | `tot_sect_count_raw` | Total number of free sections tracked, serialized plus ghost (`sizeof_lengths` bytes). |
| Serial Sect Count Raw | `serial_sect_count_raw` | Number of serializable (non-ghost) free sections stored in the section-info block (`sizeof_lengths` bytes). |
| Ghost Sect Count Raw | `ghost_sect_count_raw` | Number of ghost sections — sections known in memory but not serialized to the section-info block (`sizeof_lengths` bytes). |
| Nclasses | `nclasses` | Number of section classes managed by this free-space manager. |
| Shrink Percent | `shrink_percent` | Percent of expansion below which the section-info block is shrunk on the next size adjustment. |
| Expand Percent | `expand_percent` | Percent of used space above which the section-info block is expanded on the next size adjustment. |
| Max Sect Address | `max_sect_addr` | Size, in bits, of the largest section address; determines the section offset width (`sect_off_size`). |
| Max Sect Size Raw | `max_sect_size_raw` | Maximum section size, used to derive the section length width (`sect_len_size`) (`sizeof_lengths` bytes). |
| Sect Address Raw | `sect_addr_raw` | File address of the section-info block ('FSSE'), or the undefined address when no sections are serialized (`sizeof_offsets` bytes). |
| Sect Size Raw | `sect_size_raw` | On-disk size, in bytes, of the section-info block (`sizeof_lengths` bytes). |
| Alloc Sect Size Raw | `alloc_sect_size_raw` | File space actually allocated for the section-info block (`sizeof_lengths` bytes). |
| Chksum | `chksum` | Jenkins lookup3 checksum over the preceding header bytes. |


## Free-space Section List

Pickle type: `fs_sinfo`.

Free-space Manager section-info block (signature 'FSSE'). Holds the serialized free sections grouped by size. The `records()` method walks these groups with the owning header's widths and returns decoded records. Strict mapping verifies the FSHD and FSSE checksums. Non-strict (`@!`) mapping skips field constraints; `_print` then reports the actual signature, the computed checksum and any valid section prefix before the first defect, whereas `records()` always raises on malformed records.

**Fields: Free-space Section List**

| Field | Pickle identifier | Description |
|-------|-------------------|-------------|
| Signature | `signature` | 4-byte signature: 'F' 'S' 'S' 'E'. |
| Version | `version` | Section list version; must be zero. |
| Fspace Header Address Raw | `fspace_hdr_addr_raw` | Base-relative file address of the owning free-space header. |
| Data | `data` | Section groups and any zero-filled gap before the checksum. |
| Chksum | `chksum` | Jenkins lookup3 checksum over the preceding section-list bytes. Present only when `sect_size` is at least the prefix size plus four bytes; `_print` reports it as unavailable otherwise. |


## Decoded Free-space Section

Pickle type: `fs_section`.

In-memory view, not a fixed-width on-disk record. The indirect-block offset, starting row, starting column and block count apply only to first-row sections.

**Fields: Decoded Free-space Section**

| Field | Pickle identifier | Description |
|-------|-------------------|-------------|
| Pos | `pos` | Byte position of the record relative to the FSSE signature. |
| Address | `addr` | Heap-local offset or translated file address, according to the client. |
| Sect Type | `sect_type` | Client-specific section type. |
| Sect Size | `sect_size` | Size shared by the records in this section group. |
| Iblock Off | `iblock_off` | Heap-local offset of the indirect block. |
| Start Row | `start_row` | Starting row in the indirect block. |
| Start Col | `start_col` | Starting column in the indirect block. |
| Num Entries | `num_entries` | Number of blocks covered. |
