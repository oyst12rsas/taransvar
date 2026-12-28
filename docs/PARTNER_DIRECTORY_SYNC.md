# Synchronize the TaraSec partner directory

Global DB 1 (dbserver1) owns the shared partner directory. The hotspot registration handler creates the partner and administrative router records together. Status reports can also create records for hotspots enrolled before those rows were written at registration. Shared directory edits and removals belong on Global DB 1.

## Publish and apply

- Publish a consistent, versioned snapshot of eligible partner and router records from Global DB 1. Include stable central IDs, the router's partner ID, the partner display name, the address and netmask, and `ipCategory`. Keep contact fields, status observations, and local routing policy on their owning units. Apply existing visibility restrictions when deciding which records to publish to each unit.
- Have enrolled units pull from their configured Global DB 1 over the authenticated control plane. Use the last successfully applied revision to skip unchanged snapshots. Validate the complete snapshot, including its source, revision, addresses and partner references, before applying it.
- Track central IDs separately from local primary keys. Apply both tables and advance the applied revision in one local transaction. Update and remove only centrally managed records. Preserve manual and workshop entries and local status fields. Surface conflicts with existing local address ranges for the operator to resolve.
- Keep the last applied directory on transport, validation or database failure. Retry on the next poll. Expose the last successful revision and its age so operators can identify lagging units and verify that a removal reached them.

## Kernel configuration

[TaraLink](../taralink/module_send_configuration.c) currently sends addresses and masks from the local `partnerRouter` table to TaraKernel. [TaraKernel's `storePartner()`](../tarakernel/module_configuration.c) adds an address once and leaves its existing mask in place on subsequent updates. The synchronized directory needs a kernel apply path that replaces the effective partner set, including mask changes and removals, while retaining applicable local and runtime entries. Confirm that the kernel received the replacement before reporting the directory revision as active.

## Acceptance checks

1. Enroll a hotspot on Global DB 1 and verify that another unit receives its partner and administrative /32 together.
2. Rename the partner, change the router netmask, then revoke the router. Verify the local database after each change and verify that packet classification uses the new mask and stops recognizing the revoked range.
3. Retry a snapshot and interrupt application between the two tables. Verify that the applied revision and both tables remain consistent, including after retry.
4. Unplug a unit during an update, then reconnect it. Verify revision catch-up and preservation of local observations and workshop entries.
5. Reject snapshots from unauthorized peers and incomplete or stale snapshots. Verify that a valid empty directory removes only centrally managed entries.
6. Run the migration and synchronization checks on MySQL 8.4 and MariaDB.
