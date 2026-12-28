# Server-Side Vanilla-Compatible Patterns (1.21.x Fabric)

Use these patterns when building server-side effects that must work with unmodified vanilla clients (no custom registries, packets, or client entrypoints).

## Invisible ArmorStand Riding Anchors
- **Properties**: Set `setInvisible(true)`, `setNoGravity(true)`, `setInvulnerable(true)`, `setSilent(true)`, and add a unique command tag (`addCommandTag("<modid>_anchor")`).
- **Marker flag**: Preserve existing `ARMOR_STAND_FLAGS` bits (`SMALL`, `SHOW_ARMS`, `HIDE_BASE_PLATE`) when setting `MARKER_FLAG`:
  ```java
  byte flags = anchor.getDataTracker().get(ArmorStandEntity.ARMOR_STAND_FLAGS);
  anchor.getDataTracker().set(ArmorStandEntity.ARMOR_STAND_FLAGS, (byte) (flags | ArmorStandEntity.MARKER_FLAG));
  ```
- **Passenger Y alignment**: Compute `double passengerYOffset = anchor.getPassengerRidingPos(player).y - anchor.getY()` after setting flags, and position the anchor at `targetY - passengerYOffset` each tick so the riding player sits at `targetY`. Still check `world.isSpaceEmpty(playerBox)` for ceiling clearance separately, and teleport/sync the player to the exact landing spot after `stopRiding()` to avoid vanilla `Dismounting` snap offsets.
- **Lifecycle cleanup**:
  - Discard the anchor and clean up state on `ServerPlayConnectionEvents.DISCONNECT`, `ServerLivingEntityEvents.AFTER_DEATH`, re-trigger, and `ServerLifecycleEvents.SERVER_STOPPING`.
  - Purge any orphaned tagged stands on `ServerWorldEvents.LOAD` in case of a prior crash.
  - Guard per-tick loops against mid-sequence dimension changes (`player.getEntityWorld() != expectedWorld`) so stale anchors/teleports never pull players back across dimensions.
