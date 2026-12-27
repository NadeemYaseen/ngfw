# ADR-0160: Staged configuration rollouts to a device group

- Status: accepted
- Date: 2026-12-27
- Deciders: Gencore engineering (Claude)

## Context

A group deploy (ADR-0018) compiles every device of a group and gives all of them the new
version at once. Each appliance protects itself with commit-confirmed: a version that breaks
the path to Central is rolled back. Even so, a change that is wrong for the whole fleet, such
as a DNS server that does not answer or a rule that drops a business application, reaches
every site before anyone notices. CEN-04 asks for a staged, canary group rollout. Central
already rolls releases out in stages (ADR-0022 §5): stable per-device buckets, stages with a
soak, failure thresholds that pause the rollout, and maintenance windows.

How others do it:

- Cloud providers deploy configuration in waves: a canary, then growing shares, each gated
  on health signals, and they stop at the first bad signal.
- Firewall managers push a policy to one device and then to the rest. FortiManager has
  install targets, and Panorama has commit and push scopes. The ordering is left to the
  operator.

## Decision

1. **A configuration rollout belongs to one device group.** It holds the change message, the
   stages (percent and soak), the failure thresholds and an optional maintenance window, with
   the same rules as a release rollout (shared `release.ValidateStages`). Its states are the
   same: running, paused, completed and cancelled. It is stored in PostgreSQL migration 029.
2. **A stage covers a stable share of the group's active devices**, the release rollouts'
   `Bucket(rollout, device) < percent`. Growing a stage only adds devices.
3. **Deploy.** Inside the window, the leader replica deploys to each device in the stage that
   has nothing yet. It compiles and validates the device's configuration, as a deploy does, and
   stores a new desired version authored by `rollout:<name>`. The device-wake trigger
   (ADR-0157) delivers it within seconds. A device whose configuration does not compile or
   validate gets nothing and counts as **invalid**.
4. **Outcome.** A device's outcome is read from its apply reports. It is **applied** at that
   version or a later one. It is **failed** when it reported a failure of that version,
   including a commit-confirmed rollback. It is **superseded** when someone deployed again.
5. **Gate.** Failed and invalid devices count as failures. More than `max_failures`, or a
   share above `max_failure_percent` of the finished devices, pauses the rollout. A stage ends
   when every one of its devices has finished. The rollout then waits for the stage's soak,
   counted from the last report, and goes on to the next stage. After the last stage it is
   completed.
6. **Exclusive.** A group has at most one active (running or paused) rollout, and a group
   deploy is refused meanwhile (`409 config_rollouts.active`). Cancelling keeps the versions
   already deployed; a rollback is a redeploy of an earlier version (ADR-0018).
7. **API, under the group:**
   - `POST` and `GET /api/v1/groups/{id}/config/rollouts`;
   - `GET .../{rid}`, which adds the counts and each device's outcome;
   - `POST .../{rid}/pause`, `/resume` and `/cancel`.

   Group operators may run rollouts on their group, as they may deploy to it.
8. **UI.** The group page shows the active rollout with its stage, counts, devices and
   actions, and the earlier rollouts. It starts a new rollout with a 10% canary that soaks 30
   minutes by default.

## Consequences

- A bad change stops at the canary: the first rollback or apply failure pauses the rollout
  before the next stage.
- An offline device in a stage holds the stage until it reports, as in release rollouts.
  The operator sees it in the device list and can cancel the rollout. A stage deadline is
  possible later.
- The evaluator runs every 15 s on the replica holding its advisory lock, once per tenant
  (ADR-0136).
- The health signal is the apply report only. Signals from traffic or alerts (a drop in
  sessions, new alerts) are not used yet.
