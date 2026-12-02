# ADR-0049: Time-based firewall rules (schedules)

- Status: accepted
- Date: 2026-12-02
- Deciders: Claude (owner direction: "focus on building the product")

## Context

The policy model (FW-01) has schedule objects: a weekly window (days, HH:MM start and end in
local time) or a one-off date range. A rule may name one. The UI's rule editor offered the
field, but nothing could create schedules, and the renderer refused any rule that used one.
Time-based rules ("no social media during working hours", "guest Wi-Fi only in office
hours", "a contractor's access until Friday") are a standard NGFW feature.

The stage-1 firewall is the VPP ACL plugin, which has no notion of time.

## Decision

1. **Schedules are evaluated by the agent.** `Schedule.ActiveAt` implements the semantics:
   - a weekly window is [start, end) on the listed days;
   - an end not after the start wraps midnight, so "fri 22:00–06:00" runs into Saturday;
   - a one-off window is [start, end) as instants.
2. **Weekly windows use the appliance's time zone** (`system.timezone`, UTC by default).
3. **Compiling with schedules.** A rule whose schedule is not active at compile time is compiled
   as disabled. The caller's configuration is not modified.
4. **The agent re-applies when the set of active schedules changes.** It checks every 30
   seconds, so a rule takes effect within half a minute of its window opening or closing. The
   ACLs are replaced in place: connections already open when a window closes continue until they
   end, while new ones follow the new rules. Most firewalls behave this way, and the guide says
   so.
5. **UI:** Policy › Objects › Schedules (weekly or one-off), with the number of rules using each
   schedule and deletion refused while any does.

## Alternatives considered

- **Closing open connections when a window ends.** The ACL plugin cannot clear only the
  sessions of one rule, and nat44-ed sessions can be closed but the reflexive ACL sessions
  cannot. It can come with gfw v2 (FW-08), which owns its session table.
- **Minute-exact enforcement with timers at each boundary.** The 30-second check is simpler,
  survives clock changes and restarts, and is precise enough for office-hours policies.

## Consequences

- Verified on the lab: the "LAN to Internet" rule given a one-off window opening 90 seconds
  later blocked the client until the window opened. The agent re-applied 24 seconds after the
  opening ("schedule changed"), and traffic then passed. No commit was needed.
- Unit tests cover weekly windows (inclusive start, exclusive end, wrap past midnight), one-off
  windows, a malformed window, time zone conversion and the compiled ACLs.
