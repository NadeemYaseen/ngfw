# ADR-0162: Form-based policy package editing in Central with the appliance policy pages

- Status: accepted
- Date: 2026-12-27
- Deciders: Gencore engineering (Claude)

## Context

Central edits policy packages as JSON documents. The appliance UI has a complete form-based
policy editor, with pages for rules, zones, objects, NAT and WAN routes. These pages read the
working configuration through `usePolicy()` and write JSON Patch ops through `useSave()`. UI-08
asks for form-based policy editing in Central. Writing a second editor would double the
largest part of the UI and let the two drift apart.

## Decision

1. **One editor, two sources.** The policy pages read and write through a `PolicySource`
   React context.
   - Without one, they work on the appliance's candidate configuration as before.
   - Central provides one for a policy package. The package document is `policy`, and a
     template the operator picks supplies the interface and WAN link names that the zone and
     route editors offer. The default is the first template.
2. **Saving in Central.** The pages' JSON Patch ops, all under `/policy`, are applied in the
   browser (RFC 6902, `src/api/jsonpatch.ts`, including the `test` guards the pages send). The
   result is stored as the package's next revision, and the server validates it with its
   libraries (ADR-0161). Ops outside `/policy` are refused: those settings belong in templates.
3. **No lost updates.** A package update may carry `base_revision`. When the stored revision is
   newer, the update is refused with `409` and the editor shows the message: optimistic
   concurrency, as with HTTP `If-Match`. Updates without it (the JSON editor, the API) keep
   their old behaviour.
4. **Pages in Central:** rules, zones, objects, NAT and WAN routes, under
   `/config/packages/{id}/policy`. Appliance-only data is not requested there: rule hit counts
   and history, live bandwidth, the URL category catalogue, and the session table. The access
   checks the pages make go through `usePolicyAccess`. Under Central, editing follows the
   Central role (operator), and the appliance's analytics permissions are answered as absent.
5. The save buttons read "Save package" in Central and "Save to candidate" on the appliance.

## Consequences

- Every policy form improvement reaches Central with no extra work, and the two cannot
  diverge.
- The rule pickers list the package's own objects and then the objects of its libraries
  (ADR-0161) that it does not override. Library objects are offered, never copied into the
  package.
- The appliance-only sections (users, IPS and capture profiles, queues, defaults with the
  engine switch) stay in templates and the JSON editor until they are split into
  policy-package and appliance parts.
