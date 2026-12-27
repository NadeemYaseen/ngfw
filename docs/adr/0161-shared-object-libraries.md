# ADR-0161: Shared object libraries for policy packages

- Status: accepted
- Date: 2026-12-27
- Deciders: Gencore engineering (Claude)

## Context

A policy package (ADR-0018) is a whole pkg/policy document: zones, objects, rules and NAT.
Fleets with several packages (a branch policy, a data-centre policy, a guest policy) repeat
the same objects in each one: the corporate DNS and NTP servers, the management networks, the
internal applications. When one of them changes, the operator has to edit every package. A
missed copy leaves a site with a stale address. CEN-04 asks for shared object libraries across
packages.

How others do it:

- Panorama has shared objects and device-group objects. An object defined lower down
  overrides a shared one with the same name.
- FortiManager has ADOM-wide objects used by every policy package of the ADOM, with optional
  per-device mappings.
- Check Point has one object database for all policy packages.

## Decision

1. **An object library** is a tenant-wide document holding `address_objects`,
   `service_objects`, `app_objects` and `schedules` in the pkg/policy format. It is validated
   on its own: the objects are well formed, and its groups name members of the same library.
   It is stored in PostgreSQL migration 030 (`object_libraries`) and has a name, a
   description and a revision, like templates and packages.
2. **A package lists the libraries it uses** (at most 16, kept in `policy_package_libraries`
   with foreign keys). A library that a package uses cannot be deleted (`409
   libraries.in_use`).
3. **Merge at compile time.** Before validation, compiling adds the libraries' objects to the
   package's own. A package object overrides a library object with the same name, as in
   Panorama. When two libraries of one package define the same name, compiling fails and names
   both: silently picking one would be a policy decision nobody made.
4. **Checked edits.**
   - A package is validated together with its libraries when it is saved.
   - A library edit is checked against every package that uses it. An edit that leaves a rule
     without its object, or creates a clash, is refused and names the package
     (`422 libraries.breaks_package`).

   So the stored state always compiles.
5. **Deploying.**
   - A library edit, like a package edit, reaches devices at their next deploy or staged
     rollout (ADR-0160).
   - A device version records the package revision. The library contents are in the version's
     document and content hash.
6. **API and UI.**
   - API: `GET` and `POST /api/v1/object-libraries`; `GET`, `PUT` and `DELETE .../{id}`;
     `libraries` on policy packages.
   - UI: an Object libraries tab on the configuration page, and library checkboxes in the
     package editor.

## Consequences

- An object changes in one place, and the next deploy carries it to every package that uses
  it.
- Libraries hold objects only. Shared rules (pre and post rules) are a different feature and
  are not part of this one.
- A device version does not record each library's revision: "which library revision is on
  this device" is answered by the document, not by a pointer.
