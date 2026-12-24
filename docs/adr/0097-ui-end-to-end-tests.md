# ADR-0097: UI end-to-end tests, accessibility audit and screenshot comparison

- Status: accepted
- Date: 2026-12-24
- Deciders: Gencore (product owner), Claude (contractor)

## Context

UI-10 asks for an end-to-end test suite, visual regression and an accessibility audit of the
appliance UI.

The UI already has 183 component tests (Vitest, Testing Library, jsdom). They:

- mock `fetch` with the responses each page expects;
- never run the real agent, its session and CSRF handling, or its validation of what the UI
  sends;
- never run a real browser layout, so they cannot see a contrast problem, a table that
  overflows or an element that is out of reach.

The customer is in a regulated sector. An accessibility statement in a tender needs an audit
method, not a claim.

## Decision

1. **Playwright** (`@playwright/test`, Apache-2.0) drives Chromium against **the real agent
   binary** with the UI embedded (`make appliance`).
   - `web/e2e/agent.sh` starts a factory-fresh development agent: its own data directory,
     plain HTTP on 127.0.0.1, no VPP or engines (`dataplane.enabled=false`).
   - Playwright's `webServer` starts it and stops it when the run ends.
2. **Projects.**
   - `setup` runs the first-boot wizard and saves the administrator's session.
   - The other tests reuse that session and run independently of one another, so one failing
     page does not hide the others.
   - The session check returns the CSRF token, so a new page can make changes too.
3. **What the suite covers:**
   - **The first-boot wizard**, including its refusal of a short password.
   - **Every page of the navigation.** Each must render inside the shell with its title,
     throw nothing, and pass the audit.
   - **A configuration change end to end:** creating the policy, adding a zone to the
     candidate, committing it, and seeing the new version and the committed zone.
   - **Sign-in:** a wrong password, the right one, and sign-out. Sign-out ends the session.
   - **The dark theme** on three pages.
4. **Accessibility audit: axe-core** (`@axe-core/playwright`, MPL-2.0, used unmodified as
   test tooling).
   - It runs the WCAG 2.0 and 2.1 A and AA rules on every page and dialog the suite opens.
   - Any violation fails the test. There is no allow-list: a rule we disagree with is turned
     off in `e2e/helpers.ts`, with the reason in this ADR.
   - The audit finds only what can be checked automatically; much of WCAG (meaningful
     names, reading order, keyboard flow) cannot be. Keyboard-only and screen-reader passes
     remain manual, before a release that changes the UI's structure.
5. **Screenshot comparison** with Playwright's `toHaveScreenshot`:
   - pages whose content is fixed: setup, sign-in, and zones in the light and dark themes;
   - a tolerance of 0.2% of pixels;
   - baselines committed in `web/e2e/__screenshots__`.

   Fonts and browser builds change how text renders. `web/e2e/run.sh` therefore runs the
   suite in the Playwright container whose version matches `@playwright/test`, on developer
   machines and in CI alike.
   - `make e2e` runs the suite.
   - `make e2e E2E_ARGS=--update-snapshots` refreshes the baselines after an intended
     change. Review the new images in the diff.
6. **CI.** An `e2e` job in `ci.yml` builds the appliance and runs the container. On failure it
   uploads the traces, screenshots and the agent's log (`web/e2e/out`).

## Alternatives considered

- **Cypress.** Its end-to-end runner is MIT, but parallel runs and recordings are a paid
  service, and its browser support is narrower.
- **Mocking the API in the browser tests.** Rejected: the point is the contract with the real
  agent. The component tests already cover pages against mocks.
- **pa11y or Lighthouse for the audit.** Both run axe-core or a subset of it underneath.
  Running axe-core inside the Playwright tests audits the states the tests reach: dialogs,
  errors, the dark theme.
- **A visual-testing service** (Percy, Chromatic). These are paid and send screenshots of the
  product to a third party.
- **Screenshots of every page.** Rejected: pages with live data, times or charts would need
  masks everywhere, and the baselines would churn. The page checks and the audit cover them.

## Consequences

- The audit found three defects, all fixed:
  - **The theme button's accessible name did not contain its visible text** (WCAG 2.5.3),
    on every page. The button now says "Light theme" or "Dark theme", which is also its
    accessible name.
  - **The memory and disk meters on the System overview had no names** (WCAG 4.1.2).
  - **A table that scrolls** (wider than the screen, or with its own height) could not be
    reached from the keyboard (WCAG 2.1.1). It is now a focusable, named region while it
    scrolls.
- The suite takes about a minute. The first run on a machine downloads the Playwright image
  (about 2 GB).
- Gencore Central's UI is not covered yet. It joins the suite when CEN-03 gives it a test
  server.
